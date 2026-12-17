"""Authentication, TOTP MFA, rotating refresh tokens, and server-side session management."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import secrets
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.deps import get_current_principal
from app.core.rbac import Principal, ROLE_CAPABILITIES, rate_limiter
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_refresh_token,
    encrypt_mfa_secret,
    generate_recovery_codes,
    generate_totp_secret,
    get_totp_uri,
    sha256_hex,
    verify_password,
    verify_totp_code,
)
from app.db.audit import record_audit_event
from app.db.models import Customer, LoginActivity, RolePermission, SessionRecord, SystemSetting, User
from app.db.session import get_db

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=1, max_length=200)
    device_label: str = Field(default="Web Browser", max_length=120)
    device_fingerprint: str = Field(default="fp-browser-default", max_length=128)
    location_bucket: str = Field(default="IN-MH", max_length=64)


class MfaLoginVerifyRequest(BaseModel):
    challenge_session_id: str
    code: str = Field(min_length=4, max_length=32)


class RefreshRequest(BaseModel):
    refresh_token: str | None = None


class MfaConfirmRequest(BaseModel):
    code: str = Field(min_length=6, max_length=10)


class MfaDisableRequest(BaseModel):
    password: str = Field(min_length=1, max_length=200)
    code: str = Field(min_length=6, max_length=10)


class RecoveryRequest(BaseModel):
    email: str = Field(min_length=3, max_length=180)


def _set_auth_cookies(response: Response, access_token: str, refresh_token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        key="sentinel_access",
        value=access_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        max_age=settings.access_token_expire_minutes * 60,
        path="/",
    )
    response.set_cookie(
        key="sentinel_refresh",
        value=refresh_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        max_age=settings.refresh_token_expire_days * 86400,
        path="/api/v1/auth",
    )


def _clear_auth_cookies(response: Response) -> None:
    response.delete_cookie("sentinel_access", path="/")
    response.delete_cookie("sentinel_refresh", path="/api/v1/auth")


def _client_ip_demo(request: Request) -> str:
    ip = request.client.host if request.client else "127.0.0.1"
    return ip[:45]


def _user_capabilities(db: Session, role: str) -> list[str]:
    rows = db.execute(select(RolePermission.perm_code).where(RolePermission.role_name == role)).scalars().all()
    return sorted(rows) if rows else sorted(ROLE_CAPABILITIES.get(role, set()))


@router.post("/login")
def login(payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)) -> dict[str, Any]:
    settings = get_settings()
    req_id = getattr(request.state, "request_id", "auth-login")
    ip_demo = _client_ip_demo(request)

    clean_identifier = payload.username.strip().lower()
    rate_limiter.check(f"login:{ip_demo}:{clean_identifier}", limit=settings.rate_limit_login_per_minute, window_seconds=60)

    user = db.execute(
        select(User).where((User.username == clean_identifier) | (User.email == clean_identifier))
    ).scalar_one_or_none()

    now = datetime.now(timezone.utc)
    if user and user.locked_until:
        locked_until = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=timezone.utc)
        if locked_until > now:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Account temporarily locked after repeated failed attempts. Retry shortly.",
            )

    if not user or not user.is_active or not verify_password(payload.password, user.password_hash):
        if user:
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= 5:
                user.locked_until = now + timedelta(minutes=2)
        db.add(
            LoginActivity(
                user_id=user.user_id if user else None,
                username_attempted=payload.username,
                success=False,
                failure_reason="Invalid credentials",
                ip_demo=ip_demo,
                location_bucket=payload.location_bucket,
                device_fingerprint=payload.device_fingerprint,
                is_new_device=False,
                is_simulation=True,
            )
        )
        record_audit_event(
            db,
            actor_id=user.user_id if user else "anonymous",
            actor_role=user.primary_role if user else "anonymous",
            action="auth.login.failed",
            resource_type="user",
            resource_id=payload.username,
            outcome="denied",
            request_id=req_id,
            source_ip_masked=ip_demo,
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")

    # Reset failed login counter
    user.failed_login_attempts = 0
    user.locked_until = None

    # Detect new device relative to user's prior successful logins
    prior_fps = db.execute(
        select(LoginActivity.device_fingerprint).where(
            LoginActivity.user_id == user.user_id, LoginActivity.success.is_(True)
        )
    ).scalars().all()
    is_new_device = bool(prior_fps) and payload.device_fingerprint not in set(prior_fps)

    # Check MFA enforcement policy
    mfa_policy_row = db.get(SystemSetting, "mfa_policy")
    policy_val = mfa_policy_row.value_json if mfa_policy_row else {}
    mfa_required = bool(user.mfa_enabled)

    jti = secrets.token_hex(16)
    session_rec = SessionRecord(
        user_id=user.user_id,
        refresh_token_hash="pending",
        device_label=payload.device_label,
        device_fingerprint=payload.device_fingerprint,
        ip_masked=ip_demo,
        location_bucket=payload.location_bucket,
        mfa_verified=not mfa_required,
        expires_at=now + timedelta(days=settings.refresh_token_expire_days),
    )
    db.add(session_rec)
    db.flush()

    refresh_token = create_refresh_token(user_id=user.user_id, session_id=session_rec.session_id, jti=jti)
    session_rec.refresh_token_hash = sha256_hex(refresh_token)

    db.add(
        LoginActivity(
            user_id=user.user_id,
            username_attempted=user.username,
            success=True,
            ip_demo=ip_demo,
            location_bucket=payload.location_bucket,
            device_fingerprint=payload.device_fingerprint,
            is_new_device=is_new_device,
            is_simulation=True,
        )
    )

    if mfa_required:
        record_audit_event(
            db,
            actor_id=user.user_id,
            actor_role=user.primary_role,
            action="auth.login.mfa_challenge",
            resource_type="session",
            resource_id=session_rec.session_id,
            outcome="pending",
            request_id=req_id,
            source_ip_masked=ip_demo,
        )
        db.commit()
        return {
            "mfa_required": True,
            "challenge_session_id": session_rec.session_id,
            "message": "Enter your 6-digit authenticator code or a single-use recovery code.",
        }

    access_token = create_access_token(
        user_id=user.user_id,
        username=user.username,
        role=user.primary_role,
        session_id=session_rec.session_id,
        mfa_verified=True,
    )
    _set_auth_cookies(response, access_token, refresh_token)

    record_audit_event(
        db,
        actor_id=user.user_id,
        actor_role=user.primary_role,
        action="auth.login.success",
        resource_type="session",
        resource_id=session_rec.session_id,
        outcome="success",
        request_id=req_id,
        source_ip_masked=ip_demo,
        metadata={"is_new_device": is_new_device, "role_policy_mfa": bool(policy_val.get(f"enforce_{user.primary_role}"))},
    )
    db.commit()

    cust = db.execute(select(Customer).where(Customer.user_id == user.user_id)).scalar_one_or_none()
    return {
        "mfa_required": False,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "user": {
            "user_id": user.user_id,
            "username": user.username,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.primary_role,
            "capabilities": _user_capabilities(db, user.primary_role),
            "mfa_enabled": user.mfa_enabled,
            "customer_id": cust.customer_id if cust else None,
        },
        "is_new_device_alert": is_new_device,
    }


@router.post("/mfa/verify-login")
def verify_mfa_login(
    payload: MfaLoginVerifyRequest, request: Request, response: Response, db: Session = Depends(get_db)
) -> dict[str, Any]:
    req_id = getattr(request.state, "request_id", "auth-mfa-verify")
    ip_demo = _client_ip_demo(request)
    rate_limiter.check(f"mfa:{payload.challenge_session_id}", limit=10, window_seconds=60)

    session_rec = db.get(SessionRecord, payload.challenge_session_id)
    if not session_rec or session_rec.is_revoked:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired MFA challenge")

    user = db.get(User, session_rec.user_id)
    if not user or not user.is_active or not user.mfa_secret_encrypted:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="MFA configuration unavailable")

    verified = verify_totp_code(user.mfa_secret_encrypted, payload.code)
    used_recovery = False

    if not verified and user.mfa_recovery_hashes_json:
        code_hash = sha256_hex(payload.code.strip().upper())
        if code_hash in user.mfa_recovery_hashes_json:
            verified = True
            used_recovery = True
            user.mfa_recovery_hashes_json = [h for h in user.mfa_recovery_hashes_json if h != code_hash]

    if not verified:
        record_audit_event(
            db,
            actor_id=user.user_id,
            actor_role=user.primary_role,
            action="auth.mfa.failed",
            resource_type="session",
            resource_id=session_rec.session_id,
            outcome="denied",
            request_id=req_id,
            source_ip_masked=ip_demo,
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authenticator or recovery code")

    session_rec.mfa_verified = True
    jti = secrets.token_hex(16)
    refresh_token = create_refresh_token(user_id=user.user_id, session_id=session_rec.session_id, jti=jti)
    session_rec.refresh_token_hash = sha256_hex(refresh_token)

    access_token = create_access_token(
        user_id=user.user_id,
        username=user.username,
        role=user.primary_role,
        session_id=session_rec.session_id,
        mfa_verified=True,
    )
    _set_auth_cookies(response, access_token, refresh_token)

    record_audit_event(
        db,
        actor_id=user.user_id,
        actor_role=user.primary_role,
        action="auth.mfa.verified",
        resource_type="session",
        resource_id=session_rec.session_id,
        outcome="success",
        request_id=req_id,
        source_ip_masked=ip_demo,
        metadata={"used_recovery_code": used_recovery},
    )
    db.commit()

    cust = db.execute(select(Customer).where(Customer.user_id == user.user_id)).scalar_one_or_none()
    return {
        "mfa_required": False,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "user": {
            "user_id": user.user_id,
            "username": user.username,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.primary_role,
            "capabilities": _user_capabilities(db, user.primary_role),
            "mfa_enabled": user.mfa_enabled,
            "customer_id": cust.customer_id if cust else None,
        },
    }


@router.post("/refresh")
def refresh_tokens(
    payload: RefreshRequest, request: Request, response: Response, db: Session = Depends(get_db)
) -> dict[str, Any]:
    raw_token = payload.refresh_token or request.cookies.get("sentinel_refresh")
    if not raw_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token required")

    try:
        claims = decode_refresh_token(raw_token)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token") from exc

    session_rec = db.get(SessionRecord, claims.get("sid"))
    if not session_rec or session_rec.is_revoked:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session revoked")

    presented_hash = sha256_hex(raw_token)
    if session_rec.refresh_token_hash != presented_hash:
        # Refresh token reuse detected -> revoke session immediately!
        session_rec.is_revoked = True
        session_rec.revoked_reason = "Refresh token reuse detected"
        record_audit_event(
            db,
            actor_id=session_rec.user_id,
            actor_role="unknown",
            action="auth.refresh.reuse_detected",
            resource_type="session",
            resource_id=session_rec.session_id,
            outcome="revoked",
            request_id=getattr(request.state, "request_id", "auth-refresh"),
        )
        db.commit()
        _clear_auth_cookies(response)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token reuse detected; session terminated")

    user = db.get(User, session_rec.user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User inactive")

    # Rotate refresh token
    new_jti = secrets.token_hex(16)
    new_refresh = create_refresh_token(user_id=user.user_id, session_id=session_rec.session_id, jti=new_jti)
    session_rec.refresh_token_hash = sha256_hex(new_refresh)
    session_rec.last_seen_at = datetime.now(timezone.utc)

    new_access = create_access_token(
        user_id=user.user_id,
        username=user.username,
        role=user.primary_role,
        session_id=session_rec.session_id,
        mfa_verified=session_rec.mfa_verified,
    )
    _set_auth_cookies(response, new_access, new_refresh)
    db.commit()
    return {"access_token": new_access, "refresh_token": new_refresh, "token_type": "bearer"}


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    session_rec = db.get(SessionRecord, principal.session_id)
    if session_rec:
        session_rec.is_revoked = True
        session_rec.revoked_reason = "User logout"
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="auth.logout",
        resource_type="session",
        resource_id=principal.session_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "auth-logout"),
    )
    db.commit()
    _clear_auth_cookies(response)
    return {"status": "logged_out"}


@router.get("/me")
def get_me(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)) -> dict[str, Any]:
    user = db.get(User, principal.user_id)
    return {
        "user_id": principal.user_id,
        "username": principal.username,
        "email": principal.email,
        "full_name": principal.full_name,
        "role": principal.role,
        "capabilities": sorted(principal.capabilities),
        "mfa_enabled": bool(user.mfa_enabled) if user else False,
        "customer_id": principal.customer_id,
        "session_id": principal.session_id,
    }


@router.post("/mfa/enroll")
def mfa_enroll(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)) -> dict[str, Any]:
    user = db.get(User, principal.user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    secret = generate_totp_secret()
    plain_codes, hashed_codes = generate_recovery_codes(6)
    user.mfa_secret_encrypted = encrypt_mfa_secret(secret)
    user.mfa_recovery_hashes_json = hashed_codes
    # Remains disabled until user confirms first valid TOTP code
    db.commit()
    return {
        "secret_manual_entry": secret,
        "otpauth_uri": get_totp_uri(secret, user.email),
        "recovery_codes_once": plain_codes,
        "notice": "Save these recovery codes now; they will not be displayed again.",
    }


@router.post("/mfa/confirm")
def mfa_confirm(
    payload: MfaConfirmRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = db.get(User, principal.user_id)
    if not user or not user.mfa_secret_encrypted:
        raise HTTPException(status_code=400, detail="Start MFA enrollment first")
    if not verify_totp_code(user.mfa_secret_encrypted, payload.code):
        raise HTTPException(status_code=400, detail="Invalid authenticator code")
    user.mfa_enabled = True
    sess = db.get(SessionRecord, principal.session_id)
    if sess:
        sess.mfa_verified = True
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="auth.mfa.enabled",
        resource_type="user",
        resource_id=principal.user_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "mfa-confirm"),
    )
    db.commit()
    return {"mfa_enabled": True}


@router.post("/mfa/disable")
def mfa_disable(
    payload: MfaDisableRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user = db.get(User, principal.user_id)
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Password verification failed")
    if user.mfa_secret_encrypted and not verify_totp_code(user.mfa_secret_encrypted, payload.code):
        raise HTTPException(status_code=400, detail="Invalid authenticator code")
    user.mfa_enabled = False
    user.mfa_secret_encrypted = None
    user.mfa_recovery_hashes_json = None
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="auth.mfa.disabled",
        resource_type="user",
        resource_id=principal.user_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "mfa-disable"),
    )
    db.commit()
    return {"mfa_enabled": False}


@router.get("/sessions")
def list_own_sessions(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    sessions = (
        db.execute(
            select(SessionRecord)
            .where(SessionRecord.user_id == principal.user_id)
            .order_by(desc(SessionRecord.created_at))
        )
        .scalars()
        .all()
    )
    return [
        {
            "session_id": s.session_id,
            "device_label": s.device_label,
            "device_fingerprint": s.device_fingerprint,
            "ip_masked": s.ip_masked,
            "location_bucket": s.location_bucket,
            "is_current": s.session_id == principal.session_id,
            "is_revoked": s.is_revoked,
            "revoked_reason": s.revoked_reason,
            "created_at": s.created_at.isoformat(),
            "last_seen_at": s.last_seen_at.isoformat(),
            "expires_at": s.expires_at.isoformat(),
        }
        for s in sessions
    ]


@router.delete("/sessions/{session_id}")
def revoke_own_session(
    session_id: str,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    sess = db.get(SessionRecord, session_id)
    if not sess or sess.user_id != principal.user_id:
        raise HTTPException(status_code=404, detail="Session not found")
    sess.is_revoked = True
    sess.revoked_reason = "Revoked by user from security centre"
    record_audit_event(
        db,
        actor_id=principal.user_id,
        actor_role=principal.role,
        action="auth.session.revoked_own",
        resource_type="session",
        resource_id=session_id,
        outcome="success",
        request_id=getattr(request.state, "request_id", "session-revoke"),
    )
    db.commit()
    return {"status": "revoked", "session_id": session_id}


@router.post("/recovery-request")
def request_account_recovery(payload: RecoveryRequest, request: Request, db: Session = Depends(get_db)) -> dict[str, str]:
    rate_limiter.check(f"recovery:{_client_ip_demo(request)}", limit=5, window_seconds=60)
    record_audit_event(
        db,
        actor_id="anonymous",
        actor_role="anonymous",
        action="auth.recovery.requested",
        resource_type="account",
        resource_id=sha256_hex(payload.email.lower())[:16],
        outcome="accepted",
        request_id=getattr(request.state, "request_id", "recovery"),
    )
    db.commit()
    return {
        "status": "accepted",
        "message": "If an active prototype account matches that email, recovery instructions are logged for administrator review.",
    }
