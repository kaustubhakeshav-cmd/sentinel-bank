"""FastAPI authentication, RBAC, and ownership dependencies."""

from __future__ import annotations

from datetime import datetime, timezone
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials
import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.rbac import Principal, ROLE_CAPABILITIES, bearer_scheme, extract_token_from_request
from app.core.security import decode_access_token
from app.db.models import Customer, RolePermission, SessionRecord, User
from app.db.session import get_db


def _load_role_capabilities(db: Session, role_name: str) -> set[str]:
    rows = db.execute(select(RolePermission.perm_code).where(RolePermission.role_name == role_name)).scalars().all()
    if rows:
        return set(rows)
    return set(ROLE_CAPABILITIES.get(role_name, set()))


def get_current_principal(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> Principal:
    token = extract_token_from_request(request, creds)
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")

    try:
        payload = decode_access_token(token)
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Access token expired") from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid access token") from exc

    user_id = payload.get("sub")
    session_id = payload.get("sid")
    if not user_id or not session_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed session claims")

    user = db.get(User, user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account inactive or missing")

    session_rec = db.get(SessionRecord, session_id)
    now = datetime.now(timezone.utc)
    if not session_rec or session_rec.is_revoked:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session has been revoked")

    exp = session_rec.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp <= now:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired")

    # Enforce MFA completion when MFA is enabled on the account
    if user.mfa_enabled and not session_rec.mfa_verified:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="MFA challenge required")

    session_rec.last_seen_at = now
    db.commit()

    caps = _load_role_capabilities(db, user.primary_role)
    cust = db.execute(select(Customer).where(Customer.user_id == user.user_id)).scalar_one_or_none()

    return Principal(
        user_id=user.user_id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        role=user.primary_role,
        capabilities=caps,
        session_id=session_rec.session_id,
        mfa_verified=session_rec.mfa_verified,
        customer_id=cust.customer_id if cust else None,
    )


def require_capability(capability: str):
    def _dep(principal: Principal = Depends(get_current_principal)) -> Principal:
        if capability not in principal.capabilities:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required capability: {capability}",
            )
        return principal

    return _dep


def require_roles(*roles: str):
    def _dep(principal: Principal = Depends(get_current_principal)) -> Principal:
        if principal.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role permissions for this resource",
            )
        return principal

    return _dep
