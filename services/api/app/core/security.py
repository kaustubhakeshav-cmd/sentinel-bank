"""Security primitives: Argon2id passwords, encrypted TOTP secrets, JWT + refresh rotation, CSRF."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import jwt
import pyotp

from app.core.config import get_settings

password_hasher = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)


def hash_password(plain_password: str) -> str:
    return password_hasher.hash(plain_password)


def verify_password(plain_password: str, stored_hash: str) -> bool:
    try:
        return password_hasher.verify(stored_hash, plain_password)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def sha256_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _mfa_key_bytes() -> bytes:
    settings = get_settings()
    # Derive dedicated subkey distinct from JWT signing key
    return hashlib.sha256(f"mfa-at-rest:{settings.jwt_secret_key}".encode("utf-8")).digest()


def encrypt_mfa_secret(secret: str) -> str:
    """Encrypt TOTP seed at rest using authenticated stream XOR + HMAC-SHA256 tag."""
    key = _mfa_key_bytes()
    nonce = secrets.token_bytes(16)
    plain = secret.encode("utf-8")
    pad = hashlib.sha256(key + nonce).digest()
    cipher = bytes(b ^ pad[i % len(pad)] for i, b in enumerate(plain))
    tag = hmac.new(key, nonce + cipher, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(nonce + tag + cipher).decode("ascii")


def decrypt_mfa_secret(token: str) -> str:
    key = _mfa_key_bytes()
    raw = base64.urlsafe_b64decode(token.encode("ascii"))
    nonce, tag, cipher = raw[:16], raw[16:48], raw[48:]
    expected_tag = hmac.new(key, nonce + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("MFA secret integrity verification failed")
    pad = hashlib.sha256(key + nonce).digest()
    plain = bytes(b ^ pad[i % len(pad)] for i, b in enumerate(cipher))
    return plain.decode("utf-8")


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def get_totp_uri(secret: str, account_email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=account_email, issuer_name="SENTINEL BANK (Prototype)")


def verify_totp_code(encrypted_secret: str, code: str) -> bool:
    try:
        secret = decrypt_mfa_secret(encrypted_secret)
        totp = pyotp.TOTP(secret)
        return bool(totp.verify(code.strip(), valid_window=1))
    except Exception:
        return False


def generate_recovery_codes(count: int = 6) -> tuple[list[str], list[str]]:
    """Return (plaintext_codes_shown_once, hashed_codes_for_storage)."""
    plain = [f"SB-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}" for _ in range(count)]
    hashed = [sha256_hex(c) for c in plain]
    return plain, hashed


def create_access_token(
    *,
    user_id: str,
    username: str,
    role: str,
    session_id: str,
    mfa_verified: bool,
) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": user_id,
        "username": username,
        "role": role,
        "sid": session_id,
        "mfa": mfa_verified,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.access_token_expire_minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def create_refresh_token(*, user_id: str, session_id: str, jti: str) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "sid": session_id,
        "jti": jti,
        "type": "refresh",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(days=settings.refresh_token_expire_days)).timestamp()),
    }
    return jwt.encode(payload, settings.jwt_refresh_secret_key, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    payload = jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])
    if payload.get("type") != "access":
        raise jwt.InvalidTokenError("Invalid token type")
    return payload


def decode_refresh_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    payload = jwt.decode(token, settings.jwt_refresh_secret_key, algorithms=[settings.jwt_algorithm])
    if payload.get("type") != "refresh":
        raise jwt.InvalidTokenError("Invalid refresh token type")
    return payload
