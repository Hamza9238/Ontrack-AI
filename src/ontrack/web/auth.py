"""Authentication, password hashing (PBKDF2-HMAC-SHA256), JWT lifecycle, revocation, and RBAC."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets
from typing import Any
import uuid

import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from ontrack.web.config import WebSettings
from ontrack.web.database import RevokedTokenModel, UserModel

PBKDF2_ITERATIONS = 200_000
VALID_ROLES = frozenset({"admin", "member", "viewer"})


def hash_password(password: str) -> str:
    """Hash a plaintext password using PBKDF2-HMAC-SHA256 with a 16-byte random salt."""
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        PBKDF2_ITERATIONS,
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification of a password against a stored PBKDF2-HMAC-SHA256 hash."""
    try:
        scheme, iter_str, salt_hex, expected_hex = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt_hex),
            iterations,
        )
        return hmac.compare_digest(dk.hex(), expected_hex)
    except (ValueError, TypeError):
        return False


def create_token(
    *,
    user: UserModel,
    token_type: str,
    settings: WebSettings,
) -> tuple[str, str, datetime]:
    """Mint a signed HS256 JWT (access or refresh) with unique jti and explicit expiration."""
    now = datetime.now(timezone.utc)
    ttl_min = (
        settings.access_token_ttl_minutes
        if token_type == "access"
        else settings.refresh_token_ttl_minutes
    )
    exp = now + timedelta(minutes=ttl_min)
    jti = uuid.uuid4().hex
    payload: dict[str, Any] = {
        "sub": user.id,
        "email": user.email,
        "role": user.role,
        "type": token_type,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    encoded = jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    return encoded, jti, exp


def decode_and_verify_token(
    token: str,
    *,
    expected_type: str,
    settings: WebSettings,
    db: Session,
) -> dict[str, Any]:
    """Verify JWT signature, pinned algorithm, expiration, token type, and revocation status."""
    payload = jwt.decode(
        token,
        settings.jwt_secret,
        algorithms=[settings.jwt_algorithm],
        options={"require": ["sub", "exp", "jti", "type", "role"]},
    )
    if payload.get("type") != expected_type:
        raise jwt.InvalidTokenError(f"Expected {expected_type} token.")

    jti = str(payload["jti"])
    revoked = db.scalar(select(RevokedTokenModel.jti).where(RevokedTokenModel.jti == jti))
    if revoked is not None:
        raise jwt.InvalidTokenError("Token has been revoked.")
    return payload


def revoke_token(
    *,
    jti: str,
    user_id: str,
    exp_timestamp: int,
    db: Session,
) -> None:
    """Persist a revoked token JTI so logged-out or rotated tokens cannot be replayed."""
    existing = db.get(RevokedTokenModel, jti)
    if existing is not None:
        return
    db.add(
        RevokedTokenModel(
            jti=jti,
            user_id=user_id,
            expires_at=datetime.fromtimestamp(exp_timestamp, tz=timezone.utc),
        )
    )
    db.commit()
