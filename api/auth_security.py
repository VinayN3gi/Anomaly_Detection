"""Argon2 Password Hashing and RFC-7519 HS256 JWT Authentication (Phase 9)."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from typing import Any
import uuid

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

import config

VALID_ROLES: tuple[str, ...] = ("ADMIN", "USER", "VIEWER")

_password_hasher = PasswordHasher()


class TokenValidationError(ValueError):
    """Raised when a JWT token is malformed, expired, or has an invalid signature."""


@dataclass
class AuthPrincipal:
    """Authenticated caller identity attached to request state."""

    user_id: int | None
    username: str
    role: str  # ADMIN | USER | VIEWER
    auth_method: str  # "jwt" | "service_token" | "anonymous"
    jti: str | None = None
    exp: datetime | None = None


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    if len(plain_password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against an Argon2 hash."""
    try:
        return bool(_password_hasher.verify(hashed_password, plain_password))
    except (VerifyMismatchError, Exception):
        return False


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def create_jwt_token(
    subject: str | None = None,
    user_id: int | None = None,
    role: str = "USER",
    token_type: str = "access",
    expires_delta: timedelta | None = None,
    **legacy_kwargs: Any,
) -> tuple[str, str, datetime]:
    """Create a signed HS256 JWT token, returning (token, jti, expires_at)."""
    if config.JWT_ALGORITHM.upper() != "HS256":
        raise ValueError("JWT_ALGORITHM must be HS256.")
    if subject is None:
        subject = legacy_kwargs.pop("username", None)
    if user_id is None:
        user_id = legacy_kwargs.pop("subject_user_id", None)
    expires_in_seconds = legacy_kwargs.pop("expires_in_seconds", None)
    if subject is None or user_id is None:
        raise TypeError("subject/username and user_id/subject_user_id are required")

    now = datetime.now(timezone.utc)
    if expires_delta is None and expires_in_seconds is not None:
        expires_delta = timedelta(seconds=int(expires_in_seconds))
    elif expires_delta is None:
        if token_type == "refresh":
            expires_delta = timedelta(days=config.JWT_REFRESH_TOKEN_EXPIRE_DAYS)
        else:
            expires_delta = timedelta(minutes=config.JWT_ACCESS_TOKEN_EXPIRE_MINUTES)

    exp_dt = now + expires_delta
    jti = uuid.uuid4().hex
    header = {"alg": config.JWT_ALGORITHM, "typ": "JWT"}
    payload = {
        "sub": subject,
        "uid": user_id,
        "role": role.upper(),
        "type": token_type,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(exp_dt.timestamp()),
    }

    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(
        config.JWT_SECRET_KEY.encode("utf-8"), signing_input, hashlib.sha256
    ).digest()
    token = f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"
    return token, jti, exp_dt


def decode_jwt_token(
    token: str,
    expected_type: str | None = "access",
) -> dict[str, Any]:
    """Verify signature, expiration, and token type, returning decoded claims."""
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenValidationError("Malformed JWT token.")

    h_b64, p_b64, s_b64 = parts
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    expected_sig = hmac.new(
        config.JWT_SECRET_KEY.encode("utf-8"), signing_input, hashlib.sha256
    ).digest()
    try:
        actual_sig = _b64url_decode(s_b64)
    except Exception as exc:
        raise TokenValidationError("Invalid JWT signature encoding.") from exc

    if not hmac.compare_digest(actual_sig, expected_sig):
        raise TokenValidationError("Invalid JWT signature.")

    try:
        header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
        claims = json.loads(_b64url_decode(p_b64).decode("utf-8"))
    except Exception as exc:
        raise TokenValidationError("Invalid JWT payload.") from exc

    if header.get("alg") != config.JWT_ALGORITHM:
        raise TokenValidationError("Unsupported JWT algorithm.")

    exp_ts = claims.get("exp")
    if exp_ts is None or datetime.now(timezone.utc).timestamp() >= float(exp_ts):
        raise TokenValidationError("JWT token has expired.")

    if expected_type is not None and claims.get("type") != expected_type:
        raise TokenValidationError(f"Expected '{expected_type}' token.")

    return claims
