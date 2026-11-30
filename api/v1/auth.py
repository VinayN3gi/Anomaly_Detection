"""Authentication, Token Management & Admin User Management Endpoints (Phase 9)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from api.auth_repository import (
    AuthRepository,
    UserAlreadyExistsError,
    UserNotFoundError,
)
from api.auth_security import (
    AuthPrincipal,
    TokenValidationError,
    VALID_ROLES,
    create_jwt_token,
    decode_jwt_token,
    hash_password,
    verify_password,
)
from api.dependencies import (
    get_auth_repository,
    get_strict_principal,
    rate_limit_dependency,
    require_roles,
)

auth_router = APIRouter(prefix="/auth", tags=["Authentication"])
users_router = APIRouter(prefix="/users", tags=["User Management"])


class UserRegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern="^[a-zA-Z0-9_.-]+$")
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=8, max_length=128)


class UserLoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class RefreshTokenRequest(BaseModel):
    refresh_token: str = Field(..., min_length=10)


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in_seconds: int
    role: str


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str
    role: str
    is_active: bool
    created_at: datetime
    updated_at: datetime


class UserUpdateRequest(BaseModel):
    role: str | None = Field(default=None)
    is_active: bool | None = Field(default=None)


@auth_router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new platform user (default role: USER)",
    dependencies=[
        Depends(rate_limit_dependency("auth_register", "RATE_LIMIT_REGISTER_PER_MIN"))
    ],
)
async def register_user(
    payload: UserRegisterRequest,
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Register a user with Argon2 password hashing. The first account bootstraps ADMIN."""
    if "@" not in payload.email or "." not in payload.email.split("@")[-1]:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid email address format.",
        )
    try:
        hashed = hash_password(payload.password)
        role = "ADMIN" if await auth_repo.count_users() == 0 else "USER"
        user = await auth_repo.create_user(
            username=payload.username,
            email=payload.email,
            hashed_password=hashed,
            role=role,
        )
        return user
    except UserAlreadyExistsError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail=str(exc)
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc


@auth_router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate user and issue JWT access + refresh tokens",
    dependencies=[
        Depends(rate_limit_dependency("auth_login", "RATE_LIMIT_LOGIN_PER_MIN"))
    ],
)
async def login_user(
    payload: UserLoginRequest,
    request: Request,
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Verify credentials and return signed HS256 JWT access and refresh tokens."""
    user = await auth_repo.get_user_by_username(payload.username)
    if user is None or not verify_password(payload.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled.",
        )

    access_tok, _, access_exp = create_jwt_token(
        subject=user.username, user_id=user.id, role=user.role, token_type="access"
    )
    refresh_tok, _, _ = create_jwt_token(
        subject=user.username, user_id=user.id, role=user.role, token_type="refresh"
    )
    ttl = max(1, int((access_exp - datetime.now(timezone.utc)).total_seconds()))

    await auth_repo.record_audit_log(
        action="USER_LOGIN",
        resource_type="user",
        resource_id=str(user.id),
        user_id=user.id,
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
    )
    return TokenResponse(
        access_token=access_tok,
        refresh_token=refresh_tok,
        expires_in_seconds=ttl,
        role=user.role,
    )


@auth_router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Exchange a valid refresh token for a new access token",
)
async def refresh_access_token(
    payload: RefreshTokenRequest,
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    """Validate refresh token (including revocation check) and issue new access token."""
    try:
        claims = decode_jwt_token(payload.refresh_token, expected_type="refresh")
    except TokenValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)
        ) from exc

    jti = str(claims.get("jti") or "")
    if jti and await auth_repo.is_token_revoked(jti):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has been revoked.",
        )

    user = await auth_repo.get_user_by_id(int(claims["uid"]))
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive or missing.",
        )

    access_tok, _, access_exp = create_jwt_token(
        subject=user.username, user_id=user.id, role=user.role, token_type="access"
    )
    ttl = max(1, int((access_exp - datetime.now(timezone.utc)).total_seconds()))
    return TokenResponse(
        access_token=access_tok,
        refresh_token=payload.refresh_token,
        expires_in_seconds=ttl,
        role=user.role,
    )


@auth_router.post(
    "/logout",
    summary="Revoke current JWT access token (and optional refresh token)",
)
async def logout_user(
    payload: RefreshTokenRequest | None = None,
    principal: AuthPrincipal = Depends(get_strict_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> dict[str, str]:
    """Revoke current access token JTI so it cannot be reused."""
    if principal.jti and principal.exp:
        await auth_repo.revoke_token(
            jti=principal.jti,
            token_type="access",
            user_id=principal.user_id,
            expires_at=principal.exp,
        )
    if payload is not None:
        try:
            ref_claims = decode_jwt_token(
                payload.refresh_token, expected_type="refresh"
            )
            await auth_repo.revoke_token(
                jti=str(ref_claims["jti"]),
                token_type="refresh",
                user_id=principal.user_id,
                expires_at=datetime.fromtimestamp(
                    float(ref_claims["exp"]), tz=timezone.utc
                ),
            )
        except TokenValidationError:
            pass
    return {"status": "logged_out"}


@auth_router.get(
    "/me",
    response_model=UserResponse,
    summary="Retrieve authenticated user profile",
)
async def get_my_profile(
    principal: AuthPrincipal = Depends(get_strict_principal),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    if principal.user_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Service token does not have a user profile.",
        )
    user = await auth_repo.get_user_by_id(principal.user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found.")
    return user


# ---------------------------------------------------------------------------
# Admin User Management (/api/v1/users)
# ---------------------------------------------------------------------------


@users_router.get(
    "",
    response_model=list[UserResponse],
    summary="List all registered users (ADMIN only)",
)
async def list_users(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _: AuthPrincipal = Depends(require_roles("ADMIN", strict=True)),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    return await auth_repo.list_users(limit=limit, offset=offset)


@users_router.patch(
    "/{user_id}",
    response_model=UserResponse,
    summary="Update user role or active status (ADMIN only)",
)
async def update_user(
    user_id: int,
    payload: UserUpdateRequest,
    _: AuthPrincipal = Depends(require_roles("ADMIN", strict=True)),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> Any:
    if payload.role is not None and payload.role.upper() not in VALID_ROLES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Role must be one of {VALID_ROLES}.",
        )
    try:
        return await auth_repo.update_user_role_or_status(
            user_id=user_id, role=payload.role, is_active=payload.is_active
        )
    except UserNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
