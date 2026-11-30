"""FastAPI Security, RBAC, Ownership & Rate-Limit Dependencies (Phase 9)."""

from __future__ import annotations

import hmac
from typing import Any, Callable

from fastapi import Depends, Header, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

import config
from api.auth_repository import AuthRepository
from api.auth_security import (
    AuthPrincipal,
    TokenValidationError,
    decode_jwt_token,
)
from api.rate_limit import apply_rate_limit

bearer_scheme = HTTPBearer(auto_error=False)

_auth_repository: AuthRepository | None = None


def set_auth_repository(repo: AuthRepository) -> None:
    """Bind shared AuthRepository instance (used by app lifespan & tests)."""
    global _auth_repository
    _auth_repository = repo


def get_auth_repository() -> AuthRepository:
    """Return shared AuthRepository, creating a default instance if needed."""
    global _auth_repository
    if _auth_repository is None:
        _auth_repository = AuthRepository()
    return _auth_repository


async def _resolve_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
    x_chaos_token: str | None,
    auth_repo: AuthRepository,
    strict: bool,
) -> AuthPrincipal:
    # 1. Service token (X-Chaos-Token or Bearer <CHAOS_API_TOKEN>)
    if x_chaos_token and hmac.compare_digest(
        x_chaos_token.strip(), config.CHAOS_API_TOKEN
    ):
        principal = AuthPrincipal(
            user_id=None,
            username="service-admin",
            role="ADMIN",
            auth_method="service_token",
        )
        request.state.principal = principal
        return principal

    if credentials and credentials.credentials:
        raw_token = credentials.credentials.strip()
        if hmac.compare_digest(raw_token, config.CHAOS_API_TOKEN):
            principal = AuthPrincipal(
                user_id=None,
                username="service-admin",
                role="ADMIN",
                auth_method="service_token",
            )
            request.state.principal = principal
            return principal

        # 2. JWT Bearer token validation + revocation check
        try:
            claims = decode_jwt_token(raw_token, expected_type="access")
        except TokenValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        jti = claims.get("jti")
        if jti and await auth_repo.is_token_revoked(str(jti)):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token has been revoked.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        uid = int(claims["uid"])
        user = await auth_repo.get_user_by_id(uid)
        if user is None or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User account is inactive or does not exist.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        from datetime import datetime, timezone

        principal = AuthPrincipal(
            user_id=user.id,
            username=user.username,
            role=user.role.upper(),
            auth_method="jwt",
            jti=str(jti) if jti else None,
            exp=datetime.fromtimestamp(float(claims["exp"]), tz=timezone.utc),
        )
        request.state.principal = principal
        return principal

    if x_chaos_token:
        raise HTTPException(
            status_code=(
                status.HTTP_403_FORBIDDEN
                if strict
                else status.HTTP_401_UNAUTHORIZED
            ),
            detail="Invalid authentication token.",
        )

    if strict or config.AUTH_REQUIRED:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Backward-compatible legacy mode when AUTH_REQUIRED=false and no token sent
    principal = AuthPrincipal(
        user_id=None,
        username="anonymous",
        role="ADMIN",
        auth_method="anonymous",
    )
    request.state.principal = principal
    return principal


async def get_strict_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    x_chaos_token: str | None = Header(default=None),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> AuthPrincipal:
    """Require valid JWT or service token regardless of AUTH_REQUIRED setting."""
    return await _resolve_principal(
        request, credentials, x_chaos_token, auth_repo, strict=True
    )


async def get_current_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    x_chaos_token: str | None = Header(default=None),
    auth_repo: AuthRepository = Depends(get_auth_repository),
) -> AuthPrincipal:
    """Enforce JWT/token when provided or when AUTH_REQUIRED=true."""
    return await _resolve_principal(
        request, credentials, x_chaos_token, auth_repo, strict=False
    )


def require_roles(*allowed_roles: str, strict: bool = False) -> Callable[..., Any]:
    """Dependency factory enforcing RBAC roles (`ADMIN`, `USER`, `VIEWER`)."""
    allowed = {r.upper() for r in allowed_roles}
    dep = get_strict_principal if strict else get_current_principal

    async def _role_checker(
        principal: AuthPrincipal = Depends(dep),
    ) -> AuthPrincipal:
        if principal.role.upper() not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Insufficient permissions: role '{principal.role}' "
                    f"requires one of {sorted(allowed)}."
                ),
            )
        return principal

    return _role_checker


async def verify_website_access(
    website_id: int,
    principal: AuthPrincipal,
    auth_repo: AuthRepository,
) -> None:
    """Prevent IDOR by verifying website exists and principal owns it (unless ADMIN)."""
    exists, owner_id = await auth_repo.get_website_owner_id(website_id)
    if not exists:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Website with ID {website_id} not found.",
        )
    if principal.role.upper() == "ADMIN":
        return
    if principal.user_id is None or owner_id != principal.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: you do not have access to this website resource.",
        )


def rate_limit_dependency(scope: str, limit_attr: str) -> Callable[..., Any]:
    """Dependency factory applying configurable per-IP / per-user rate limiting."""

    async def _limiter(
        request: Request,
        response: Response,
    ) -> None:
        principal = getattr(request.state, "principal", None)
        uid = getattr(principal, "user_id", None) if principal else None
        limit_val = int(getattr(config, limit_attr))
        apply_rate_limit(
            request=request,
            response=response,
            scope=scope,
            limit=limit_val,
            user_id=uid,
        )

    return _limiter
