"""Asynchronous Repository for Users, Token Revocation, Audit Logs & Ownership."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from anomaly_detection.utils import ensure_utc
from database.connection import (
    create_async_db_engine,
    get_async_session,
    get_global_async_sessionmaker,
)
from database.models import AuditLog, Base, RevokedToken, User, Website


class UserAlreadyExistsError(ValueError):
    """Raised when username or email is already registered."""


class UserNotFoundError(LookupError):
    """Raised when a user record does not exist."""


class AuthRepository:
    """Async persistence for Phase 9 users, revoked tokens, audit logs, and ownership."""

    def __init__(
        self,
        engine: AsyncEngine | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        db_url_or_path: str | Path | None = None,
    ) -> None:
        if session_factory is not None:
            self.session_factory = session_factory
            self.engine = engine
        elif engine is not None:
            self.engine = engine
            self.session_factory = async_sessionmaker(
                bind=engine,
                class_=AsyncSession,
                expire_on_commit=False,
                autoflush=False,
            )
        elif db_url_or_path is not None:
            self.engine = create_async_db_engine(db_url_or_path)
            self.session_factory = async_sessionmaker(
                bind=self.engine,
                class_=AsyncSession,
                expire_on_commit=False,
                autoflush=False,
            )
        else:
            self.engine = None
            self.session_factory = get_global_async_sessionmaker()

    async def init_tables(self) -> None:
        if self.engine is not None:
            async with self.engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

    async def count_users(self) -> int:
        async with get_async_session(self.session_factory) as session:
            from sqlalchemy import func

            result = await session.execute(select(func.count()).select_from(User))
            return int(result.scalar_one())

    async def create_user(
        self,
        username: str,
        email: str,
        hashed_password: str,
        role: str = "USER",
    ) -> User:
        async with get_async_session(self.session_factory) as session:
            user = User(
                username=username.strip(),
                email=email.strip().lower(),
                hashed_password=hashed_password,
                role=role.upper(),
                is_active=True,
            )
            session.add(user)
            try:
                await session.commit()
            except IntegrityError as exc:
                await session.rollback()
                raise UserAlreadyExistsError(
                    "Username or email is already registered."
                ) from exc
            await session.refresh(user)
            return user

    async def get_user_by_username(self, username: str) -> User | None:
        async with get_async_session(self.session_factory) as session:
            stmt = select(User).where(User.username == username.strip())
            return (await session.execute(stmt)).scalar_one_or_none()

    async def get_user_by_id(self, user_id: int) -> User | None:
        async with get_async_session(self.session_factory) as session:
            return await session.get(User, user_id)

    async def list_users(self, limit: int = 100, offset: int = 0) -> list[User]:
        async with get_async_session(self.session_factory) as session:
            stmt = select(User).order_by(User.id).limit(limit).offset(offset)
            return list((await session.execute(stmt)).scalars().all())

    async def update_user_role_or_status(
        self,
        user_id: int,
        role: str | None = None,
        is_active: bool | None = None,
    ) -> User:
        async with get_async_session(self.session_factory) as session:
            user = await session.get(User, user_id)
            if user is None:
                raise UserNotFoundError(f"User ID {user_id} not found.")
            if role is not None:
                user.role = role.upper()
            if is_active is not None:
                user.is_active = bool(is_active)
            user.updated_at = datetime.now(timezone.utc)
            await session.commit()
            await session.refresh(user)
            return user

    async def revoke_token(
        self,
        jti: str,
        token_type: str,
        user_id: int | None,
        expires_at: datetime,
    ) -> None:
        async with get_async_session(self.session_factory) as session:
            existing = (
                await session.execute(
                    select(RevokedToken.id).where(RevokedToken.jti == jti)
                )
            ).scalar_one_or_none()
            if existing is not None:
                return
            session.add(
                RevokedToken(
                    jti=jti,
                    token_type=token_type,
                    user_id=user_id,
                    expires_at=ensure_utc(expires_at),
                )
            )
            await session.commit()

    async def is_token_revoked(self, jti: str) -> bool:
        async with get_async_session(self.session_factory) as session:
            stmt = select(RevokedToken.id).where(RevokedToken.jti == jti)
            return (await session.execute(stmt)).scalar_one_or_none() is not None

    async def set_website_owner(self, website_id: int, owner_id: int) -> None:
        async with get_async_session(self.session_factory) as session:
            site = await session.get(Website, website_id)
            if site is not None:
                site.owner_id = owner_id
                await session.commit()

    async def get_website_owner_id(self, website_id: int) -> tuple[bool, int | None]:
        """Return (exists, owner_id) for ownership / IDOR enforcement."""
        async with get_async_session(self.session_factory) as session:
            site = await session.get(Website, website_id)
            if site is None:
                return False, None
            return True, site.owner_id

    async def list_owned_website_ids(self, owner_id: int) -> list[int]:
        async with get_async_session(self.session_factory) as session:
            stmt = select(Website.id).where(Website.owner_id == owner_id)
            return list((await session.execute(stmt)).scalars().all())

    async def record_audit_log(
        self,
        action: str,
        resource_type: str,
        resource_id: str | None = None,
        user_id: int | None = None,
        request_id: str | None = None,
        status_code: int = 200,
        ip_address: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        async with get_async_session(self.session_factory) as session:
            session.add(
                AuditLog(
                    request_id=request_id,
                    user_id=user_id,
                    action=action,
                    resource_type=resource_type,
                    resource_id=resource_id,
                    status_code=status_code,
                    ip_address=ip_address,
                    details=details or {},
                )
            )
            await session.commit()
