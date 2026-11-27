"""Asynchronous Database Connection and Engine Management for SQLAlchemy.

Provides asyncpg-powered PostgreSQL/TimescaleDB connectivity, connection pooling,
async session management, connection health validation, and lifecycle hooks.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
import logging
from pathlib import Path
from typing import AsyncGenerator

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool, QueuePool, StaticPool

import config
from database.models import Base

logger = logging.getLogger("aiops.database.connection")

# Global singleton engine and sessionmaker instances
_async_engine: AsyncEngine | None = None
_async_sessionmaker: async_sessionmaker[AsyncSession] | None = None


def create_async_db_engine(
    db_url_or_path: str | Path | None = None,
    pool_size: int | None = None,
    max_overflow: int | None = None,
    pool_timeout: float | None = None,
    pool_recycle: int | None = None,
) -> AsyncEngine:
    """Create an asynchronous SQLAlchemy engine with robust connection pooling.

    Args:
        db_url_or_path: Optional custom URL or file path.
        pool_size: Connection pool size for PostgreSQL.
        max_overflow: Maximum overflow connections beyond pool size.
        pool_timeout: Seconds to wait before giving up on obtaining a pool connection.
        pool_recycle: Seconds after which idle connections are recycled.

    Returns:
        Configured AsyncEngine.
    """
    if db_url_or_path is None:
        raw_url = config.DATABASE_URL
    elif isinstance(db_url_or_path, Path) or (
        isinstance(db_url_or_path, str) and not ("://" in db_url_or_path)
    ):
        p = Path(db_url_or_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        raw_url = f"sqlite:///{p}"
    else:
        raw_url = str(db_url_or_path)

    async_url = config.get_async_database_url(raw_url)

    # Dialect-specific pooling and connection configurations
    if async_url.startswith("postgresql+asyncpg://"):
        engine = create_async_engine(
            async_url,
            poolclass=QueuePool,
            pool_size=pool_size or config.DB_POOL_SIZE,
            max_overflow=max_overflow or config.DB_MAX_OVERFLOW,
            pool_timeout=pool_timeout or config.DB_POOL_TIMEOUT,
            pool_recycle=pool_recycle or config.DB_POOL_RECYCLE,
            pool_pre_ping=True,
            echo=False,
        )
    elif ":memory:" in async_url:
        engine = create_async_engine(
            async_url,
            poolclass=StaticPool,
            connect_args={"check_same_thread": False},
            echo=False,
        )
    elif async_url.startswith("sqlite+aiosqlite://"):
        engine = create_async_engine(
            async_url,
            connect_args={"check_same_thread": False, "timeout": 30.0},
            poolclass=NullPool,
            echo=False,
        )
    else:
        engine = create_async_engine(
            async_url,
            pool_pre_ping=True,
            echo=False,
        )

    logger.info(
        "Created asynchronous database engine for dialect '%s'.",
        engine.dialect.name,
    )
    return engine


def get_global_async_engine() -> AsyncEngine:
    """Retrieve or initialize the global singleton AsyncEngine."""
    global _async_engine
    if _async_engine is None:
        _async_engine = create_async_db_engine()
    return _async_engine


def get_global_async_sessionmaker(
    engine: AsyncEngine | None = None,
) -> async_sessionmaker[AsyncSession]:
    """Retrieve or initialize the global singleton async sessionmaker."""
    global _async_sessionmaker
    target_engine = engine or get_global_async_engine()
    if _async_sessionmaker is None or engine is not None:
        _async_sessionmaker = async_sessionmaker(
            bind=target_engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return _async_sessionmaker


@asynccontextmanager
async def get_async_session(
    sessionmaker_instance: async_sessionmaker[AsyncSession] | None = None,
) -> AsyncGenerator[AsyncSession, None]:
    """Asynchronous context manager yielding a transactional database session."""
    maker = sessionmaker_instance or get_global_async_sessionmaker()
    session = maker()
    try:
        yield session
    except Exception as exc:
        await session.rollback()
        logger.error("Database transaction rolled back due to error: %s", exc)
        raise
    finally:
        await session.close()


async def validate_connection(engine: AsyncEngine | None = None) -> bool:
    """Validate database connectivity and roundtrip execution.

    Args:
        engine: AsyncEngine to validate (defaults to global engine).

    Returns:
        True if connection is healthy and responsive.

    Raises:
        SQLAlchemyError: If connection cannot be established or query fails.
    """
    target_engine = engine or get_global_async_engine()
    try:
        async with target_engine.connect() as conn:
            result = await conn.execute(text("SELECT 1;"))
            val = result.scalar_one_or_none()
            if val != 1:
                raise SQLAlchemyError(f"Unexpected health check response: {val}")
        logger.debug("Database connection validation succeeded (SELECT 1).")
        return True
    except Exception as exc:
        logger.error("Database connection validation failed: %s", exc)
        raise


async def init_async_db(engine: AsyncEngine | None = None) -> None:
    """Initialize all declarative model tables asynchronously if they do not exist."""
    target_engine = engine or get_global_async_engine()
    async with target_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    logger.info("Asynchronous database schema initialized successfully.")


async def close_async_engine(engine: AsyncEngine | None = None) -> None:
    """Gracefully dispose and close the async database engine connection pool."""
    global _async_engine, _async_sessionmaker
    target = engine or _async_engine
    if target is not None:
        await target.dispose()
        logger.info("Asynchronous database engine disposed cleanly.")
        if target is _async_engine:
            _async_engine = None
            _async_sessionmaker = None
