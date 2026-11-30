"""In-Memory Sliding-Window Rate Limiter for FastAPI (Phase 9).

Note on multi-worker deployments:
This in-memory limiter tracks counters per worker process. When deploying multiple
Uvicorn/Gunicorn workers behind a load balancer, configure a shared backend (e.g.
Redis) if strict global rate limits across workers are required.
"""

from __future__ import annotations

from collections import defaultdict, deque
import threading
import time

from fastapi import Request, Response

import config


class RateLimitExceededError(Exception):
    """Raised when a client exceeds the configured request rate limit."""

    def __init__(
        self,
        limit: int,
        remaining: int,
        reset_seconds: int,
        retry_after: int,
    ) -> None:
        self.limit = limit
        self.remaining = remaining
        self.reset_seconds = reset_seconds
        self.retry_after = retry_after
        super().__init__(f"Rate limit exceeded ({limit} requests/min).")


class SlidingWindowRateLimiter:
    """Thread-safe per-IP / per-user sliding-window rate limiter."""

    def __init__(self, window_seconds: int = 60) -> None:
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def reset(self) -> None:
        """Clear all tracked rate-limit buckets (used in tests)."""
        with self._lock:
            self._buckets.clear()

    def check(self, key: str, limit: int) -> tuple[int, int, int]:
        """Record request if within limit, else raise RateLimitExceededError."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._buckets[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                oldest = q[0]
                retry_after = max(1, int(self.window_seconds - (now - oldest)) + 1)
                raise RateLimitExceededError(
                    limit=limit,
                    remaining=0,
                    reset_seconds=retry_after,
                    retry_after=retry_after,
                )
            q.append(now)
            remaining = max(0, limit - len(q))
            return limit, remaining, self.window_seconds


rate_limiter = SlidingWindowRateLimiter(window_seconds=60)


def apply_rate_limit(
    request: Request,
    response: Response,
    scope: str,
    limit: int,
    user_id: int | None = None,
) -> None:
    """Enforce rate limit for `(scope, user_or_ip)` and attach rate-limit headers."""
    if not config.RATE_LIMIT_ENABLED:
        return

    client_ip = request.client.host if request.client else "unknown"
    identity = f"u:{user_id}" if user_id is not None else f"ip:{client_ip}"
    key = f"{scope}:{identity}"
    lim, rem, rst = rate_limiter.check(key, limit)
    response.headers["X-RateLimit-Limit"] = str(lim)
    response.headers["X-RateLimit-Remaining"] = str(rem)
    response.headers["X-RateLimit-Reset"] = str(rst)
