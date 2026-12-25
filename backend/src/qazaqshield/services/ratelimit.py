"""Fixed-window rate limiting.

In-memory backend for a single process (development, tests). With several API
workers set QS_REDIS_URL so all workers share counters; otherwise each worker
enforces its own limit and the effective limit multiplies by the worker count.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Protocol

import structlog

log = structlog.get_logger("qazaqshield.ratelimit")


@dataclass(frozen=True, slots=True)
class Decision:
    allowed: bool
    limit: int
    remaining: int
    reset_seconds: int


class RateLimiter(Protocol):
    def hit(self, key: str, limit: int, window: int = 60) -> Decision: ...

    def health(self) -> str: ...


class MemoryRateLimiter:
    """Per-process counters with a bounded table.

    Old windows are pruned at most once per window. If the table is still full of
    current entries, new keys share one overflow counter until the next window, so
    a flood of distinct keys costs constant work per request and cannot grow memory.
    """

    OVERFLOW = "__overflow__"

    def __init__(self, max_keys: int = 100_000) -> None:
        self._lock = threading.Lock()
        self._counts: dict[tuple[str, int], int] = {}
        self._max_keys = max_keys
        self._pruned_bucket = -1
        self.prunes = 0

    def hit(self, key: str, limit: int, window: int = 60) -> Decision:
        now = time.time()
        bucket = int(now // window)
        with self._lock:
            k = (key, bucket)
            if k not in self._counts and len(self._counts) >= self._max_keys:
                if self._pruned_bucket != bucket:
                    self._counts = {c: v for c, v in self._counts.items() if c[1] >= bucket}
                    self._pruned_bucket = bucket
                    self.prunes += 1
                if len(self._counts) >= self._max_keys:
                    k = (self.OVERFLOW, bucket)
            n = self._counts.get(k, 0) + 1
            self._counts[k] = n
        reset = int((bucket + 1) * window - now) + 1
        return Decision(n <= limit, limit, max(0, limit - n), reset)

    def health(self) -> str:
        return "not configured (per-process rate limits)"


class RedisRateLimiter:
    """Shared counters in Redis. If Redis is down, requests are not failed:
    the limiter degrades to per-process counting and logs the fallback."""

    def __init__(self, url: str) -> None:
        import redis

        self._redis_error: type[Exception] = redis.RedisError
        self._r = redis.Redis.from_url(url, socket_timeout=0.5, socket_connect_timeout=0.5)
        self._fallback = MemoryRateLimiter()

    def hit(self, key: str, limit: int, window: int = 60) -> Decision:
        try:
            return self._hit(key, limit, window)
        except self._redis_error as exc:
            log.warning("rate_limit_redis_unavailable", error_type=type(exc).__name__)
            return self._fallback.hit(key, limit, window)

    def health(self) -> str:
        try:
            self._r.ping()
        except self._redis_error:
            return "unreachable (per-process rate limits)"
        return "ok"

    def _hit(self, key: str, limit: int, window: int) -> Decision:
        now = time.time()
        bucket = int(now // window)
        rkey = f"qs:rl:{key}:{bucket}"
        pipe = self._r.pipeline()
        pipe.incr(rkey)
        pipe.expire(rkey, window + 5)
        n = int(pipe.execute()[0])
        reset = int((bucket + 1) * window - now) + 1
        return Decision(n <= limit, limit, max(0, limit - n), reset)
