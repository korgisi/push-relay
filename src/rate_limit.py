"""Bounded in-memory sliding-window rate limiter."""

from __future__ import annotations

import math
import time
from collections import OrderedDict, deque
from dataclasses import dataclass


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    retry_after: int = 0


class SlidingWindowLimiter:
    """In-memory per-key sliding-window limiter with bounded memory."""

    def __init__(self, *, max_keys: int = 50_000) -> None:
        self._max_keys = max_keys
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def check(
        self,
        key: str,
        *,
        limit: int,
        window_seconds: float = 60.0,
        now: float | None = None,
    ) -> RateLimitDecision:
        current = time.monotonic() if now is None else now
        cutoff = current - window_seconds
        bucket = self._buckets.get(key)
        if bucket is None:
            if len(self._buckets) >= self._max_keys:
                self._evict(cutoff)
            bucket = deque()
            self._buckets[key] = bucket
        else:
            self._buckets.move_to_end(key)
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

        if len(bucket) >= limit:
            retry_after = max(1, math.ceil(bucket[0] + window_seconds - current))
            return RateLimitDecision(allowed=False, retry_after=retry_after)

        bucket.append(current)
        return RateLimitDecision(allowed=True)

    def _evict(self, cutoff: float) -> None:
        # First drop buckets whose newest hit is already outside the window,
        # then evict the oldest key if still at capacity.
        stale = [k for k, b in self._buckets.items() if not b or b[-1] <= cutoff]
        for key in stale:
            self._buckets.pop(key, None)
        while len(self._buckets) >= self._max_keys:
            self._buckets.popitem(last=False)
