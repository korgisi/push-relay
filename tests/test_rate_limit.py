"""Tests for the bounded sliding-window rate limiter."""

from __future__ import annotations

import unittest

from src.rate_limit import SlidingWindowLimiter


class TestSlidingWindowLimiter(unittest.TestCase):
    def test_allows_up_to_limit_and_recovers_after_window(self) -> None:
        limiter = SlidingWindowLimiter()
        self.assertTrue(
            limiter.check("k", limit=2, window_seconds=60, now=100.0).allowed
        )
        self.assertTrue(
            limiter.check("k", limit=2, window_seconds=60, now=110.0).allowed
        )

        blocked = limiter.check("k", limit=2, window_seconds=60, now=120.0)
        self.assertFalse(blocked.allowed)
        self.assertEqual(blocked.retry_after, 40)

        # Once the first hit at 100.0 falls outside the 60 s window, another is allowed.
        self.assertTrue(
            limiter.check("k", limit=2, window_seconds=60, now=160.1).allowed
        )

    def test_evicts_when_key_capacity_is_reached(self) -> None:
        limiter = SlidingWindowLimiter(max_keys=3)
        for i in range(10):
            decision = limiter.check(f"k-{i}", limit=5, window_seconds=60, now=float(i))
            self.assertTrue(decision.allowed)
        self.assertLessEqual(len(limiter._buckets), 3)


if __name__ == "__main__":
    unittest.main()
