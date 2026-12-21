"""Thread-safe rate limiter to keep network probing gentle on smart devices."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable


class RateLimiter:
    """Simple pacing limiter that spaces probes to stay within rate_per_second."""

    def __init__(
        self,
        rate_per_second: float,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        if rate_per_second <= 0:
            raise ValueError("rate_per_second must be positive.")
        self._min_interval = 1.0 / rate_per_second
        self._clock = clock
        self._sleeper = sleeper
        self._lock = threading.Lock()
        self._next_allowed_time: float | None = None

    @property
    def min_interval(self) -> float:
        return self._min_interval

    def acquire(self) -> float:
        """Block if needed until the next probe slot opens. Returns seconds waited."""
        with self._lock:
            now = self._clock()
            if self._next_allowed_time is None or now >= self._next_allowed_time:
                self._next_allowed_time = now + self._min_interval
                return 0.0

            wait_seconds = self._next_allowed_time - now
            self._next_allowed_time += self._min_interval

        self._sleeper(wait_seconds)
        return wait_seconds
