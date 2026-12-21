"""Deterministic unit tests for the gentle-scanning RateLimiter."""

import pytest

from iot_sentinel_agent.rate_limiter import RateLimiter


def test_rate_limiter_paces_consecutive_probes() -> None:
    current_time = [100.0]
    sleeps: list[float] = []

    def fake_clock() -> float:
        return current_time[0]

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        current_time[0] += seconds

    limiter = RateLimiter(10.0, clock=fake_clock, sleeper=fake_sleep)

    # First probe proceeds immediately.
    assert limiter.acquire() == 0.0
    # Second probe arrives immediately and waits 0.1s.
    waited = limiter.acquire()
    assert waited == pytest.approx(0.1)
    assert len(sleeps) == 1
    assert sleeps[0] == pytest.approx(0.1)

    # If enough time has already passed, no extra sleep is needed.
    current_time[0] += 0.5
    assert limiter.acquire() == 0.0
    assert len(sleeps) == 1


def test_rate_limiter_rejects_non_positive_rate() -> None:
    with pytest.raises(ValueError):
        RateLimiter(0.0)
    with pytest.raises(ValueError):
        RateLimiter(-5.0)
