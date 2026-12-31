"""Tests for coding prompt 2. Run against your own answer with IMPL=attempt."""

import threading

import pytest

from secrounds.practice.coding._impl import load

RateLimiter = load("secrounds.practice.coding.rate_limiter").RateLimiter


class FakeClock:
    """A clock the test moves by hand, so no test sleeps."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock():
    return FakeClock()


def test_new_client_can_spend_up_to_capacity_then_is_refused(clock):
    limiter = RateLimiter(3, 1, clock=clock)
    assert [limiter.allow("a") for _ in range(4)] == [True, True, True, False]


def test_tokens_refill_as_time_passes(clock):
    limiter = RateLimiter(2, 0.5, clock=clock)
    assert limiter.allow("a") and limiter.allow("a")
    assert not limiter.allow("a")
    clock.now += 2  # 2 seconds at 0.5 per second is one token
    assert limiter.allow("a")
    assert not limiter.allow("a")


def test_long_idle_time_does_not_exceed_capacity(clock):
    limiter = RateLimiter(3, 10, clock=clock)
    limiter.allow("a")
    clock.now += 7 * 24 * 3600
    assert [limiter.allow("a") for _ in range(4)] == [True, True, True, False]


def test_clock_going_backwards_adds_no_tokens(clock):
    limiter = RateLimiter(1, 1, clock=clock)
    assert limiter.allow("a")
    clock.now -= 500
    assert not limiter.allow("a")


def test_clock_returning_after_a_step_back_does_not_refill_twice(clock):
    limiter = RateLimiter(10, 1, clock=clock)
    for _ in range(10):
        assert limiter.allow("a")
    clock.now -= 5
    assert not limiter.allow("a")
    clock.now += 6  # one second later than the first calls: one token, not six
    assert limiter.allow("a")
    assert not limiter.allow("a")


def test_one_client_cannot_spend_another_clients_tokens(clock):
    limiter = RateLimiter(1, 1, clock=clock)
    assert limiter.allow("a")
    assert not limiter.allow("a")
    assert limiter.allow("b")


def test_cost_spends_several_tokens(clock):
    limiter = RateLimiter(5, 1, clock=clock)
    assert limiter.allow("a", cost=4)
    assert not limiter.allow("a", cost=2)
    assert limiter.allow("a", cost=1)


def test_refused_request_spends_nothing(clock):
    limiter = RateLimiter(5, 1, clock=clock)
    assert limiter.allow("a", cost=3)
    assert not limiter.allow("a", cost=3)
    assert limiter.allow("a", cost=2)


def test_cost_above_capacity_is_always_refused(clock):
    limiter = RateLimiter(5, 1, clock=clock)
    assert not limiter.allow("a", cost=5.5)
    clock.now += 3600
    assert not limiter.allow("a", cost=6)
    assert limiter.allow("a", cost=5)


@pytest.mark.parametrize("cost", [0, -1, -0.001, float("nan")])
def test_cost_that_is_not_positive_raises(clock, cost):
    limiter = RateLimiter(5, 1, clock=clock)
    with pytest.raises(ValueError):
        limiter.allow("a", cost=cost)
    assert limiter.allow("a", cost=5)  # the bad call added nothing and spent nothing


@pytest.mark.parametrize("capacity, rate", [(0, 1), (-1, 1), (1, 0), (1, -2)])
def test_constructor_refuses_values_that_are_not_positive(capacity, rate):
    with pytest.raises(ValueError):
        RateLimiter(capacity, rate)


def test_memory_is_bounded_by_max_clients(clock):
    limiter = RateLimiter(1, 1, clock=clock, max_clients=3)
    for number in range(1000):
        limiter.allow(f"client-{number}")
    assert len(limiter._buckets) <= 3


def test_least_recently_used_client_is_the_one_evicted(clock):
    limiter = RateLimiter(1, 0.001, clock=clock, max_clients=2)
    assert limiter.allow("a")
    assert limiter.allow("b")
    assert not limiter.allow("a")  # "a" is now the most recently used
    assert limiter.allow("c")  # evicts "b"
    assert not limiter.allow("a")  # "a" kept its empty bucket
    assert limiter.allow("b")  # "b" was evicted, so it starts again with a full bucket


def test_parallel_callers_cannot_overspend(clock):
    limiter = RateLimiter(100, 1, clock=clock)
    results: list[bool] = []
    start = threading.Barrier(8)

    def worker() -> None:
        start.wait()
        mine = [limiter.allow("shared") for _ in range(100)]
        results.extend(mine)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(results) == 800
    assert results.count(True) == 100
