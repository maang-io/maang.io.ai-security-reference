"""A token-bucket rate limiter with one bucket per client and bounded memory."""

import threading
import time
from collections import OrderedDict
from collections.abc import Callable


class RateLimiter:
    """Each client has a bucket of `capacity` tokens that refills at `refill_per_second`."""

    def __init__(
        self,
        capacity: float,
        refill_per_second: float,
        *,
        clock: Callable[[], float] = time.monotonic,
        max_clients: int = 10_000,
    ) -> None:
        # `not x > 0` is also true for NaN, which `x <= 0` would let through.
        if not capacity > 0 or not refill_per_second > 0:
            raise ValueError("capacity and refill_per_second must be greater than zero")
        if max_clients < 1:
            raise ValueError("max_clients must be at least 1")
        self._capacity = float(capacity)
        self._rate = float(refill_per_second)
        # A monotonic clock by default: the wall clock can be set backwards.
        self._clock = clock
        self._max_clients = max_clients
        # client -> (tokens, time of last update), ordered from least to most recently used.
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()
        # One lock around read-modify-write. Without it two threads can both see the last
        # token and both spend it.
        self._lock = threading.Lock()

    def allow(self, client: str, cost: float = 1.0) -> bool:
        """Spend `cost` tokens from the client's bucket. Return False if there are too few."""
        if not cost > 0:
            # A negative cost would ADD tokens to the bucket.
            raise ValueError("cost must be greater than zero")
        if cost > self._capacity:
            return False  # Can never succeed. Refuse without creating a bucket.
        with self._lock:
            now = self._clock()
            tokens, last = self._buckets.get(client, (self._capacity, now))
            # If the injected clock steps backwards, count the elapsed time as zero and
            # keep the later timestamp, so the same interval is not refilled twice.
            elapsed = max(0.0, now - last)
            # min(): a client that was idle for a week still holds at most `capacity`.
            tokens = min(self._capacity, tokens + elapsed * self._rate)
            allowed = tokens >= cost
            if allowed:
                tokens -= cost
            self._buckets[client] = (tokens, max(last, now))
            self._buckets.move_to_end(client)
            # Bound the memory. A caller who invents client names must not grow this dict
            # without limit. The evicted (least recently used) client starts again full.
            while len(self._buckets) > self._max_clients:
                self._buckets.popitem(last=False)
            return allowed
