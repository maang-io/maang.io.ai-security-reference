# Coding prompt 2: rate_limiter

## The prompt

> Our login endpoint is being called far too often by a few clients. Write a rate limiter
> that we can call at the start of each request. Each client may make a short burst of
> requests and then a steady number per second. You have 35 minutes.

## The interface

```python
class RateLimiter:
    def __init__(
        self,
        capacity: float,
        refill_per_second: float,
        *,
        clock=time.monotonic,
        max_clients: int = 10_000,
    ) -> None: ...

    def allow(self, client: str, cost: float = 1.0) -> bool: ...
```

Each client has a bucket that holds at most `capacity` tokens and gains `refill_per_second`
tokens each second. `allow` spends `cost` tokens and returns `True`, or spends nothing and
returns `False`.

## Time

35 minutes, then stop.

## Attempt it first

Write your answer in `attempt.py` in this folder. Then run the tests against it from the lab
folder (`labs/401-040-coding-and-code-review-rounds`):

```bash
IMPL=attempt uv run pytest secrounds/practice/coding/rate_limiter -q
```

One test reads the attribute `_buckets` (the per-client state) to check that memory is
bounded, so use that name. Do not open `solution.py`, and do not read below this line, before
the timer ends.

---

## Edge cases a strong answer handles

| Case | What a first answer does | What a strong answer does |
|------|--------------------------|---------------------------|
| Which clock | Calls `time.time()` inside `allow`. The wall clock can be set backwards, and the tests would have to sleep. | Takes a `clock` argument with `time.monotonic` as the default. Tests pass a fake clock. |
| Clock goes backwards | Computes a negative elapsed time and removes tokens, or stores the earlier time and later refills the same interval twice. | Treats negative elapsed time as zero and keeps the later timestamp. |
| Long idle time | Adds `elapsed * rate` with no upper limit, so a client that waits a week gets a very large burst. | Caps the bucket at `capacity` with `min`. |
| `cost` greater than `capacity` | Returns `False` now, and the caller retries for ever. | Returns `False` always and says so in the docstring, so the caller can reject the request. |
| `cost <= 0` | Accepts it. A negative cost ADDS tokens. | Raises `ValueError`. Uses `not cost > 0`, which is also true for NaN. |
| Refused request | Subtracts first and then checks, so a refused request still costs tokens. | Subtracts only when the request is allowed. |
| Two clients | One shared counter. | One bucket per client key. |
| Many client keys | A dict that grows for ever. A caller who invents keys can use all the memory. | Keeps at most `max_clients` buckets and evicts the least recently used one. |
| Threads | Reads, changes and writes the bucket with no lock. Two threads can both spend the last token. | One `threading.Lock` around the whole read, change and write. |
| Constructor arguments | Accepts `capacity=0` or a negative refill rate. | Raises `ValueError` unless both are greater than zero. |

## Follow-ups an interviewer may ask

**What identifies a client?**
Ask this before you write code. An authenticated account id is better than an address taken
from a header such as `X-Forwarded-For`, because the caller controls that header.

**What does eviction cost?**
An evicted client gets a full bucket the next time it calls. That is the safe direction for
honest users, and it gives an attacker who can invent client keys nothing extra beyond what a
new key already gives: every new key starts with a full bucket.

**Why a token bucket and not a count per minute?**
A fixed window lets a client send a full window's requests at the end of one minute and again
at the start of the next. A token bucket allows one burst of `capacity` and then the steady
rate.

**How would you run this on ten servers?**
Keep the buckets in one shared store and make the read, change and write a single atomic
operation in that store. Decide also what happens when the store is down: for a login
endpoint, refusing is usually the safer choice.

## What still gets through

- **A caller with many identities.** If creating an account or changing an address is cheap,
  each identity gets its own full bucket. A limit per client needs a second limit on a wider
  key, such as the target account or the whole endpoint.
- **More than one process.** This limiter lives in one process. With ten replicas, each client
  gets ten buckets unless the state is shared.
- **Slow, patient callers.** A caller that stays under the rate is allowed for ever. A rate
  limit slows guessing; it does not replace lockout, strong passwords or a second factor.
- **Work done before the check.** If the request body is parsed or the user is looked up
  before `allow` is called, that work is not limited.
