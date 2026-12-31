# Coding prompt 4: url_allowlist

## The prompt

> Our service fetches URLs that customers give us, for example to deliver a webhook. Write
> the check that decides whether we may fetch a URL. We have a list of host names that we
> are willing to call. You have 35 minutes.

## The interface

```python
class Refused(ValueError): ...


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    port: int
    addresses: tuple[str, ...]


def check_url(
    url: str,
    allowed_hosts: frozenset[str] | set[str],
    *,
    resolver=None,
    allowed_ports=frozenset({443}),
) -> Target: ...
```

`resolver` is a function from a host name to a list of IP address strings. The default uses
`socket.getaddrinfo`. Every test passes its own resolver, so no test uses the network.

## Time

35 minutes, then stop.

## Attempt it first

Write your answer in `attempt.py` in this folder. Then run the tests against it from the lab
folder (`labs/401-040-coding-and-code-review-rounds`):

```bash
IMPL=attempt uv run pytest secrounds/practice/coding/url_allowlist -q
```

Do not open `solution.py`, and do not read below this line, before the timer ends.

---

## Edge cases a strong answer handles

| Case | What a first answer does | What a strong answer does |
|------|--------------------------|---------------------------|
| Scheme | Blocks `file:` and `ftp:` by name. | Requires `https` and refuses everything else. |
| Userinfo: `https://allowed.example@other.example/` | Tests whether the URL text starts with, or contains, the allowed name. The real host here is `other.example`. | Parses the URL, reads `.hostname`, and refuses any URL that has an `@` in the authority part. |
| Similar names: `notallowed.example`, `allowed.example.other.test` | Uses `endswith` or `in`. Both names pass. | Compares the whole host name for equality with an entry in the list. |
| Case and trailing dot | Compares the text as given, so `ALLOWED.Example.` fails, or strips every dot. | Lower-cases the host and strips one trailing dot. |
| Port | Ignores it, so `https://allowed.example:22/` is fetched. | Allows 443 (or absent) unless the caller passes `allowed_ports`. |
| IP literal as host | Checks the name only, or tries to list bad addresses. | Refuses an IP literal unless the caller listed that exact address, and still requires it to be public. |
| Allowed name that points to an internal address | Stops after the name check. The owner of a DNS name chooses its address, for example `169.254.169.254`. | Resolves the name and refuses unless every address has `is_global` true. |
| Several addresses | Checks the first one. | Refuses if ANY address is not public, because the client may try each in turn. |
| `::ffff:127.0.0.1` | Sees an IPv6 address and lets it pass. | Unwraps `ipv4_mapped` and judges the IPv4 address. |
| `::127.0.0.1` and `::ffff:0:127.0.0.1` | Trusts `is_global`, which is `True` for both forms. | Refuses every IPv6 address whose first 96 bits are zero, and every address in `::ffff:0:0/96`. |
| No address | Returns an empty result and lets the client resolve again. | Refuses. |
| Tab, newline, space, backslash | Passes the text to `urlsplit`, which silently removes tab and newline characters. The HTTP client may then read a different URL. | Refuses whitespace, control characters, backslashes and non-ASCII text before parsing. |
| What is returned | `True`. The client then resolves the name a second time. | The checked addresses, so that the caller connects to exactly those. |

Two facts about Python that matter here, checked on 3.11 and 3.14. First, `is_global` is
`False` for the documentation ranges `203.0.113.0/24` and `198.51.100.0/24`, so the tests use
other address strings for the "public" case. Second, `urlsplit("https://a.example\t.b/")`
gives the host `a.example.b`: the tab is removed without an error.

A third fact, observed on Python 3.11.18 and 3.14.6: `is_global` is `True` for the
IPv4-compatible form `::127.0.0.1` and for `::ffff:0:127.0.0.1`. Neither form is unwrapped by
`ipv4_mapped`. The solution refuses both prefixes itself and does not ask `is_global`.

## Follow-ups an interviewer may ask

**The check passed. Is it now safe to call `client.get(url)`?**
No. The client resolves the name again, and that second lookup can return a different address
from the one you checked. Connect to an address from `Target.addresses`, and send the host name
for TLS and for the `Host` header.

**What about redirects?**
Turn automatic redirects off. Treat each redirect target as a new URL and pass it through
`check_url` again, with a small limit on the number of redirects.

**Why an allow-list and not a list of blocked addresses?**
A block-list must name every internal range and every way to write an address, and it fails
open when one is missed. An allow-list fails closed. The address check in this solution is a
second layer on top of the allow-list.

**Why refuse non-ASCII host names?**
Two libraries can convert an international name to its ASCII form in different ways. Put the
ASCII (`xn--`) form in the allow-list and require the same form in the URL.

## What still gets through

- **An allowed host that forwards requests.** If `allowed.example` has an open redirect or a
  proxy endpoint, a request to it can reach somewhere else. The check judges the first hop only.
- **A caller that ignores `Target.addresses`.** The function returns the checked addresses, but
  it cannot make the HTTP client use them.
- **Translated addresses.** `is_global` is `True` for the NAT64 prefix `64:ff9b::/96`
  (observed on Python 3.11.18 and 3.14.6). On a network with a NAT64 gateway, such an address
  can lead to an internal IPv4 address. The solution refuses the two forms `::a.b.c.d` and
  `::ffff:0:a.b.c.d`, and it does not refuse NAT64 or any other translation prefix. Add your
  own network's special ranges to the check.
- **Public addresses that you own.** A service of yours on a public address passes the address
  check. That is acceptable only because the host must also be on the allow-list.
- **The response.** Nothing here limits the size, the time or the content of what comes back.
