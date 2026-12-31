# maang.io AI Security Engineer: reference code

Runnable lab code for the maang.io AI Security Engineer course. Each lab has a target, an
attack that works against it, a fix, and the same attack failing against the fix.

> **The lab targets are vulnerable on purpose.** They exist to be attacked on your own
> machine. They bind to `127.0.0.1` only. Do not deploy them, and do not point the attack
> scripts at any system you do not own.

## Run it

```bash
uv sync
uv run pytest -q
```

Tests marked `linux` need Linux kernel features and are skipped on other systems. On macOS
or Windows, run them in Docker as each lab's README shows.

## Labs

Each lab is tagged `lab-<tier>-<NNN>`, so a lesson can point at the exact code it quotes.

| Lab | Tag | Folder |
|---|---|---|
| [Find and Fix Five Bugs](labs/101-020-web-and-api-attacks/): a notes API with SQL injection, command injection, two access control bugs and SSRF | `lab-101-020` | `labs/101-020-web-and-api-attacks/` |
| [Encrypt, Sign and Verify](labs/101-040-applied-cryptography/): envelope encryption with a wrapped data key, Ed25519 signing, three misuse mistakes with their corrections, and a TLS demo on loopback | `lab-101-040` | `labs/101-040-applied-cryptography/` |
| [Build a Container by Hand](labs/101-050-systems-and-isolation/): namespaces, control groups, capabilities and a seccomp filter added to one process, with a probe that shows what each layer changes; plus a stand-in metadata service and two role policies | `lab-101-050` | `labs/101-050-systems-and-isolation/` |
| [The Coding and Code Review Rounds](labs/401-040-coding-and-code-review-rounds/): a tool-call policy engine built in stages from a first answer that misses the edge cases, a worked code review, six coding prompts with reference solutions and tests, and six review samples with marking notes | `lab-401-040` | `labs/401-040-coding-and-code-review-rounds/` |
