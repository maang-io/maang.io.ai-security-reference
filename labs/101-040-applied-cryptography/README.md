# Lab 101/040: Encrypt, Sign and Verify

> **The files named `*_wrong.py` are wrong on purpose.** They show three common mistakes in
> the use of cryptography, on toy data, so that you can see what each mistake gives away and
> then read the correction. Do not copy them into a real system. Everything here runs on
> your own machine. The TLS demo listens on `127.0.0.1` only. Every key is created when you
> run a command; the repository holds no key material.

The lab uses the [`cryptography`](https://cryptography.io/) library. The point is correct
use of a reviewed library, not writing your own cipher. It needs no Docker and makes no
network call beyond localhost.

| File | What it is |
|---|---|
| `cryptolab/envelope.py` | Envelope encryption: a new data key encrypts each file with AES-GCM, and a key-encryption key in a local stand-in key service wraps the data key. Rotation re-wraps the data key and leaves the ciphertext alone. |
| `cryptolab/signing.py` | Ed25519: create a key pair, sign a file, verify it. |
| `cryptolab/mistakes/nonce_reuse_wrong.py`, `nonce_reuse_right.py` | Mistake 1: one nonce for every message under AES-GCM. |
| `cryptolab/mistakes/unauthenticated_wrong.py`, `unauthenticated_right.py` | Mistake 2: AES-CTR with no integrity check, against AES-GCM. |
| `cryptolab/mistakes/mac_compare_wrong.py`, `mac_compare_right.py` | Mistake 3: a MAC checked with `==`, against `hmac.compare_digest`. |
| `cryptolab/mistakes/attacks.py` | What an outsider with no key can do with each mistake. Local function calls on toy data. |
| `cryptolab/mistakes/demo.py` | Runs each wrong and right pair and prints the difference. |
| `cryptolab/primitives.py` | A hash, a MAC and a signature on the same message. |
| `cryptolab/passwords.py` | A bare hash against scrypt for storing a password. |
| `cryptolab/tlsdemo.py` | A throwaway certificate authority, a TLS server on loopback, and clients that do and do not trust it; then pinning and mutual TLS. |
| `tests/` | One test file per piece. |

## Run it

Run the commands from this folder (`uv sync` once, at the repo root).

### 1. Envelope-encrypt a file

```bash
echo "quarterly numbers: do not forward" > report.txt
uv run python -m cryptolab.envelope init
uv run python -m cryptolab.envelope encrypt report.txt
uv run python -m cryptolab.envelope show report.txt.enc
uv run python -m cryptolab.envelope decrypt report.txt.enc
```

Rotate the key-encryption key, move the file to the new key, then delete the old key:

```bash
uv run python -m cryptolab.envelope rotate
uv run python -m cryptolab.envelope rewrap report.txt.enc
uv run python -m cryptolab.envelope retire kek-1
uv run python -m cryptolab.envelope decrypt report.txt.enc
```

The key service keeps its keys in `.keyservice/keys.json`. That file exists only so the lab
can run offline. A real key service (a cloud key management service or a hardware module)
never lets the key-encryption key leave it; your code sends a data key in and gets a wrapped
key back.

### 2. Sign and verify an artifact

```bash
uv run python -m cryptolab.signing keygen
uv run python -m cryptolab.signing sign report.txt
uv run python -m cryptolab.signing verify report.txt
echo "one more line" >> report.txt
uv run python -m cryptolab.signing verify report.txt      # FAILED, exit code 1
```

### 3. Three mistakes and their corrections

```bash
uv run python -m cryptolab.mistakes.demo          # all three
uv run python -m cryptolab.mistakes.demo nonce    # or: mode, mac
```

Read each `*_wrong.py` beside its `*_right.py`. The difference is one or two lines each
time. Then read the tests in `tests/test_mistakes.py`: each mistake has a test that shows
what the wrong version gives away and a test that shows the right version does not.

### 4. Snippets for the concept lessons

```bash
uv run python -m cryptolab.primitives
uv run python -m cryptolab.passwords
uv run python -m cryptolab.tlsdemo
```

### Tests

```bash
uv run pytest -q labs/101-040-applied-cryptography      # from the repo root
```

**Done when** you have encrypted, rotated and decrypted a file, a changed file fails
signature verification, and you can say for each of the three mistakes what the outsider
gains and which line removes it.

## What is simple on purpose

- The key service is a class and a JSON file. It has no access control and no audit log,
  which are the two things a real key service is for.
- The signing key is an unencrypted file with mode `0600`. A real release key lives in a
  key service or a hardware token.
- Mistake 3 counts compared bytes; it does not measure time. The count is a deterministic
  stand-in for what a timing measurement would estimate with noise.
- The envelope is a JSON file that holds the whole ciphertext in memory. It is not a
  format for large files.
- Local files the lab creates (`.keyservice/`, `.signing/`, `*.enc`, `*.sig`, `*.pem`) are
  ignored by git.
