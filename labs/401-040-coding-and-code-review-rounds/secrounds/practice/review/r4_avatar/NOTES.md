# Review sample 4: avatar import

## Verdict

Two findings: one high, one high or medium depending on where the folder is served from.

## What the code does

`import_avatar` downloads a picture from a URL and saves it in the user's avatar folder. Input enters as `image_url` and `filename`, both chosen by the user, and `user_id` comes from the session. The URL reaches an outbound request made by the server, and the file name reaches a path on the server's disk.

## Findings

### 1. The server fetches any URL the user gives it

**Where:** `import_avatar`:

```python
    if not image_url.startswith("http"):
        raise ValueError("image_url must be an http(s) URL")
    data = fetch(image_url)
```

**What is wrong:** The only check is that the text starts with `http`. The server then makes the request from its own place on the network, to any host and port the user named.

**Why it matters:** The server can reach addresses that the user cannot: other services on the internal network, and on a cloud host, the address that hands out the machine's own credentials. Any signed-in user can make the server send a request there. The image check limits what comes back to the user, but the request has already been made, and whether it fails or succeeds can itself tell the user what exists inside.

**Rating:** High. It needs only a normal account, and it gives that account a position inside the network.

**The corrected lines:**

```python
    host = _checked_host(image_url, allowed_hosts)
    address = _public_address(host, resolver)
    data = fetch(image_url, address)
```

```python
    for text in addresses:
        address = ipaddress.ip_address(text)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        if not address.is_global:
            raise ValueError("image host resolves to an address that is not public")
    return addresses[0]
```

The fix has four parts, and each one closes a different gap:

1. `https` only, and the host must be on a configured list of image hosts. The list is the main control.
2. The host name is resolved once, and every address must be public. A name on the list could still point at an internal address.
3. The checked address is passed to the fetcher, which connects to that address. If the fetcher resolved the name a second time, it could get a different answer from the one that was checked.
4. The default fetcher does not follow redirects. A redirect would send the request to a new URL that nobody checked.

**CWE:** CWE-918 (server-side request forgery).

### 2. The user's file name is joined into the path

**Where:** `import_avatar`:

```python
    target = folder / filename
```

**What is wrong:** `filename` comes from the user and is used as it is. A name with a parent-directory segment, or an absolute path, makes `target` point outside the user's folder.

**Why it matters:** Any signed-in user can write a file to any place the application's account can write, as long as the content starts like an image. That includes another user's avatar folder. The user also chooses the extension, so a file that starts with image bytes can be stored with a name that a web server would serve as a page.

**Rating:** High if the application account can write outside the avatar folder or the folder is served to browsers. Medium if the process is confined to that folder and files are served with a fixed content type.

**The corrected lines:**

```python
    kind = _image_type(data)
    if kind is None:
        raise ValueError("not a supported image type")
    folder = avatar_dir / str(int(user_id))
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / f"{secrets.token_hex(16)}.{kind}"
```

The fix does not try to clean the user's name. It ignores it. The stored name is random, and the extension comes from the image bytes, so there is nothing of the user's in the path.

**CWE:** CWE-22 (path traversal).

## What is fine and worth saying

- There is a size limit, and it is done well: `_fetch` reads at most one byte more than the limit, so a very large file is never held in memory.
- The check of the first bytes against known image signatures is a sound way to decide the type. It is better than trusting a `Content-Type` header.
- The request has a timeout.
- The `startswith("http")` check does stop `file:` URLs. It is not enough, but it does some good.
- `user_id` comes from the session, not from the request.
- `fetch` can be replaced, so the function can be tested without the network.

## Questions a strong reviewer asks

- Do you need to fetch a URL at all? If the browser uploaded the file, the first finding would not exist.
- How are the saved files served: from the application's own domain, and with what content type? That decides the rating of the second finding.
- Where does outbound traffic from this server go? An egress proxy or a network rule that blocks internal ranges is a second layer for the first finding.

## A common weak review

A reviewer who is new to security suggests a block list: refuse `localhost` and `127.0.0.1` in the URL text. That checks the text and not the address, and there are many ways to write an address. The strong answer is an allow-list of hosts and a check of the resolved address. The other weak review spends its time on the image check ("the signature test could be fooled") and never asks the two questions that matter here: where can this request go, and where can this file land?
