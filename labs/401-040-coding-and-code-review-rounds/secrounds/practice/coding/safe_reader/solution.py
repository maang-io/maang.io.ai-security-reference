"""Read a file by a caller-supplied path, confined to one base directory."""

import os
import stat
from pathlib import Path


class Refused(ValueError):
    """The request was refused. The message never contains a resolved filesystem path."""


def read_under(base: str, user_path: str, *, max_bytes: int = 1_000_000) -> bytes:
    """Return the bytes of `user_path`, which must name a regular file inside `base`.

    Raises `Refused` for a path that leaves the base, for anything that is not a regular
    file, and for a file larger than `max_bytes`.
    """
    if not isinstance(user_path, str) or not user_path:
        raise Refused("empty path")
    # A NUL byte ends the path early in C code. Python would raise its own ValueError;
    # refuse here so the caller sees one exception type.
    if "\x00" in user_path:
        raise Refused("path contains a NUL byte")
    # os.path.join("/base", "/etc/x") returns "/etc/x", so an absolute path is refused first.
    if os.path.isabs(user_path):
        raise Refused("absolute paths are not accepted")

    # Resolve symlinks and ".." on BOTH sides. If only the target were resolved, a base
    # that is itself reached through a link (macOS: /var -> /private/var) would never match.
    real_base = Path(os.path.realpath(base))
    target = Path(os.path.realpath(real_base / user_path))

    # Compare whole path components. A string prefix test would accept the sibling
    # directory "/data/files-private" for the base "/data/files".
    if target == real_base or not target.is_relative_to(real_base):
        raise Refused("path is outside the base directory")

    # O_NOFOLLOW: the last component was a real file a moment ago, so refuse it if it is a
    # link now. O_NONBLOCK: opening a named pipe must not block the caller for ever.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(target, flags)
    except OSError:
        # `from None` drops the original error, whose text holds the resolved path.
        raise Refused("file cannot be opened") from None
    try:
        # Ask the open file what it is. A check on the name before the open could be
        # answered for a different file.
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Refused("not a regular file")
        # Read one byte more than the limit. A size taken earlier can be out of date,
        # because the file can grow after the check.
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(max_bytes + 1)
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise Refused("file is larger than the limit")
    return data
