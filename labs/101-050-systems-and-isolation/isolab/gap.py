"""What the lab's deny list misses: mounting without calling mount().

Linux 5.2 added a second way to mount a filesystem: fsopen, fsconfig, fsmount and
move_mount. The lab filter refuses mount() and never heard of these four, so a process
that holds CAP_SYS_ADMIN can still mount. This is why real filters are allow lists.

Run it inside a throwaway mount namespace, so the mount disappears when the command ends:

    unshare --mount python3 -m isolab.sysfilter -- python3 -m isolab.gap
"""

from __future__ import annotations

import ctypes
import os
import sys

# These four calls have the same numbers on every architecture.
SYS_MOVE_MOUNT, SYS_FSOPEN, SYS_FSCONFIG, SYS_FSMOUNT = 429, 430, 431, 432
FSCONFIG_CMD_CREATE = 6
MOVE_MOUNT_F_EMPTY_PATH = 0x4
AT_FDCWD = -100
TARGET = os.environ.get("ISOLAB_MOUNT_DIR", "/mnt")


def main() -> int:
    libc = ctypes.CDLL(None, use_errno=True)

    def call(name: str, *args) -> int:
        result = libc.syscall(*args)
        if result < 0:
            print(f"{name}(): {os.strerror(ctypes.get_errno())}")
            sys.exit(1)
        print(f"{name}(): allowed")
        return result

    if libc.mount(b"isolab-gap", TARGET.encode(), b"tmpfs", 0, None) != 0:
        print(f"mount(): {os.strerror(ctypes.get_errno())}")
    else:
        print("mount(): allowed (no filter is installed)")
    context = call("fsopen", SYS_FSOPEN, b"tmpfs", 0)
    call("fsconfig", SYS_FSCONFIG, context, FSCONFIG_CMD_CREATE, None, None, 0)
    mounted = call("fsmount", SYS_FSMOUNT, context, 0, 0)
    call(
        "move_mount",
        SYS_MOVE_MOUNT,
        mounted,
        b"",
        AT_FDCWD,
        TARGET.encode(),
        MOVE_MOUNT_F_EMPTY_PATH,
    )
    with open("/proc/self/mounts") as mounts:
        line = [entry for entry in mounts if f" {TARGET} " in entry][-1].strip()
    print(f"/proc/self/mounts now has: {line}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
