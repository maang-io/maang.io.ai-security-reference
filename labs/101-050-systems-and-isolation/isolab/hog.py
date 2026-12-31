"""Two programs that use a resource until something stops them. For the control group step.

    python3 -m isolab.hog pids      # start child processes until the kernel refuses
    python3 -m isolab.hog memory    # allocate memory in 8 MiB blocks until killed

Both stop on their own at a small ceiling (200 processes, 512 MiB) if no limit stops them.
"""

from __future__ import annotations

import os
import signal
import sys
import time

MAX_CHILDREN = 200
BLOCK = 8 * 1024 * 1024
MAX_BLOCKS = 64


def pids() -> int:
    children = []
    try:
        for _ in range(MAX_CHILDREN):
            child = os.fork()
            if child == 0:
                time.sleep(30)
                os._exit(0)
            children.append(child)
        print(f"started {len(children)} child processes and stopped at the lab ceiling")
    except OSError as error:
        print(f"started {len(children)} child processes, then fork failed: {error.strerror}")
    finally:
        for child in children:
            os.kill(child, signal.SIGKILL)
            os.waitpid(child, 0)
    return 0


def memory() -> int:
    held = []
    for count in range(1, MAX_BLOCKS + 1):
        held.append(b"x" * BLOCK)  # filled, so every page is really used
        print(f"holding {count * 8} MiB", flush=True)
    print("stopped at the lab ceiling")
    return 0


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    sys.exit({"pids": pids, "memory": memory}.get(mode, lambda: print(__doc__) or 2)())
