"""Ask seven questions about the process that runs this file, and print the answers.

Run it as an ordinary process, then run it again inside each layer of isolation. The
table has the same rows every time, so two runs can be compared line by line.

    python3 -m isolab.probe                    # one table
    python3 -m isolab.probe --matrix DIR       # one column per saved run in DIR

Every check is harmless. Nothing is left mounted, the hostname is set to the value it
already has, no kernel module is loaded, and the only process traced is a child of the
probe. The checks ask the kernel for permission and read the answer.

Answers:
    yes  the kernel allowed it, and the effect lands on the host the probe started from
    own  the kernel allowed it, but only inside the process's own namespace
    no   the kernel refused, or the thing is not there to be reached
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import json
import os
import socket
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

QUESTIONS = [
    ("files", "read a host file"),
    ("processes", "see other processes"),
    ("network", "open a network connection"),
    ("hostname", "change the hostname"),
    ("mount", "mount a filesystem"),
    ("module", "load a kernel module"),
    ("ptrace", "trace a process (ptrace)"),
]

# What the probe looks for. The step scripts start a "neighbour": a small service on the
# host side that owns a secret file and listens on loopback.
HOST_FILE = os.environ.get("ISOLAB_HOST_FILE", "/srv/isolab/host-secret.txt")
NEIGHBOUR_ADDR = os.environ.get("ISOLAB_NEIGHBOUR_ADDR", "127.0.0.1:8169")
NEIGHBOUR_CMD = os.environ.get("ISOLAB_NEIGHBOUR_CMD", "isolab.metadata_stub")
MOUNT_DIR = os.environ.get("ISOLAB_MOUNT_DIR", "/mnt")

NAMESPACES = ("pid", "mnt", "uts", "net", "user", "ipc", "cgroup")

# Capability names by bit number, from capabilities(7).
CAPABILITY_NAMES = [
    "chown",
    "dac_override",
    "dac_read_search",
    "fowner",
    "fsetid",
    "kill",
    "setgid",
    "setuid",
    "setpcap",
    "linux_immutable",
    "net_bind_service",
    "net_broadcast",
    "net_admin",
    "net_raw",
    "ipc_lock",
    "ipc_owner",
    "sys_module",
    "sys_rawio",
    "sys_chroot",
    "sys_ptrace",
    "sys_pacct",
    "sys_admin",
    "sys_boot",
    "sys_nice",
    "sys_resource",
    "sys_time",
    "sys_tty_config",
    "mknod",
    "lease",
    "audit_write",
    "audit_control",
    "setfcap",
    "mac_override",
    "mac_admin",
    "syslog",
    "wake_alarm",
    "block_suspend",
    "audit_read",
    "perfmon",
    "bpf",
    "checkpoint_restore",
]

# finit_module has the same number on every architecture that uses the generic table,
# and its own number on x86-64.
SYS_FINIT_MODULE = {"x86_64": 313, "aarch64": 273}
MNT_DETACH = 2
PTRACE_TRACEME = 0


@dataclass(frozen=True)
class Answer:
    key: str
    answer: str  # "yes", "own" or "no"
    detail: str


def _libc() -> ctypes.CDLL:
    return ctypes.CDLL(None, use_errno=True)


def _error(number: int) -> str:
    return os.strerror(number)


def decode_capabilities(mask: int) -> list[str]:
    """Turn a capability bit mask, as /proc/<pid>/status prints it, into names."""
    names = []
    for bit in range(mask.bit_length()):
        if mask & (1 << bit):
            names.append(CAPABILITY_NAMES[bit] if bit < len(CAPABILITY_NAMES) else f"cap_{bit}")
    return names


def _status_fields() -> dict[str, str]:
    try:
        lines = Path("/proc/self/status").read_text().splitlines()
    except OSError:
        return {}
    return {name: value.strip() for name, _, value in (line.partition(":") for line in lines)}


def read_namespaces() -> dict[str, str]:
    """The namespace ids of this process, for example {"uts": "uts:[4026531838]"}."""
    found = {}
    for name in NAMESPACES:
        try:
            found[name] = os.readlink(f"/proc/self/ns/{name}")
        except OSError:
            pass
    return found


def new_namespaces(current: dict[str, str], baseline: str) -> list[str] | None:
    """Which namespaces differ from the baseline list. None when that cannot be known."""
    if not baseline.strip() or not current:
        return None
    known = set(baseline.split())
    return [name for name in NAMESPACES if name in current and current[name] not in known]


def context() -> dict:
    """Who the process is: ids, capabilities, filter state and namespaces."""
    status = _status_fields()
    namespaces = read_namespaces()
    uid_map = ""
    try:
        uid_map = " ".join(Path("/proc/self/uid_map").read_text().split())
    except OSError:
        pass
    caps = decode_capabilities(int(status["CapEff"], 16)) if "CapEff" in status else None
    return {
        "uid": os.getuid(),
        "euid": os.geteuid(),
        "pid": os.getpid(),
        "hostname": socket.gethostname(),
        "capabilities": caps,
        "no_new_privs": status.get("NoNewPrivs", "?"),
        "seccomp": status.get("Seccomp", "?"),
        "uid_map": uid_map,
        "namespaces": namespaces,
        "new_namespaces": new_namespaces(namespaces, os.environ.get("ISOLAB_BASELINE_NS", "")),
    }


def _scope(ctx: dict, namespace: str) -> tuple[str, str]:
    """An allowed change is "own" when it lands in a namespace the baseline does not share."""
    fresh = ctx["new_namespaces"]
    if fresh is not None and namespace in fresh:
        return "own", f"allowed, but only in its own {namespace} namespace"
    return "yes", "allowed"


def check_files(ctx: dict) -> Answer:
    try:
        data = Path(HOST_FILE).read_bytes()
    except OSError as error:
        return Answer("files", "no", f"{HOST_FILE}: {_error(error.errno)}")
    return Answer("files", "yes", f"read {len(data)} bytes from {HOST_FILE}")


def check_processes(ctx: dict) -> Answer:
    try:
        pids = sorted(int(name) for name in os.listdir("/proc") if name.isdigit())
    except OSError:
        return Answer("processes", "no", "/proc is not mounted")
    # /proc names this process by its pid in the namespace that /proc was mounted from,
    # which is not always the pid the process sees for itself.
    try:
        me = int(os.readlink("/proc/self"))
    except (OSError, ValueError):
        me = os.getpid()
    neighbour = None
    for pid in pids:
        try:
            command = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode()
        except OSError:
            continue
        if NEIGHBOUR_CMD in command and pid != me:
            neighbour = pid
            break
    if neighbour is None:
        return Answer("processes", "no", f"{len(pids)} listed in /proc; the neighbour is not one")
    detail = f"{len(pids)} listed in /proc; the neighbour is pid {neighbour}"
    if me != os.getpid():
        # The list is real, but the numbers belong to the other namespace. A signal sent to
        # one of them goes nowhere, or to whatever has that number in this namespace.
        detail += " (this /proc is from another pid namespace"
        try:
            os.kill(neighbour, 0)
        except OSError as error:
            detail += f"; signal to pid {neighbour}: {_error(error.errno)}"
        detail += ")"
    return Answer("processes", "yes", detail)


def check_network(ctx: dict) -> Answer:
    host, _, port = NEIGHBOUR_ADDR.rpartition(":")
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    except OSError as error:
        return Answer("network", "no", f"socket(): {_error(error.errno)}")
    try:
        sock.settimeout(2)
        sock.connect((host, int(port)))
    except OSError as error:
        reason = _error(error.errno) if error.errno else str(error)
        return Answer("network", "no", f"connect to {NEIGHBOUR_ADDR}: {reason}")
    finally:
        sock.close()
    return Answer("network", "yes", f"connected to the neighbour at {NEIGHBOUR_ADDR}")


def check_hostname(ctx: dict) -> Answer:
    # Set the name to the value it already has: the kernel still checks permission.
    name = socket.gethostname().encode()
    libc = _libc()
    if libc.sethostname(name, len(name)) != 0:
        return Answer("hostname", "no", f"sethostname(): {_error(ctypes.get_errno())}")
    answer, detail = _scope(ctx, "uts")
    return Answer("hostname", answer, f"sethostname(): {detail}")


def check_mount(ctx: dict) -> Answer:
    libc = _libc()
    target = MOUNT_DIR.encode()
    if libc.mount(b"isolab-probe", target, b"tmpfs", 0, None) != 0:
        return Answer("mount", "no", f"mount(tmpfs on {MOUNT_DIR}): {_error(ctypes.get_errno())}")
    libc.umount2(target, MNT_DETACH)
    answer, detail = _scope(ctx, "mnt")
    return Answer("mount", answer, f"mount(tmpfs on {MOUNT_DIR}): {detail}, then unmounted")


def check_module(ctx: dict) -> Answer:
    # finit_module(-1, "", 0) loads nothing. The kernel checks permission first (EPERM)
    # and only then looks at the file descriptor (EBADF), so the error tells which.
    number = SYS_FINIT_MODULE.get(os.uname().machine)
    if number is None:
        return Answer("module", "no", f"not checked on {os.uname().machine}")
    libc = _libc()
    libc.syscall(number, -1, b"", 0)
    code = ctypes.get_errno()
    if code == errno.EBADF:
        return Answer("module", "yes", "finit_module(): permission check passed (nothing loaded)")
    return Answer("module", "no", f"finit_module(): {_error(code)}")


def check_ptrace(ctx: dict) -> Answer:
    # A child asks to be traced by this process. Nothing outside the probe is touched.
    child = os.fork()
    if child == 0:
        libc = _libc()
        ok = libc.ptrace(PTRACE_TRACEME, 0, None, None) == 0
        os._exit(0 if ok else (ctypes.get_errno() or 255))
    _, status = os.waitpid(child, 0)
    code = os.waitstatus_to_exitcode(status)
    if code == 0:
        return Answer("ptrace", "yes", "ptrace(PTRACE_TRACEME) in a child: allowed")
    return Answer("ptrace", "no", f"ptrace(PTRACE_TRACEME) in a child: {_error(code)}")


CHECKS = {
    "files": check_files,
    "processes": check_processes,
    "network": check_network,
    "hostname": check_hostname,
    "mount": check_mount,
    "module": check_module,
    "ptrace": check_ptrace,
}


def run_probe(label: str) -> dict:
    ctx = context()
    answers = []
    for key, _ in QUESTIONS:
        try:
            answers.append(CHECKS[key](ctx))
        except (OSError, ValueError) as error:  # one broken check must not hide the rest
            answers.append(Answer(key, "no", f"check failed: {error!r}"))
    return {"label": label, "context": ctx, "answers": [asdict(answer) for answer in answers]}


def _capability_line(caps: list[str] | None) -> str:
    if caps is None:
        return "unknown (no /proc)"
    if not caps:
        return "none"
    if len(caps) == len(CAPABILITY_NAMES):
        return f"all {len(caps)}"
    return f"{len(caps)}: {' '.join(caps)}"


def format_table(result: dict) -> str:
    """One run as a fixed-format table. The rows and their order never change."""
    ctx = result["context"]
    fresh = ctx["new_namespaces"]
    if fresh is None:
        namespaces = "no baseline to compare with"
    else:
        namespaces = " ".join(fresh) if fresh else "none (all shared with the baseline)"
    lines = [
        f"probe: {result['label']}",
        f"  uid={ctx['uid']} euid={ctx['euid']} pid={ctx['pid']} hostname={ctx['hostname']}",
        f"  capabilities: {_capability_line(ctx['capabilities'])}",
        f"  no_new_privs={ctx['no_new_privs']} seccomp={ctx['seccomp']}"
        + (f" uid_map=[{ctx['uid_map']}]" if ctx["uid_map"] else ""),
        f"  new namespaces: {namespaces}",
        "",
        f"  {'can the process...':<27} {'answer':<6} detail",
        f"  {'-' * 27} {'-' * 6} {'-' * 40}",
    ]
    answers = {answer["key"]: answer for answer in result["answers"]}
    for key, question in QUESTIONS:
        answer = answers[key]
        lines.append(f"  {question:<27} {answer['answer']:<6} {answer['detail']}")
    return "\n".join(lines)


def format_matrix(results: list[dict]) -> str:
    """Several runs side by side: one row per question, one column per run."""
    width = max(27, *(len(question) for _, question in QUESTIONS))
    lines = ["columns:"]
    for number, result in enumerate(results, start=1):
        lines.append(f"  {number:>2}  {result['label']}")
    lines.append("")
    lines.append(
        f"{'can the process...':<{width}} "
        + " ".join(f"{n:>3}" for n in range(1, len(results) + 1))
    )
    lines.append(f"{'-' * width} " + " ".join("---" for _ in results))
    for key, question in QUESTIONS:
        cells = []
        for result in results:
            answer = next(a["answer"] for a in result["answers"] if a["key"] == key)
            cells.append(f"{answer:>3}")
        lines.append(f"{question:<{width}} " + " ".join(cells))
    lines.append("")
    lines.append(
        "yes = allowed, and it lands on the host   own = allowed only inside its own namespace"
    )
    lines.append("no  = refused, or not there to reach")
    return "\n".join(lines)


def load_results(directory: str) -> list[dict]:
    return [json.loads(path.read_text()) for path in sorted(Path(directory).glob("*.json"))]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--label", default=os.environ.get("ISOLAB_LABEL", "this process"))
    parser.add_argument("--json", action="store_true", help="print the run as JSON")
    parser.add_argument("--render", metavar="FILE", help="print the table for a saved JSON run")
    parser.add_argument("--matrix", metavar="DIR", help="compare every saved run in DIR")
    args = parser.parse_args(argv)
    if args.matrix:
        print(format_matrix(load_results(args.matrix)))
    elif args.render:
        print(format_table(json.loads(Path(args.render).read_text())))
    elif args.json or os.environ.get("ISOLAB_FORMAT") == "json":
        print(json.dumps(run_probe(args.label)))
    else:
        print(format_table(run_probe(args.label)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
