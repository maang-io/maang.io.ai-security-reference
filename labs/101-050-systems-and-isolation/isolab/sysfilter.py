"""A small system call filter (seccomp), built by hand so that every instruction is visible.

    python3 -m isolab.sysfilter --show                 # print the filter program
    python3 -m isolab.sysfilter -- python3 -m isolab.probe   # install it, then run a command

The filter is a deny list: it refuses the calls in DENIED and network sockets, and allows
everything else. That keeps it short enough to read. It is the weak form. A filter that
protects a real sandbox is an allow list: it names the calls the program needs and refuses
the rest, so a call added to the kernel next year is refused by default.

The filter is a classic BPF program. The kernel runs it on every system call the process
makes, before the call itself. It sees the call number, the architecture and the six raw
argument values, and nothing else: it cannot follow a pointer, so it cannot look at a path.
Once installed, a filter cannot be removed, and child processes inherit it.
"""

from __future__ import annotations

import ctypes
import errno
import os
import struct
import sys

# Call numbers differ by architecture, so the filter checks the architecture first.
AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
SYSCALLS = {
    "x86_64": {
        "mount": 165,
        "umount2": 166,
        "pivot_root": 155,
        "ptrace": 101,
        "init_module": 175,
        "finit_module": 313,
        "delete_module": 176,
        "socket": 41,
    },
    "aarch64": {
        "mount": 40,
        "umount2": 39,
        "pivot_root": 41,
        "ptrace": 117,
        "init_module": 105,
        "finit_module": 273,
        "delete_module": 106,
        "socket": 198,
    },
}
DENIED = [
    "mount",
    "umount2",
    "pivot_root",
    "ptrace",
    "init_module",
    "finit_module",
    "delete_module",
]
AF_UNIX = 1  # the one socket family the filter still allows: local sockets, no network

# Offsets into struct seccomp_data, the only thing the filter can read.
OFFSET_NR = 0
OFFSET_ARCH = 4
OFFSET_ARG0 = 16  # low 32 bits of the first argument (both supported machines are little-endian)

# Classic BPF opcodes.
LOAD = 0x20  # BPF_LD | BPF_W | BPF_ABS: load a 32-bit word from seccomp_data
JUMP_EQ = 0x15  # BPF_JMP | BPF_JEQ | BPF_K
JUMP_GE = 0x35  # BPF_JMP | BPF_JGE | BPF_K
RETURN = 0x06  # BPF_RET | BPF_K

RET_ALLOW = 0x7FFF0000
RET_EPERM = 0x00050000 | errno.EPERM  # fail the call with "Operation not permitted"
RET_KILL = 0x80000000  # kill the process
X32_BIT = 0x40000000  # x86-64 only: the second (x32) call table starts here

PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2


def build_program(machine: str) -> list[tuple[int, int, int, int]]:
    """The filter as (opcode, jump-if-true, jump-if-false, value) instructions."""
    numbers = SYSCALLS[machine]
    steps: list[tuple] = [
        (LOAD, 0, 0, OFFSET_ARCH),
        (JUMP_EQ, 0, "kill", AUDIT_ARCH[machine]),  # another architecture's numbers: stop
        (LOAD, 0, 0, OFFSET_NR),
    ]
    if machine == "x86_64":
        steps.append((JUMP_GE, "deny", 0, X32_BIT))
    for name in DENIED:
        steps.append((JUMP_EQ, "deny", 0, numbers[name]))
    steps += [
        (JUMP_EQ, 0, "allow", numbers["socket"]),
        (LOAD, 0, 0, OFFSET_ARG0),  # socket(family, ...): look at the family
        (JUMP_EQ, "allow", "deny", AF_UNIX),
    ]
    labels = {"allow": len(steps), "deny": len(steps) + 1, "kill": len(steps) + 2}
    steps += [(RETURN, 0, 0, RET_ALLOW), (RETURN, 0, 0, RET_EPERM), (RETURN, 0, 0, RET_KILL)]

    def offset(target, index: int) -> int:
        return labels[target] - (index + 1) if isinstance(target, str) else target

    return [(op, offset(jt, i), offset(jf, i), k) for i, (op, jt, jf, k) in enumerate(steps)]


def describe(machine: str) -> str:
    """The filter in words, one line per instruction."""
    names = {number: name for name, number in SYSCALLS[machine].items()}
    program = build_program(machine)
    lines = [f"seccomp filter for {machine}: {len(program)} instructions"]
    loaded = ""
    for index, (op, jt, jf, k) in enumerate(program):
        if op == LOAD:
            loaded = {OFFSET_ARCH: "architecture", OFFSET_NR: "call number"}.get(k, "argument 0")
            text = f"load the {loaded}"
        elif op == RETURN:
            text = {RET_ALLOW: "ALLOW", RET_EPERM: "DENY with EPERM", RET_KILL: "KILL the process"}[
                k
            ]
        else:
            if loaded == "architecture":
                what = f"{machine} ({k:#x})"
            elif loaded == "call number":
                what = f"{names.get(k, 'the x32 range')} ({k})"
            else:
                what = f"AF_UNIX ({k})"
            compare = "==" if op == JUMP_EQ else ">="
            text = f"if {compare} {what}: go to {index + 1 + jt}, else go to {index + 1 + jf}"
        lines.append(f"  {index:>2}  {text}")
    return "\n".join(lines)


def pack(program: list[tuple[int, int, int, int]]) -> bytes:
    """Each instruction is a struct sock_filter: 16-bit opcode, two 8-bit jumps, 32-bit value."""
    return b"".join(struct.pack("=HBBI", *instruction) for instruction in program)


class _Program(ctypes.Structure):  # struct sock_fprog
    _fields_ = [("length", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def install(machine: str | None = None) -> None:
    """Install the filter on the calling process. There is no call that removes it."""
    machine = machine or os.uname().machine
    program = build_program(machine)
    buffer = ctypes.create_string_buffer(pack(program))
    handle = _Program(len(program), ctypes.addressof(buffer))
    libc = ctypes.CDLL(None, use_errno=True)
    # An unprivileged process must first give up gaining privilege through setuid programs.
    # Without that rule, a filter could be used to confuse a setuid-root program.
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS)")
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(handle), 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_SECCOMP)")


def main(argv: list[str]) -> int:
    machine = os.uname().machine
    if argv[:1] == ["--show"]:
        print(describe(machine if machine in SYSCALLS else "x86_64"))
        return 0
    if argv[:1] != ["--"] or len(argv) < 2:
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        print("usage: python3 -m isolab.sysfilter --show | -- COMMAND [ARG...]", file=sys.stderr)
        return 2
    if sys.platform != "linux" or machine not in SYSCALLS:
        print(f"seccomp needs Linux on x86_64 or aarch64 (this is {sys.platform} {machine})")
        return 2
    install(machine)
    os.execvp(argv[1], argv[1:])
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
