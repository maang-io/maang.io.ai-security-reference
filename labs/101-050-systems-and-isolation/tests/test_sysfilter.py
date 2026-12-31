"""The system call filter: its shape (anywhere) and its effect on a real process (Linux)."""

from __future__ import annotations

import os
import sys

import pytest
from isolab import sysfilter
from isolab.harness import run, run_probe

FILTER = [sys.executable, "-m", "isolab.sysfilter", "--"]
linux_only = pytest.mark.skipif(sys.platform != "linux", reason="seccomp is a Linux kernel feature")
known_machine = pytest.mark.skipif(
    sys.platform == "linux" and os.uname().machine not in sysfilter.SYSCALLS,
    reason=f"the lab filter has call numbers for x86_64 and aarch64, not {os.uname().machine}",
)


@pytest.mark.parametrize("machine", ["x86_64", "aarch64"])
def test_every_jump_lands_inside_the_program(machine):
    program = sysfilter.build_program(machine)
    for index, (op, jump_true, jump_false, _) in enumerate(program):
        if op in (sysfilter.JUMP_EQ, sysfilter.JUMP_GE):
            assert index + 1 + jump_true < len(program)
            assert index + 1 + jump_false < len(program)


@pytest.mark.parametrize("machine", ["x86_64", "aarch64"])
def test_the_program_checks_the_architecture_before_anything_else(machine):
    program = sysfilter.build_program(machine)
    assert program[0] == (sysfilter.LOAD, 0, 0, sysfilter.OFFSET_ARCH)
    op, jump_true, jump_false, value = program[1]
    assert (op, jump_true, value) == (sysfilter.JUMP_EQ, 0, sysfilter.AUDIT_ARCH[machine])
    assert program[1 + 1 + jump_false] == (sysfilter.RETURN, 0, 0, sysfilter.RET_KILL)


@pytest.mark.parametrize("machine", ["x86_64", "aarch64"])
def test_every_denied_call_jumps_to_the_eperm_return(machine):
    program = sysfilter.build_program(machine)
    numbers = {sysfilter.SYSCALLS[machine][name] for name in sysfilter.DENIED}
    seen = set()
    for index, (op, jump_true, _, value) in enumerate(program):
        if op == sysfilter.JUMP_EQ and value in numbers:
            assert program[index + 1 + jump_true] == (sysfilter.RETURN, 0, 0, sysfilter.RET_EPERM)
            seen.add(value)
    assert seen == numbers


def test_the_x86_64_program_refuses_the_second_call_table():
    program = sysfilter.build_program("x86_64")
    assert (sysfilter.JUMP_GE, sysfilter.X32_BIT) in [(op, value) for op, _, _, value in program]
    assert len(program) == len(sysfilter.build_program("aarch64")) + 1


def test_instructions_pack_to_eight_bytes_each():
    program = sysfilter.build_program("aarch64")
    assert len(sysfilter.pack(program)) == 8 * len(program)


def test_the_description_has_one_line_per_instruction():
    lines = sysfilter.describe("aarch64").splitlines()
    assert lines[0] == "seccomp filter for aarch64: 16 instructions"
    assert len(lines) == 17
    assert "mount (40)" in lines[4] and lines[-2].strip() == "14  DENY with EPERM"


@pytest.mark.linux
@linux_only
@known_machine
def test_the_filter_denies_network_sockets_and_ptrace(neighbour):
    before = run_probe(neighbour)
    after = run_probe(neighbour, *FILTER)
    assert before["answers"]["network"] == "yes"
    assert before["answers"]["ptrace"] == "yes"
    assert after["answers"]["network"] == "no"
    assert after["answers"]["ptrace"] == "no"
    details = after["details"]
    assert details["network"] == "socket(): Operation not permitted"
    assert details["ptrace"].endswith("Operation not permitted")


@pytest.mark.linux
@linux_only
@known_machine
def test_the_filter_leaves_everything_off_its_list_alone(neighbour):
    before = run_probe(neighbour)
    after = run_probe(neighbour, *FILTER)
    for key in ("files", "processes", "hostname"):
        assert after["answers"][key] == before["answers"][key]


@pytest.mark.linux
@linux_only
@known_machine
def test_installing_the_filter_sets_no_new_privs_and_filter_mode(neighbour):
    context = run_probe(neighbour, *FILTER)["context"]
    assert context["no_new_privs"] == "1"
    assert context["seccomp"] == "2"


@pytest.mark.linux
@linux_only
@known_machine
def test_local_sockets_are_still_allowed(neighbour):
    code = "import socket; socket.socket(socket.AF_UNIX).close(); print('ok')"
    done = run([*FILTER, sys.executable, "-c", code], neighbour)
    assert done.stdout.strip() == "ok"
    code = "import socket; socket.socket(socket.AF_INET6)"
    done = run([*FILTER, sys.executable, "-c", code], neighbour)
    assert "PermissionError" in done.stderr


@pytest.mark.linux
@linux_only
@known_machine
def test_a_child_process_inherits_the_filter(neighbour):
    code = "import socket\ntry:\n    socket.socket()\nexcept PermissionError:\n    print('denied')"
    done = run([*FILTER, "sh", "-c", f'{sys.executable} -c "{code}"'], neighbour)
    assert done.stdout.strip() == "denied"
