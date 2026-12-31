"""Namespaces, capabilities, control groups: the probe's answers change as the lab says.

All of these need Linux. Most also need root with CAP_SYS_ADMIN, which the lab box
(./run-lab.sh) has and a hosted CI runner's ordinary user does not; those are skipped
there with the reason, and run in CI inside the lab box.
"""

from __future__ import annotations

import os
import re
import shutil
import sys

import pytest
from isolab.harness import collect, run, run_probe

pytestmark = [
    pytest.mark.linux,
    pytest.mark.skipif(sys.platform != "linux", reason="namespaces are a Linux kernel feature"),
]

IN_LAB_BOX = os.environ.get("ISOLAB_IN_LAB_BOX") == "1"
AS_LEARNER = ["setpriv", "--reuid=1000", "--regid=1000", "--clear-groups"]


def _can_unshare() -> bool:
    if sys.platform != "linux" or os.geteuid() != 0 or not shutil.which("unshare"):
        return False
    return run(["unshare", "--uts", "--mount", "true"], dict(os.environ)).returncode == 0


LINUX = sys.platform == "linux"
NOT_LINUX = "namespaces are a Linux kernel feature"
needs_root = pytest.mark.skipif(
    not _can_unshare(),
    reason="needs root with CAP_SYS_ADMIN to create namespaces; run it in the lab box (./run-lab.sh)"
    if LINUX
    else NOT_LINUX,
)
needs_capsh = pytest.mark.skipif(
    not shutil.which("capsh"), reason="needs capsh (libcap2-bin)" if LINUX else NOT_LINUX
)
lab_box_only = pytest.mark.skipif(
    not IN_LAB_BOX,
    reason="mounts a control group tree and starts a service, so it runs only in the lab box (./run-lab.sh)"
    if LINUX
    else NOT_LINUX,
)


@needs_root
def test_an_ordinary_root_process_can_do_all_of_it(neighbour):
    answers = run_probe(neighbour)["answers"]
    for key in ("files", "processes", "network", "hostname", "mount", "ptrace"):
        assert answers[key] == "yes", key


@needs_root
def test_a_pid_namespace_alone_still_shows_the_old_proc(neighbour):
    result = run_probe(neighbour, "unshare", "--pid", "--fork")
    assert result["context"]["pid"] == 1
    assert result["answers"]["processes"] == "yes"
    assert "from another pid namespace" in result["details"]["processes"]


@needs_root
def test_a_new_proc_mount_hides_the_other_processes(neighbour):
    result = run_probe(neighbour, "unshare", "--pid", "--fork", "--mount", "--mount-proc")
    assert result["answers"]["processes"] == "no"
    assert result["answers"]["files"] == "yes"  # a mount namespace copies the mounts
    assert result["answers"]["mount"] == "own"


@needs_root
def test_a_new_root_hides_the_host_file(neighbour):
    result = run_probe(neighbour, "unshare", "--pid", "--fork", "--mount", "steps/enter-root.sh")
    assert result["answers"]["files"] == "no"
    assert result["answers"]["network"] == "yes"  # the network is another namespace


@needs_root
def test_a_uts_namespace_makes_the_hostname_its_own(neighbour):
    result = run_probe(neighbour, "unshare", "--uts")
    assert result["answers"]["hostname"] == "own"
    assert result["context"]["new_namespaces"] == ["uts"]


@needs_root
def test_a_network_namespace_cannot_reach_the_neighbour(neighbour):
    result = run_probe(neighbour, "unshare", "--net")
    assert result["answers"]["network"] == "no"
    assert result["answers"]["files"] == "yes"


@needs_root
@needs_capsh
def test_without_cap_sys_admin_root_cannot_mount_or_rename_the_host(neighbour):
    command = f"{sys.executable} -m isolab.probe"
    result = collect(["capsh", "--drop=cap_sys_admin", "--", "-c", command], neighbour)["answers"]
    assert result["hostname"] == "no" and result["mount"] == "no"
    assert result["files"] == "yes" and result["network"] == "yes"


@needs_root
@needs_capsh
def test_root_with_no_capabilities_still_reads_its_own_files(neighbour):
    command = f"{sys.executable} -m isolab.probe"
    result = collect(["capsh", "--drop=all", "--", "-c", command], neighbour)["answers"]
    assert result["files"] == "yes"
    assert result["mount"] == "no"


@needs_root
def test_an_ordinary_user_cannot_read_the_root_only_file(neighbour):
    result = run_probe(neighbour, *AS_LEARNER)
    assert result["context"]["capabilities"] == []
    assert result["answers"]["files"] == "no"
    assert result["answers"]["hostname"] == "no"


def test_a_user_namespace_gives_root_only_over_what_it_created(neighbour):
    if not shutil.which("unshare"):
        pytest.skip("needs unshare (util-linux)")
    drop = AS_LEARNER if os.geteuid() == 0 else []
    wrapper = [*drop, "unshare", "--user", "--map-root-user", "--uts", "--net", "--mount"]
    if run([*wrapper, "hostname", "inside"], dict(os.environ)).returncode != 0:
        pytest.skip(
            "this host does not let an unprivileged user create a usable user namespace "
            "(for example kernel.apparmor_restrict_unprivileged_userns=1 on Ubuntu runners)"
        )
    result = run_probe(neighbour, *wrapper)
    assert result["context"]["uid"] == 0
    assert len(result["context"]["capabilities"]) >= 38
    assert result["answers"]["hostname"] == "own"
    assert result["answers"]["mount"] == "own"
    assert result["answers"]["network"] == "no"
    assert result["answers"]["files"] == "no"  # outside, it is still not root


@needs_root
@lab_box_only
def test_every_step_runs_and_the_last_box_can_do_none_of_it(tmp_path):
    env = dict(os.environ, ISOLAB_RESULTS=str(tmp_path / "results"))
    done = run(["steps/all.sh"], env, timeout=300)
    assert done.returncode == 0, done.stdout[-2000:] + done.stderr[-2000:]
    out = done.stdout + done.stderr
    # Control groups: the process limit and the memory limit both bite.
    assert "started 200 child processes and stopped at the lab ceiling" in out
    assert "child processes, then fork failed: Resource temporarily unavailable" in out
    assert "exit status of the hog: 137" in out
    assert re.search(r"^oom_kill [1-9]", out, re.MULTILINE)
    # The deny list refuses mount() and misses the newer calls.
    assert "mount(): Operation not permitted\nfsopen(): allowed" in out
    # The setuid helper reads the secret until no_new_privs is set.
    assert "showlog: /srv/isolab/host-secret.txt: Permission denied" in out
    matrix = out[out.index("can the process...            1") :].splitlines()
    rows = {line[:27].rstrip(): line[27:].split() for line in matrix[2:9]}
    assert rows["read a host file"][0] == "yes" and rows["mount a filesystem"][0] == "yes"
    assert all(row[-1] == "no" for row in rows.values())  # the last column is "06 all layers"
