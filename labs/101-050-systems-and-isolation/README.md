# Lab 101/050: Build a Container by Hand

> **This lab changes how one process on your machine is isolated, and nothing else.** It runs
> inside a throwaway Linux container, which is removed when you leave it. The "neighbour"
> service it starts listens on `127.0.0.1` only, and every credential it hands out is fake
> and says so. The setuid helper in the extra step is unsafe on purpose; the step installs
> it inside the container and deletes it again. Do not copy it to a real system.

A container is not one kernel feature. It is several ordinary ones used together:
namespaces (what a process can see), control groups (how much it can use), capabilities
(which of root's powers it holds) and a system call filter (which kernel calls it may make).
This lab adds them one at a time to a single process. After each one, a probe asks the
process the same seven questions, so you can see what each layer changed.

| File | What it is |
|---|---|
| `Dockerfile`, `run-lab.sh` | The lab's Linux box: a small image with `unshare`, `nsenter`, `setpriv`, `ip`, `capsh` and Python, and the one `docker run` line that opens it. |
| `isolab/probe.py` | The probe. Seven questions, a fixed-format table, and a side-by-side table of every saved run. |
| `isolab/sysfilter.py` | A seccomp filter of 16 instructions, built by hand with `ctypes`, with a command that installs it and then runs a program. |
| `isolab/gap.py` | What that filter misses: a mount made without calling `mount()`. |
| `isolab/hog.py` | Two programs that use processes or memory until something stops them. |
| `steps/01-…` to `steps/07-…` | One script per step. Each prints every command it runs. |
| `steps/enter-root.sh`, `steps/in-box.sh` | Two helpers: build a small root filesystem and enter it; join a control group. |
| `steps/extra-setuid-helper.sh` | Privilege escalation through one setuid program, and the flag that switches that path off. |
| `isolab/metadata_stub.py` | A local stand-in for a cloud instance metadata service, in an open mode and a token-required mode. It is also the "neighbour" the probe tries to reach. |
| `isolab/policy.py` | A broad role policy and a least-privilege one for the same job, as data, with a small evaluator. |
| `tests/` | Formatting, policy and metadata tests run anywhere. Tests marked `linux` need the kernel features. |

## Open the Linux box

Namespaces, control groups and seccomp are Linux kernel features. On macOS or Windows, run
the lab in Docker (Docker Desktop runs a Linux virtual machine, and the box uses its kernel).
On Linux you can use the same box, so that nothing touches your own system.

```bash
./run-lab.sh                 # a shell inside the box
./run-lab.sh steps/all.sh    # or: run every step and leave
```

`run-lab.sh` builds the image and runs this:

```bash
docker run --rm --interactive --tty \
  --cap-add SYS_ADMIN \
  --security-opt apparmor=unconfined \
  --volume "<this repo>:/repo:ro" \
  isolab-101-050
```

| Flag | Why it is needed |
|---|---|
| `--cap-add SYS_ADMIN` | Creating a namespace, mounting a filesystem and setting a hostname all need the `CAP_SYS_ADMIN` capability, which Docker removes by default. Docker's default system call filter also allows `unshare`, `mount` and `setns` only to a container that holds it. |
| `--security-opt apparmor=unconfined` | On a Linux host, Docker's default AppArmor profile refuses `mount()` even with the capability. Docker Desktop has no AppArmor, so there the flag changes nothing. |
| `--volume …:/repo:ro` | The code, mounted read-only. This stops accidental writes. It is not a guarantee: root in the box holds `CAP_SYS_ADMIN` and can remount `/repo` read-write. |

Not used, and not needed: `--privileged`, `--pid=host`, `--network=host`,
`--security-opt seccomp=unconfined`. Docker's own filter stays on, and step 2 shows one call
it refuses (`pivot_root`).

`CAP_SYS_ADMIN` is a wide capability, and a container that holds it is not a safe place for
code you do not trust. It is here because building isolation is itself a privileged job.
Use the box for this lab only.

## The steps

Run them in order inside the box. Each one saves its probe results, and step 7 prints them
side by side.

```bash
steps/01-ordinary-process.sh   # what a process sees with no isolation
steps/02-namespaces.sh         # pid, mount (and a new root), uts, net, user: one at a time
steps/03-control-groups.sh     # a pids limit and a memory limit, and what happens at each
steps/04-capabilities.sh       # drop CAP_SYS_ADMIN, then every capability, then leave uid 0
steps/05-seccomp.sh            # a system call filter, and what a deny list misses
steps/06-all-together.sh       # every layer on one process
steps/07-results.sh            # the table
steps/extra-setuid-helper.sh   # for the lesson on privilege
```

You can also run the probe behind any command of your own:

```bash
python3 -m isolab.probe
unshare --uts --net python3 -m isolab.probe
python3 -m isolab.sysfilter -- python3 -m isolab.probe
```

### The probe

| Question | How it is checked | Harmless because |
|---|---|---|
| read a host file | opens `/srv/isolab/host-secret.txt` (mode 600, owner root) | read only |
| see other processes | looks for the neighbour service in `/proc` | read only |
| open a network connection | connects to the neighbour at `127.0.0.1:8169` | loopback, no data sent |
| change the hostname | `sethostname()` with the name it already has | nothing changes |
| mount a filesystem | mounts a `tmpfs` on `/mnt`, then unmounts it | removed at once |
| load a kernel module | `finit_module(-1, "", 0)` | the kernel checks permission before the file descriptor, so nothing is loaded |
| trace a process | a child of the probe calls `ptrace(PTRACE_TRACEME)` | only the probe's own child is involved |

Answers are `yes` (allowed, and the effect lands on the host the probe started from), `own`
(allowed, but only inside the process's own namespace) and `no` (refused, or not there to
reach). The probe knows `own` from `yes` because the step scripts pass it the list of the
box's namespaces in `ISOLAB_BASELINE_NS`.

"Load a kernel module" is `no` in every column, including the first. The box is itself a
Docker container, and Docker removes `CAP_SYS_MODULE` from every container unless you ask
for it. The lab does not ask.

### What this lab does not build

- It uses `chroot`, not `pivot_root`, to change the root. `chroot` is not a security
  boundary on its own: a process that keeps `CAP_SYS_CHROOT` can leave it. Step 6 removes
  every capability after the `chroot`. A container runtime uses `pivot_root` and unmounts
  the old root.
- The filter is a deny list of eight calls. A real profile is an allow list. Step 5 shows
  why.
- The user namespace step cannot mount its own `/proc`, because Docker hides parts of
  `/proc` from the box. That is a limit of running inside Docker, not of user namespaces.
- No network is set up inside the new network namespace. It has a loopback device that is
  down, and nothing else. Connecting a namespace to a network belongs to a later topic.
- Every layer shares one kernel with the host. A flaw in the kernel is outside what any of
  these layers can stop.

## Cloud identity, without a cloud

```bash
python3 -m isolab.metadata_stub --demo   # open mode against token-required mode
python3 -m isolab.policy                 # what stolen credentials could do under each role
```

Both run anywhere; neither makes a network call beyond loopback. The paths and header names
of the stand-in are its own. They follow the design of real metadata services and do not
copy any one provider's interface. The policy evaluator covers statements with an effect,
actions and resources, and nothing else.

## Tests

From the repo root:

```bash
uv run pytest -q labs/101-050-systems-and-isolation
```

On macOS this runs the formatting, policy, metadata and filter-shape tests and skips the
ones marked `linux`. To run all of them, use the box:

```bash
./run-lab.sh python3 -m pytest -q -p no:cacheprovider -rs /repo/labs/101-050-systems-and-isolation
```

CI runs both: the plain test run on the hosted Linux runner (where the seccomp tests run,
and the tests that need root are skipped with the reason), then the whole lab inside the box.
