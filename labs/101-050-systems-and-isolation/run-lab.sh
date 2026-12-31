#!/usr/bin/env bash
# Open the lab's Linux box, or run one command in it.
#
#   ./run-lab.sh                      an interactive shell
#   ./run-lab.sh steps/all.sh         run every step
#
# The flags, and why each is there (the README says more):
#   --cap-add SYS_ADMIN                Creating namespaces, mounting and setting a hostname
#                                      all need this capability, and Docker's default
#                                      system call filter only allows unshare, mount and
#                                      setns to a container that has it.
#   --security-opt apparmor=unconfined On a Linux host, Docker's AppArmor profile refuses
#                                      mount() even with the capability. Docker Desktop
#                                      has no AppArmor, so there this flag changes nothing.
#   -v <repo>:/repo:ro                 The code, read-only. Stops accidental writes; root with SYS_ADMIN can remount it.
# Not used: --privileged, --pid=host, --network=host, seccomp=unconfined.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
docker build --quiet --tag isolab-101-050 "$here" >/dev/null
tty=""
if [ -t 0 ] && [ -t 1 ]; then tty="--tty"; fi
exec docker run --rm --interactive $tty \
  --cap-add SYS_ADMIN \
  --security-opt apparmor=unconfined \
  --volume "$repo:/repo:ro" \
  isolab-101-050 "$@"
