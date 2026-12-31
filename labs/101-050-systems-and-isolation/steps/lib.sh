# Shared by the step scripts. Source it from a step; do not run it.

LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$LAB" || exit 1
export PYTHONPATH="$LAB"
export ISOLAB_RESULTS="${ISOLAB_RESULTS:-/tmp/isolab/results}"
mkdir -p "$ISOLAB_RESULTS"

# The namespaces of this shell. Every probe compares its own namespaces with this list,
# so it can tell "allowed on the host" from "allowed only in my own namespace".
ISOLAB_BASELINE_NS="$(for ns in /proc/$$/ns/*; do readlink "$ns"; done | tr '\n' ' ')"
export ISOLAB_BASELINE_NS

SECRET=/srv/isolab/host-secret.txt
CG=/run/isolab/cgroup
AS_LEARNER="setpriv --reuid=1000 --regid=1000 --clear-groups"

say() { printf '\n== %s ==\n' "$*"; }
note() { printf '# %s\n' "$*"; }

# show 'COMMAND': print the command, run it, and print the exit status if it failed.
show() {
  printf '$ %s\n' "$1"
  eval "$1"
  local status=$?
  if [ "$status" -ne 0 ]; then printf '(exit status %s)\n' "$status"; fi
  return 0
}

# probe 'LABEL' 'COMMAND': run a command that ends in the probe, save the answers under
# the label, and print the table. The label and the JSON switch travel in the environment,
# so they pass through unshare, chroot, capsh and setpriv untouched.
probe() {
  local label="$1" command="$2" file
  file="$ISOLAB_RESULTS/$(printf '%s' "$label" | tr -c 'A-Za-z0-9' '-').json"
  printf '$ %s\n' "$command"
  if ISOLAB_LABEL="$label" ISOLAB_FORMAT=json eval "$command" >"$file"; then
    python3 -m isolab.probe --render "$file"
  else
    printf '(the command failed, exit status %s; no table)\n' "$?"
    rm -f "$file"
  fi
}

# The neighbour: a root-only file and a service on loopback, both on the host side of
# every boundary the lab builds. The probe tries to read one and to reach the other.
neighbour_up() {
  mkdir -p "$(dirname "$SECRET")"
  if [ ! -f "$SECRET" ]; then
    echo "host secret: LAB-FAKE-not-a-real-secret" >"$SECRET"
    chmod 600 "$SECRET"
  fi
  if ! pgrep -f isolab.metadata_stub >/dev/null; then
    nohup python3 -m isolab.metadata_stub >/dev/null 2>&1 &
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      python3 -c 'import socket; socket.create_connection(("127.0.0.1", 8169), 1)' 2>/dev/null && break
      sleep 0.2
    done
  fi
}

# A writable control group tree with one child group, "box", that has the memory and pids
# controllers. Step 3 shows these commands one by one; later steps call this quietly.
cgroup_up() {
  mountpoint -q "$CG" || { mkdir -p "$CG" && mount -t cgroup2 none "$CG"; } || return 1
  mkdir -p "$CG/lab"
  # A group that has child groups with controllers may not hold processes itself,
  # so every process moves from the top group into "lab" first.
  for pid in $(cat "$CG/cgroup.procs"); do echo "$pid" >"$CG/lab/cgroup.procs" 2>/dev/null; done
  echo "+memory +pids" >"$CG/cgroup.subtree_control" || return 1
  mkdir -p "$CG/box"
}
