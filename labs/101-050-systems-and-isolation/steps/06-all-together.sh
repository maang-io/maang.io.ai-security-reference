#!/usr/bin/env bash
# Step 6. Every layer at once: this is, in outline, what a container runtime sets up.
source "$(dirname "$0")/lib.sh"
neighbour_up

say "6. Namespaces, a new root, a control group, no capabilities, uid 1000 and the filter"
if cgroup_up; then
  echo 20 >"$CG/box/pids.max"
  echo 64M >"$CG/box/memory.max"
  BOX="steps/in-box.sh "
else
  note "No writable control group tree here, so this run has no resource limits."
  BOX=""
fi
probe "06 all layers" \
  "${BOX}unshare --pid --fork --mount --uts --net --ipc steps/enter-root.sh capsh --drop=all --gid=1000 --uid=1000 -- -c 'python3 -m isolab.sysfilter -- python3 -m isolab.probe'"

note "The same box, asked for its process list and for more processes than the group allows:"
show "${BOX}unshare --pid --fork --mount --uts --net --ipc steps/enter-root.sh capsh --drop=all --gid=1000 --uid=1000 -- -c 'ps -eo pid,user,args; python3 -m isolab.hog pids'"
