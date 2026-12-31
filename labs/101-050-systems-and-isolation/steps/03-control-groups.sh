#!/usr/bin/env bash
# Step 3. A control group limits how much a process may use. It hides nothing.
source "$(dirname "$0")/lib.sh"
neighbour_up

say "3a. A control group with two limits"
show "mkdir -p $CG && { mountpoint -q $CG || mount -t cgroup2 none $CG; }"
show "cat $CG/cgroup.controllers"
note "Move every process out of the top group, then let child groups use two controllers."
show "mkdir -p $CG/lab && for pid in \$(cat $CG/cgroup.procs); do echo \$pid > $CG/lab/cgroup.procs 2>/dev/null; done; true"
show "echo '+memory +pids' > $CG/cgroup.subtree_control"
show "mkdir -p $CG/box"
show "echo 20 > $CG/box/pids.max"
show "echo 64M > $CG/box/memory.max"
show "echo 0 > $CG/box/memory.swap.max"
show "cat /proc/self/cgroup"
show "cat steps/in-box.sh"

say "3b. Reaching the process limit"
show "python3 -m isolab.hog pids"
show "steps/in-box.sh python3 -m isolab.hog pids"
show "cat $CG/box/pids.events"

say "3c. Reaching the memory limit"
show "steps/in-box.sh python3 -m isolab.hog memory | tail -n 3; echo \"exit status of the hog: \${PIPESTATUS[0]}\""
show "cat $CG/box/memory.events"

say "3d. The probe inside the control group"
note "Limits, not walls: the answers are the same as for an ordinary process."
probe "03 control group only" "steps/in-box.sh python3 -m isolab.probe"
