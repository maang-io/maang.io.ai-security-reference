#!/usr/bin/env bash
# Step 2. The same probe inside new namespaces, added one at a time.
source "$(dirname "$0")/lib.sh"
neighbour_up
ROOT="steps/enter-root.sh"

say "2a. A new pid namespace"
note "The process is pid 1 in its own namespace. /proc is still the old mount, so the list is the old list."
probe "02a pid" "unshare --pid --fork python3 -m isolab.probe"

say "2b. A new mount namespace, with its own /proc"
show "unshare --pid --fork --mount --mount-proc ps -eo pid,user,args"
probe "02b pid mount" "unshare --pid --fork --mount --mount-proc python3 -m isolab.probe"

say "2c. A new root filesystem in that mount namespace"
note "A mount namespace starts as a copy of the host's mounts. It hides nothing until the root changes."
show "unshare --pid --fork --mount $ROOT ls /"
show "unshare --pid --fork --mount $ROOT ls /srv"
probe "02c pid mount root" "unshare --pid --fork --mount $ROOT python3 -m isolab.probe"

say "2d. A new UTS namespace (hostname)"
show "unshare --uts sh -c 'hostname inside-the-box; hostname'"
show "hostname"
probe "02d pid mount root uts" "unshare --pid --fork --mount --uts $ROOT python3 -m isolab.probe"

say "2e. A new network namespace"
show "unshare --net ip -brief addr"
probe "02e pid mount root uts net" "unshare --pid --fork --mount --uts --net $ROOT python3 -m isolab.probe"

say "2f. A user namespace, started by an ordinary user"
note "uid 1000 has no capabilities. Inside a user namespace it is uid 0 with every capability,"
note "but only over the namespaces it created. Outside, it is still uid 1000."
show "$AS_LEARNER id"
show "$AS_LEARNER unshare --uts hostname inside-the-box"
if $AS_LEARNER unshare --user --map-root-user --uts hostname inside-the-box 2>/dev/null; then
  show "$AS_LEARNER unshare --user --map-root-user sh -c 'id; cat /proc/self/uid_map; grep CapEff /proc/self/status'"
  probe "02f user uts net mount pid as uid 1000" \
    "$AS_LEARNER unshare --user --map-root-user --uts --net --mount --pid --fork python3 -m isolab.probe"
  note "Inside Docker, a user namespace cannot mount a new /proc, because Docker hides parts of /proc:"
  show "$AS_LEARNER unshare --user --map-root-user --mount --pid --fork --mount-proc true"
else
  note "Skipped: this host does not let an unprivileged user create a user namespace"
  note "(for example Ubuntu with kernel.apparmor_restrict_unprivileged_userns=1)."
fi

say "2g. What the lab box itself refuses"
note "The box is a Docker container, so Docker's own system call filter is already in force."
show "unshare --mount sh -c 'mount -t tmpfs none /mnt && mkdir /mnt/old && cd /mnt && pivot_root . old'"
