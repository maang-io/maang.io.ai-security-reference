#!/usr/bin/env bash
# Step 4. Root's power is split into capabilities. Drop them and see what goes.
source "$(dirname "$0")/lib.sh"
neighbour_up

say "4a. What this process holds"
show "capsh --print | head -n 2"

say "4b. Drop one capability: CAP_SYS_ADMIN"
probe "04a root without cap_sys_admin" "capsh --drop=cap_sys_admin -- -c 'python3 -m isolab.probe'"

say "4c. Drop every capability, stay uid 0"
note "uid 0 still owns root's files, so ordinary file permissions still let it in."
probe "04b root with no capabilities" "capsh --drop=all -- -c 'python3 -m isolab.probe'"

say "4d. No capabilities and an ordinary user id"
probe "04c uid 1000" "$AS_LEARNER python3 -m isolab.probe"
