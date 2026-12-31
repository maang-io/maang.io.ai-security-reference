#!/usr/bin/env bash
# Step 1. What an ordinary process sees and can do, before any isolation.
source "$(dirname "$0")/lib.sh"

say "1. An ordinary process"
neighbour_up
note "The neighbour is running: a service on 127.0.0.1:8169 and a file only root can read."
show "ps -eo pid,user,args"
show "ls -l $SECRET"
show "hostname"
show "ip -brief addr"
show "wc -l < /proc/self/mounts"
show "id"
show "grep -E '^(CapEff|CapBnd|NoNewPrivs|Seccomp):' /proc/self/status"
show "capsh --decode=\$(grep CapEff /proc/self/status | cut -f2)"
show "readlink /proc/self/ns/pid /proc/self/ns/mnt /proc/self/ns/uts /proc/self/ns/net /proc/self/ns/user"

say "1. The probe, as an ordinary process"
probe "01 ordinary process" "python3 -m isolab.probe"
