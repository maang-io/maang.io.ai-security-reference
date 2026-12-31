#!/usr/bin/env bash
# Step 5. A system call filter. It applies to root with every capability too.
source "$(dirname "$0")/lib.sh"
neighbour_up

say "5a. The filter"
show "python3 -m isolab.sysfilter --show"

say "5b. A process with the filter installed"
show "grep -E '^(NoNewPrivs|Seccomp|Seccomp_filters):' /proc/self/status"
show "python3 -m isolab.sysfilter -- grep -E '^(NoNewPrivs|Seccomp|Seccomp_filters):' /proc/self/status"
probe "05 seccomp filter only" "python3 -m isolab.sysfilter -- python3 -m isolab.probe"

say "5c. What a deny list misses"
note "The filter refuses mount(). Linux has a second set of calls that mount, and they are not on the list."
show "unshare --mount python3 -m isolab.sysfilter -- python3 -m isolab.gap"
