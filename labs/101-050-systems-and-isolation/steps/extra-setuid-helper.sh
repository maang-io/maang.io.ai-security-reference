#!/usr/bin/env bash
# Extra, for the lesson on privilege: how an ordinary user gains root's file access through
# one setuid program, and the process flag that switches that path off.
source "$(dirname "$0")/lib.sh"
neighbour_up
HELPER=/usr/local/bin/showlog

say "A setuid helper that does more than it was meant to"
note "An administrator wants ordinary users to read one root-only log, and installs a copy of"
note "cat that runs as root. The helper never checks which file it was asked for."
show "install -o root -g root -m 4755 /usr/bin/cat $HELPER"
show "ls -l $HELPER"
show "$AS_LEARNER cat $SECRET"
show "$AS_LEARNER $HELPER $SECRET"

say "The same call from a process that set no_new_privs"
note "With no_new_privs set, exec ignores the setuid bit. The flag cannot be cleared and children inherit it."
show "$AS_LEARNER --no-new-privs $HELPER $SECRET"
show "rm $HELPER"
