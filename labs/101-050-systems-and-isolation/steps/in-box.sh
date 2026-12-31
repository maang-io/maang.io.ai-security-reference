#!/bin/sh
# Run a command inside the "box" control group: join the group, then become the command.
#   steps/in-box.sh COMMAND [ARG...]
echo $$ >/run/isolab/cgroup/box/cgroup.procs
exec "$@"
