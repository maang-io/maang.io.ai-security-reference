#!/usr/bin/env bash
# Run every step in order, from a clean set of results.
set -u
here="$(dirname "$0")"
rm -rf "${ISOLAB_RESULTS:-/tmp/isolab/results}"
for step in 01-ordinary-process 02-namespaces 03-control-groups 04-capabilities 05-seccomp \
  06-all-together 07-results extra-setuid-helper; do
  "$here/$step.sh" || exit 1
done
