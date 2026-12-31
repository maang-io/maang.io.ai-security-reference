#!/usr/bin/env bash
# Step 7. Every saved probe run, side by side.
source "$(dirname "$0")/lib.sh"

say "7. Results: what the process can do at each step"
show "python3 -m isolab.probe --matrix $ISOLAB_RESULTS"
