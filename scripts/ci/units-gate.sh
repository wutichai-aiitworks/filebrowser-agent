#!/bin/sh
# systemd-analyze security, offline, on both shipped units: the overall
# exposure of each must be <= MAX_EXPOSURE (default 1.5, "OK").
# Needs systemd-analyze (Debian: apt-get install systemd). Used by
# scripts/linux-check.sh (units) and .woodpecker/main-ci.yml (units step).
#
#   scripts/ci/units-gate.sh [DEPLOY_DIR]     (default: deploy)
set -eu
DIR="${1:-deploy}"
MAX="${MAX_EXPOSURE:-1.5}"
fail=0
for u in filebrowser-agent fbhub; do
  if ! line=$(systemd-analyze security --offline=true "$DIR/$u.service" 2>&1 | grep 'Overall exposure'); then
    echo "$u: systemd-analyze gave no exposure score" >&2
    fail=1
    continue
  fi
  echo "$u: $line"
  score=$(echo "$line" | sed -E 's/.*: ([0-9.]+) .*/\1/')
  if ! awk -v s="$score" -v m="$MAX" 'BEGIN{exit !(s<=m)}'; then
    echo "$u: exposure $score > $MAX" >&2
    fail=1
  fi
done
exit $fail
