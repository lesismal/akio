#!/usr/bin/env bash
set -uo pipefail
O=$1
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$O"
for attempt in 1 2 3; do
  if [ -f "$O/ALLDONE" ] || [ -f "$O/STOP" ]; then break; fi
  echo "[$(date +%T)] window attempt $attempt" >>"$O/run.log"
  bash "$HERE/window.sh" "$O" >>"$O/run.log" 2>&1 || true
  if [ -f "$O/ALLDONE" ] || [ -f "$O/STOP" ]; then break; fi
  sleep 10
done
