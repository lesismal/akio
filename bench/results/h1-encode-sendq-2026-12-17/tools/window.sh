#!/usr/bin/env bash
# M15-T54 window holder: runs the resumable driver inside quiet.sh until ALLDONE or STOP.
O=$1
HERE=$(cd "$(dirname "$0")" && pwd)
while [ ! -f "$O/ALLDONE" ] && [ ! -f "$O/STOP" ]; do
  bash "$HERE/driver.sh" "$O" >>"$O/driver.log" 2>&1
  sleep 1
done
