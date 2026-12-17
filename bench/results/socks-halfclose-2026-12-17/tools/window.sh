#!/usr/bin/env bash
# M15-T47 window holder: restarts the resumable driver until ALLDONE or STOP.
O=$1
HERE=$(cd "$(dirname "$0")" && pwd)
while [ ! -f "$O/ALLDONE" ] && [ ! -f "$O/STOP" ]; do
  bash "$HERE/driver.sh" "$O" >>"$O/driver.log" 2>&1
  sleep 1
done
