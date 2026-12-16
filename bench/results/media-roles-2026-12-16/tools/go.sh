#!/usr/bin/env bash
# M15-T42 outer loop (detached with setsid/nohup by run.sh): opens quiet.sh windows until
# ALLDONE or STOP, so a killed driver or window resumes from the rows already in
# <out>/rows.tsv. A pid file keeps one go.sh.
O=$1
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$O"
if [ -f "$O/go.pid" ] && kill -0 "$(cat "$O/go.pid" 2>/dev/null)" 2>/dev/null; then
  echo "[$(date +%T)] go already running (pid $(cat "$O/go.pid"))" >>"$O/run.log"
  exit 0
fi
echo $$ >"$O/go.pid"
n=0
while [ ! -f "$O/ALLDONE" ] && [ ! -f "$O/STOP" ]; do
  n=$((n + 1))
  if [ "$n" -gt 15 ]; then
    echo "[$(date +%T)] 15 windows, giving up" >>"$O/run.log"
    break
  fi
  echo "[$(date +%T)] window $n" >>"$O/run.log"
  /root/akio-bench/quiet.sh run bash "$HERE/window.sh" "$O" >>"$O/run.log" 2>&1 || true
  sleep 2
done
echo "[$(date +%T)] GO-DONE" >>"$O/run.log"
rm -f "$O/go.pid"
