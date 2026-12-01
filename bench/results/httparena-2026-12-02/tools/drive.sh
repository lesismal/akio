#!/bin/bash
# Waits for the image builds, then three exclusive rounds, each its own quiet.sh window.
# Between rounds: a 10 min gap so queued shared builds/tests get through, then queue only when
# no other session has a quiet.sh run queued or running (one exclusive waiter at a time).
D=/root/arena/ha1202
others() { pgrep -f "akio-bench/quiet.sh run" | wc -l; }
while ! grep -q BUILDDONE $D/build.status 2>/dev/null; do
  grep -q BUILDFAIL $D/build.status 2>/dev/null && { echo "build failed" >> $D/drive.status; exit 1; }
  sleep 20
done
for r in 1 2 3; do
  [ $r -gt 1 ] && sleep 600
  while [ "$(others)" -gt 0 ]; do sleep 30; done
  echo "$(date +%T) queue round $r" >> $D/drive.status
  /root/akio-bench/quiet.sh run $D/round.sh $r >> $D/round$r.out 2>&1
  echo "$(date +%T) round $r rc=$?" >> $D/drive.status
done
echo DRIVEDONE >> $D/drive.status
