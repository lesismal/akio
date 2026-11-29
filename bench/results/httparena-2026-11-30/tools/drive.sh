#!/bin/bash
# Waits for the image builds, then three exclusive rounds, each its own quiet.sh window.
while ! grep -q BUILDDONE /root/arena/ha1130/build.status 2>/dev/null; do sleep 20; done
for r in 1 2 3; do
  echo "$(date +%T) queue round $r" >> /root/arena/ha1130/drive.status
  /root/akio-bench/quiet.sh run /root/arena/ha1130/round.sh $r >> /root/arena/ha1130/round$r.out 2>&1
  echo "$(date +%T) round $r rc=$?" >> /root/arena/ha1130/drive.status
done
echo DRIVEDONE >> /root/arena/ha1130/drive.status
