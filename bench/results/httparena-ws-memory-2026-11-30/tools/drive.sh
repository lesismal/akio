#!/bin/bash
# drive.sh TAG ROUNDS FW...: waits for BUILDDONE; queues one quiet.sh round at a time, and only when
# no other quiet.sh run is queued or running and no shared bench.lock request is waiting.
TAG=$1; N=$2; shift 2
while [ $(grep -c BUILDDONE /root/wsmem/build.status 2>/dev/null) -lt 2 ]; do sleep 15; done
clear_to_queue() {
  ! pgrep -f "^(/bin/)?bash /root/akio-bench/quiet[.]sh run" >/dev/null && ! pgrep -f "flock -s /root/bench[.]lock" >/dev/null
}
for r in $(seq 1 $N); do
  until clear_to_queue; do sleep 30; done
  sleep 60; until clear_to_queue; do sleep 30; done
  echo "$(date +%T) queue $TAG round $r" >> /root/wsmem/drive.status
  /root/akio-bench/quiet.sh run /root/wsmem/round.sh $TAG $r "$@" >> /root/wsmem/$TAG-round$r.out 2>&1
  echo "$(date +%T) $TAG round $r rc=$?" >> /root/wsmem/drive.status
done
echo "DRIVEDONE $TAG" >> /root/wsmem/drive.status
