#!/bin/bash
cd /root/arena/lesismal
rm -f /root/arena/ha1222/build.status
for e in akio-steal akio-evloop akio-uring; do
  date +%T >> /root/arena/ha1222/build.status
  flock -s /root/bench.lock docker build -t httparena-$e frameworks/$e > /root/arena/ha1222/build-$e.log 2>&1 || { echo "BUILDFAIL $e" >> /root/arena/ha1222/build.status; exit 1; }
  echo "built $e $(date +%T)" >> /root/arena/ha1222/build.status
done
echo BUILDDONE >> /root/arena/ha1222/build.status
