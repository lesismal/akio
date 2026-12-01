#!/bin/bash
cd /root/arena/lesismal
for e in akio-steal akio-evloop; do
  flock -s /root/bench.lock docker build -t httparena-$e frameworks/$e > /root/arena/ha1202/build-$e.log 2>&1 || { echo "BUILDFAIL $e" >> /root/arena/ha1202/build.status; exit 1; }
  echo "built $e $(date +%T)" >> /root/arena/ha1202/build.status
done
echo BUILDDONE >> /root/arena/ha1202/build.status
