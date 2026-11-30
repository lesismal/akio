#!/bin/bash
# sampler.sh FW OUT: every 0.5 s while the container runs, one line: time anon sock kernel file thp_kb threads
C=httparena-bench-$1
while true; do
  id=$(docker inspect -f "{{.Id}}" $C 2>/dev/null) || { sleep 0.5; continue; }
  f=/sys/fs/cgroup/system.slice/docker-$id.scope/memory.stat
  [ -f $f ] || { sleep 0.5; continue; }
  pid=$(docker inspect -f "{{.State.Pid}}" $C 2>/dev/null)
  thp=$(awk "/^AnonHugePages/{s+=\$2} END{print s+0}" /proc/$pid/smaps 2>/dev/null)
  th=$(awk "/^Threads/{print \$2}" /proc/$pid/status 2>/dev/null)
  echo "$(date +%T.%N | cut -c1-10) $(awk "/^(anon|sock|kernel|file) /{printf \"%s=%d \", \$1, \$2/1048576}" $f)thp=$((thp/1024)) th=$th"
  sleep 0.5
done >> $2
