#!/bin/bash
# Runs 3 exclusive rounds of the 2026-12-22 HttpArena suite under quiet.sh run,
# then restores host sysctls, lo MTU, framework.sh, and temporarily stopped services.
D=/root/arena/ha1222
rm -f $D/drive.status $D/round*.out
others() { pgrep -f "akio-bench/quiet.sh run" | wc -l; }

cleanup() {
  echo "$(date +%T) restoring host tuning & services" >> $D/drive.status
  ip link set lo mtu 65536 2>/dev/null || true
  sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216 net.core.somaxconn=32768 net.ipv4.tcp_max_syn_backlog=32768 net.core.netdev_max_backlog=250000 >/dev/null 2>&1 || true
  sysctl -w net.ipv4.ip_local_reserved_ports="5432,6379,8080-8082,8443,9090" >/dev/null 2>&1 || true
  git -C /root/arena/lesismal checkout -- scripts/lib/framework.sh 2>/dev/null || true
  if [ -f $D/stopped-services.txt ]; then
    while read -r svc; do
      [ -n "$svc" ] && systemctl start "$svc" 2>/dev/null || true
    done < $D/stopped-services.txt
  fi
  echo "$(date +%T) cleanup done" >> $D/drive.status
}
trap cleanup EXIT

for r in 1 2 3; do
  [ $r -gt 1 ] && sleep 300
  while [ "$(others)" -gt 0 ]; do sleep 30; done
  echo "$(date +%T) queue round $r" >> $D/drive.status
  /root/akio-bench/quiet.sh run $D/round.sh $r >> $D/round$r.out 2>&1
  echo "$(date +%T) round $r rc=$?" >> $D/drive.status
done
echo DRIVEDONE >> $D/drive.status
