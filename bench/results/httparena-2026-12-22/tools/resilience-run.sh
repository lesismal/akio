#!/bin/bash
D=/root/arena/ha1222
L=/root/arena/logs/ha1222-resilience
rm -rf $L $D/resilience $D/resilience.status
mkdir -p $L $D/resilience

cleanup() {
  echo "$(date +%T) restoring services & sysctls" >> $D/resilience.status
  ip link set lo mtu 65536 2>/dev/null || true
  sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216 net.core.somaxconn=32768 net.ipv4.tcp_max_syn_backlog=32768 net.core.netdev_max_backlog=250000 >/dev/null 2>&1 || true
  sysctl -w net.ipv4.ip_local_reserved_ports="5432,6379,8080-8082,8443,9090" >/dev/null 2>&1 || true
  if [ -f $D/stopped-services.txt ]; then
    while read -r svc; do
      [ -n "$svc" ] && systemctl start "$svc" 2>/dev/null || true
    done < $D/stopped-services.txt
  fi
  echo "$(date +%T) cleanup done" >> $D/resilience.status
}
trap cleanup EXIT

for svc in qwen4.service unattended-upgrades.service cups.service; do
  systemctl stop "$svc" 2>/dev/null || true
done
sleep 2
ip link set lo mtu 65536 2>/dev/null || true

echo "$(date +%T) starting resilience suite" >> $D/resilience.status
/root/akio-bench/quiet.sh run bash -c '
  set -u
  cd /root/arena/lesismal
  exec 8>/root/fitbench.lock 7>/root/wsfn/bench.lock
  flock -x 8; flock -x 7
  export RES_SKIP_BUILD=1
  for fw in akio-steal akio-evloop akio-uring; do
    echo "$(date +%T) resilience $fw start" >> /root/arena/ha1222/resilience.status
    ./scripts/resilience.sh "$fw" > /root/arena/logs/ha1222-resilience/res_$fw.log 2>&1
    rc=$?
    echo "$(date +%T) resilience $fw rc=$rc" >> /root/arena/ha1222/resilience.status
    cp -a /root/arena/lesismal/results/resilience/"$fw".json /root/arena/ha1222/resilience/ 2>/dev/null || true
    cp -a /root/arena/lesismal/results/resilience/"$fw" /root/arena/ha1222/resilience/ 2>/dev/null || true
  done
' >> $D/resilience.out 2>&1
echo RESDONE >> $D/resilience.status
