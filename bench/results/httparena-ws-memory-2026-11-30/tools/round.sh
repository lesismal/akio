#!/bin/bash
# round.sh TAG R FW...: one round over FWs (rotated by R), memory profiles. Run under quiet.sh run.
TAG=$1; R=$2; shift 2; FWS=("$@")
PROFS=${PROFS:-latency-10k,baseline,json-comp,json-tls,async}
L=/root/wsmem/logs/$TAG-r$R; rm -rf $L; mkdir -p $L
cd /root/arena/lesismal
exec 8>/root/fitbench.lock 7>/root/wsfn/bench.lock
flock -x 8; flock -x 7
K="net.core.somaxconn net.ipv4.tcp_max_syn_backlog net.core.netdev_max_backlog net.ipv4.ip_local_port_range net.ipv4.tcp_max_tw_buckets net.ipv4.tcp_tw_reuse net.ipv4.ip_local_reserved_ports net.core.rmem_max net.core.wmem_max"
for k in $K; do echo "$k=$(sysctl -n $k)"; done > $L/sysctl.before
MTU=$(cat /sys/class/net/lo/mtu)
restore() { while IFS= read -r l; do sysctl -qw "$l"; done < $L/sysctl.before; ip link set lo mtu $MTU; echo restored >> $L/progress; }
trap restore EXIT
bash /root/arena/tune.sh
export SKIP_TUNE=true LOADGEN_DOCKER=true GCANNON_CPUS=4-7,12-15 THREADS=8 ASYNC_THREADS=8 H2THREADS=8 H3THREADS=8
n=${#FWS[@]}
for i in $(seq 0 $((n-1))); do
  fw=${FWS[$(( (i + R - 1) % n ))]}
  echo "$(date +%T) round $R $fw" >> $L/progress
  /root/wsmem/sampler.sh $fw $L/$fw.mem & SP=$!
  ./scripts/benchmark.sh $fw $PROFS > $L/$fw.log 2>&1
  kill $SP
done
echo done >> $L/progress
