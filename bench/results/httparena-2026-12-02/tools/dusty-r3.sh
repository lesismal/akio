#!/bin/bash
# dusty-r3.sh: round 3's dusty again (its docker build failed in the round: zig download cut off).
# Same environment as round.sh; run under quiet.sh run.
PROFS=baseline,pipelined,limited-conn,async,latency-1m,latency-10k,json-comp,json-tls,8gbit,static-tls,baseline-h2,static-h2,baseline-h2c,json-h2c,baseline-h3,static-h3,unary-grpc,unary-grpc-tls,echo-ws,echo-ws-pipeline,echo-ws-limited
L=/root/arena/logs/ha1202-r3
cd /root/arena/lesismal
exec 8>/root/fitbench.lock 7>/root/wsfn/bench.lock
flock -x 8; flock -x 7
bash /root/arena/tune.sh
export SKIP_TUNE=true LOADGEN_DOCKER=true GCANNON_CPUS=4-7,12-15 THREADS=8 ASYNC_THREADS=8 H2THREADS=8 H3THREADS=8
[ -f $L/r3_dusty-buildfail.log ] || mv $L/r3_dusty.log $L/r3_dusty-buildfail.log
echo "$(date +%T) round 3 dusty (again, after the build failure)" >> $L/progress
./scripts/benchmark.sh dusty $PROFS > $L/r3_dusty.log 2>&1
rc=$?
sysctl -q -w net.core.rmem_max=16777216 net.core.wmem_max=16777216 net.core.somaxconn=32768 net.ipv4.tcp_max_syn_backlog=32768 net.core.netdev_max_backlog=250000 net.ipv4.ip_local_reserved_ports=8080-8081,8443-8445,9000-9005
echo "$(date +%T) dusty-r3 rc=$rc" >> /root/arena/ha1202/drive.status
