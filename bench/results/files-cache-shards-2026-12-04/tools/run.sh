#!/bin/bash
# A/B of akio-http Files (old = 788dd4de, before ADR-236; new = 78d9e2fc, ADR-236) against
# nginx on 16 GiB of random 8 KiB files, as fit I229 (fit bench/results/static-lookup-shards-2026-11-21).
# Run under /root/akio-bench/quiet.sh run (exclusive /root/bench.lock). BACKEND=epoll (default) or uring;
# the 8-shard variant (akit's defaults) runs on epoll only.
set -u
D=/root/fsbench
SRV=0-3,8-11
CLI=4-7,12-15
OUT=$D/results
ROUNDS=${ROUNDS:-3}
DUR=${DUR:-20}
MNT=/mnt/akiorand
BACKEND=${BACKEND:-epoll}
mkdir -p $OUT
ulimit -n 1000000
exec 8>/root/wsfn/bench.lock; flock -x 8
echo "locked $(date +%T)" | tee -a $OUT/summary.txt
PID=
cleanup() {
	[ -n "$PID" ] && kill -9 $PID 2>/dev/null
	docker rm -f fsbench-nginx >/dev/null 2>&1
}
trap cleanup EXIT

if [ ! -f $MNT/hot.bin ]; then
	mkdir -p $MNT
	mountpoint -q $MNT || mount -t tmpfs -o size=20g,nr_inodes=4m tmpfs $MNT
	t0=$(date +%s)
	$D/bin/gen -root $MNT -workers 16 || exit 1
	echo "generated $(find $MNT -type f | wc -l) files in $(( $(date +%s) - t0 ))s, $(du -sh $MNT | cut -f1)" | tee -a $OUT/summary.txt
fi

cpusnap() { awk -v list="$1" 'BEGIN{n=split(list,a,",");for(i=1;i<=n;i++){split(a[i],r,"-");for(c=r[1];c<=(r[2]==""?r[1]:r[2]);c++)want["cpu"c]=1}} want[$1]{idle+=$5+$6; tot=0; for(i=2;i<=9;i++)tot+=$i; all+=tot} END{print all, idle}' /proc/stat; }
busy() { awk -v a="$1" -v b="$2" 'BEGIN{split(a,x," ");split(b,y," "); printf "%.2f", (y[1]-x[1]-(y[2]-x[2]))/(y[1]-x[1])*'"$3"'}'; }

start() { # server
	case $1 in
	nginx)
		docker run -d --name fsbench-nginx --network host --cpuset-cpus $SRV --ulimit nofile=1000000:1000000 \
			-v $D/nginx.conf:/etc/nginx/nginx.conf:ro -v $MNT:/mnt/fitrand:ro nginx:1.31.4 >/dev/null ;;
	akio-old|akio-new)
		taskset -c $SRV $D/bin/$1 127.0.0.1:8090 8 $BACKEND $MNT >/dev/null 2>&1 & PID=$! ;;
	akio-old8|akio-new8) # akit static defaults: 64 MiB, max_file_bytes 1 MiB (8 shards)
		AKIO_BENCH_MAX_CACHED=1048576 taskset -c $SRV $D/bin/${1%8} 127.0.0.1:8090 8 $BACKEND $MNT >/dev/null 2>&1 & PID=$! ;;
	esac
	for _ in $(seq 100); do curl -sf -o /dev/null http://127.0.0.1:8090/hot.bin && return 0; sleep 0.1; done
	echo "$1 did not start"; return 1
}
stop() {
	case $1 in
	nginx) docker rm -f fsbench-nginx >/dev/null ;;
	*) kill $PID; sleep 1; kill -9 $PID 2>/dev/null; wait $PID 2>/dev/null; PID= ;;
	esac
	while ss -ltn | grep -q ":8090 "; do sleep 0.2; done
}
wrk() { local c=$1 d=$2; shift 2
	docker run --rm --network host --cpuset-cpus $CLI -v $D:/s --ulimit nofile=1000000:1000000 wrk:local -t8 -c$c -d${d}s --latency "$@"
}
one() { # server scenario round [perf]
	local srv=$1 sc=$2 r=$3 tag=$1.$2.r$3 c args
	case $sc in
	rand-*) c=${sc#rand-}; args="-s /s/rand.lua http://127.0.0.1:8090/" ;;
	hot-*) c=${sc#hot-}; args="http://127.0.0.1:8090/hot.bin" ;;
	esac
	start $srv || return
	wrk $c 5 $args >/dev/null
	local s0 c0 s1 c1 rss
	s0=$(cpusnap $SRV); c0=$(cpusnap $CLI)
	local perfpid=
	if [ "${4:-}" = perf ]; then
		( sleep 5; perf record -F 499 -g -p $PID -o $OUT/$tag.perf.data -- sleep 10 >/dev/null 2>&1 ) &
		perfpid=$!
	fi
	wrk $c $DUR $args >$OUT/$tag.wrk
	s1=$(cpusnap $SRV); c1=$(cpusnap $CLI)
	[ -n "$perfpid" ] && wait $perfpid  # never a bare wait: the server is a background job too
	case $srv in nginx) rss=$(ps -o rss= -C nginx | awk "{s+=\$1}END{print s}") ;; *) rss=$(awk "/VmHWM/{print \$2}" /proc/$PID/status) ;; esac
	echo "$tag rps=$(awk "/Requests\/sec/{print \$2}" $OUT/$tag.wrk) srvcpu=$(busy "$s0" "$s1" 8) clicpu=$(busy "$c0" "$c1" 8) rss_kb=$rss $(awk "/ 50%| 90%| 99%/{printf \"%s=%s \", \$1, \$2}" $OUT/$tag.wrk) errs=$(grep -c "Socket errors\|Non-2xx" $OUT/$tag.wrk)" | tee -a $OUT/summary.txt
	stop $srv
}
for r in $(seq $ROUNDS); do
	for sc in rand-256 rand-512 hot-256; do
		for srv in akio-old akio-new nginx; do one $srv $sc $r; done
	done
	[ $BACKEND = epoll ] && for srv in akio-old8 akio-new8; do one $srv rand-512 $r; done
done
for srv in akio-old akio-new; do one $srv rand-512 p perf; done
for f in $OUT/*.perf.data; do perf report -i $f --no-children --sort sym --stdio 2>/dev/null | grep -v "^#" | grep "%" | head -25 > ${f%.data}.top; done
echo "done $(date +%T)" | tee -a $OUT/summary.txt
umount $MNT && rmdir $MNT
touch $OUT/done
