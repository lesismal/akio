#!/usr/bin/env bash
# M15-T55: one row — <out> <round> <tree> <scenario>.
# Server runs on CPUs 0-3,8-11; identical base client runs on CPUs 4-7,12-15.
# Captures server RssAnon / VmRSS / VmHWM from /proc/<spid>/status and server CPU from /proc/<spid>/stat.
set -uo pipefail
O=$1; r=$2; TREE=$3; SC=$4
DIR=${DIR:-/root/t55}
THREADS=${THREADS:-8}
SRV_CPUS=${SRV_CPUS:-0-3,8-11}
CLI_CPUS=${CLI_CPUS:-4-7,12-15}
HOSTN=$(hostname)
COMMIT=${COMMIT:-unknown}
QUIET_STATE=${QUIET_STATE:-/root/akio-bench/quiet.state}
HZ=$(getconf CLK_TCK 2>/dev/null || echo 100)
CQ="$O/cpu-$r-$TREE-$SC"
SRV_OUT="$O/srv-$r-$TREE-$SC.out"
CLI_OUT="$O/load-$SC-$TREE-$r.log"
SPID=""
cleanup() {
  if [ -n "$SPID" ]; then
    kill "$SPID" 2>/dev/null || true
    wait "$SPID" 2>/dev/null || true
  fi
  rm -f "$CQ-before.txt" "$CQ-after.txt" "$SRV_OUT"
}
trap cleanup EXIT

all_pid_cpu() {
  awk '{
    match($0, /.*\) /)
    rest = substr($0, RLENGTH + 1)
    split(rest, f, " ")
    print $1, f[12] + f[13]
  }' /proc/[0-9]*/stat 2>/dev/null
}
pid_ticks() {
  awk '{
    match($0, /.*\) /)
    rest = substr($0, RLENGTH + 1)
    split(rest, f, " ")
    print f[12] + f[13]
  }' "/proc/$1/stat" 2>/dev/null || echo 0
}
strata_ticks() {
  awk '{
    if ($0 ~ /^strata/) {
      pid = FILENAME; sub(/\/comm$/, "", pid); sub(/^.*\//, "", pid)
      stat = "/proc/" pid "/stat"
      if ((getline line < stat) > 0) {
        match(line, /.*\) /); rest = substr(line, RLENGTH + 1); split(rest, f, " ")
        sum += f[12] + f[13]
      }
      close(stat)
    }
  } END { print sum + 0 }' /proc/[0-9]*/comm 2>/dev/null
}
delta_ms() {
  awk -v ex="$3" -v hz="$HZ" 'BEGIN { n = split(ex, e, " "); for (i = 1; i <= n; i++) skip[e[i]] = 1 }
    NR == FNR { a[$1] = $2; next }
    ($1 in a) && !($1 in skip) { d = $2 - a[$1]; if (d > 0) s += d }
    END { printf "%.1f", s * 1000 / hz }' "$1" "$2"
}
proc_status_kib() {
  awk -v k="$2:" '$1 == k { print $2; found=1; exit } END { if (!found) print 0 }' "/proc/$1/status" 2>/dev/null || echo 0
}
qpres() { [ -f "$QUIET_STATE" ] && echo present || echo missing; }
fitact() { systemctl is-active fit-llm.service 2>/dev/null || true; }
qwenact() { systemctl is-active qwen4.service 2>/dev/null || true; }
field() {
  awk -v k="$2" '{ for (i = 1; i <= NF; i++) { n = split($i, a, "="); if (n == 2 && a[1] == k) { print a[2]; exit } } }' "$1"
}

case $SC in
  uring-idle-16k)   BACKEND=uring; MODE=idle;      CONNS=16000; SECS=0.4 ;;
  epoll-idle-16k)   BACKEND=epoll; MODE=idle;      CONNS=16000; SECS=0.4 ;;
  uring-async-8k)   BACKEND=uring; MODE=async;     CONNS=8192;  SECS=2.5 ;;
  epoll-async-8k)   BACKEND=epoll; MODE=async;     CONNS=8192;  SECS=2.5 ;;
  uring-baseline)   BACKEND=uring; MODE=baseline;  CONNS=256;   SECS=2.0 ;;
  epoll-baseline)   BACKEND=epoll; MODE=baseline;  CONNS=256;   SECS=2.0 ;;
  uring-pipelined)  BACKEND=uring; MODE=pipelined; CONNS=256;   SECS=2.0 ;;
  epoll-pipelined)  BACKEND=epoll; MODE=pipelined; CONNS=256;   SECS=2.0 ;;
  uring-params)     BACKEND=uring; MODE=params;    CONNS=256;   SECS=2.0 ;;
  epoll-params)     BACKEND=epoll; MODE=params;    CONNS=256;   SECS=2.0 ;;
  uring-bulk-64k)   BACKEND=uring; MODE=bulk;      CONNS=64;    SECS=2.0 ;;
  epoll-bulk-64k)   BACKEND=epoll; MODE=bulk;      CONNS=64;    SECS=2.0 ;;
  *) echo "unknown scenario $SC" >&2; exit 1 ;;
esac

SRV_BIN="$DIR/bin/event-loop-mem-bench-$TREE"
CLI_BIN="$DIR/bin/event-loop-mem-bench-base"
ulimit -n 262144 2>/dev/null || ulimit -n 65536 2>/dev/null || true

q_before=$(qpres)
fit_before=$(fitact)
qwen_before=$(qwenact)
la=$(cut -d' ' -f1 /proc/loadavg)

taskset -c "$SRV_CPUS" "$SRV_BIN" server "$BACKEND" "$THREADS" 0 >"$SRV_OUT" 2>&1 &
SPID=$!
for _ in $(seq 1 200); do
  if [ -s "$SRV_OUT" ] && grep -q '^READY ' "$SRV_OUT"; then break; fi
  if ! kill -0 "$SPID" 2>/dev/null; then break; fi
  sleep 0.02
done
ADDR=$(awk '/^READY / { print $2; exit }' "$SRV_OUT")
if [ -z "$ADDR" ]; then
  echo "[$(date +%T)] row r=$r $TREE $SC: server failed to start" >>"$O/row.log"
  tail -5 "$SRV_OUT" >>"$O/row.log" 2>/dev/null || true
  exit 0
fi

all_pid_cpu >"$CQ-before.txt"
s0=$(strata_ticks)
srv_t0=$(pid_ticks "$SPID")
rt0=$(date +%s%N)

taskset -c "$CLI_CPUS" "$CLI_BIN" client "$MODE" "$ADDR" "$CONNS" "$SECS" "$THREADS" >"$CLI_OUT" 2>&1 &
CPID=$!

# Sample server memory while connections are open (after IDLE_READY or RESULT appears).
rss_anon=0; vm_rss=0; vm_hwm=0
if [ "$MODE" = idle ]; then
  for _ in $(seq 1 1200); do
    if grep -q '^IDLE_READY ' "$CLI_OUT" 2>/dev/null; then
      rss_anon=$(proc_status_kib "$SPID" RssAnon)
      vm_rss=$(proc_status_kib "$SPID" VmRSS)
      vm_hwm=$(proc_status_kib "$SPID" VmHWM)
      break
    fi
    if ! kill -0 "$CPID" 2>/dev/null; then break; fi
    sleep 0.02
  done
else
  for _ in $(seq 1 1500); do
    if grep -q '^RESULT ' "$CLI_OUT" 2>/dev/null; then
      rss_anon=$(proc_status_kib "$SPID" RssAnon)
      vm_rss=$(proc_status_kib "$SPID" VmRSS)
      vm_hwm=$(proc_status_kib "$SPID" VmHWM)
      break
    fi
    if ! kill -0 "$CPID" 2>/dev/null; then break; fi
    sleep 0.02
  done
fi
wait "$CPID" 2>/dev/null || true

rt1=$(date +%s%N)
srv_t1=$(pid_ticks "$SPID")
s1=$(strata_ticks)
all_pid_cpu >"$CQ-after.txt"

if [ "$rss_anon" = "0" ]; then
  rss_anon=$(proc_status_kib "$SPID" RssAnon)
  vm_rss=$(proc_status_kib "$SPID" VmRSS)
  vm_hwm=$(proc_status_kib "$SPID" VmHWM)
fi

ORIG_SPID=$SPID
kill "$SPID" 2>/dev/null || true
wait "$SPID" 2>/dev/null || true
SPID=""

errs=$(field "$CLI_OUT" errors)
if [ "$MODE" = idle ]; then
  warmed=$(field "$CLI_OUT" warmed)
  conns_got=$(field "$CLI_OUT" conns)
  if [ -z "$warmed" ] || [ "$warmed" != "$CONNS" ] || [ "${errs:-1}" != "0" ] || [ "$rss_anon" = "0" ]; then
    echo "[$(date +%T)] row r=$r $TREE $SC: bad idle (conns=$conns_got warmed=$warmed errors=$errs rss_anon=$rss_anon)" >>"$O/row.log"
    tail -3 "$CLI_OUT" >>"$O/row.log" 2>/dev/null || true
    exit 0
  fi
  units=$warmed
  rate=$rss_anon
  srv_cpu_us=0.000
  extras="conns=$conns_got warmed=$warmed rss_anon_kib=$rss_anon vm_rss_kib=$vm_rss vm_hwm_kib=$vm_hwm"
else
  units=$(field "$CLI_OUT" units)
  rate=$(field "$CLI_OUT" rate)
  conns_got=$(field "$CLI_OUT" conns)
  if [ -z "$units" ] || [ -z "$rate" ] || [ "$units" = "0" ] || [ "${errs:-1}" != "0" ] || [ "$conns_got" != "$CONNS" ]; then
    echo "[$(date +%T)] row r=$r $TREE $SC: no result (conns=$conns_got units=$units rate=$rate errors=$errs)" >>"$O/row.log"
    tail -3 "$CLI_OUT" >>"$O/row.log" 2>/dev/null || true
    exit 0
  fi
  # Server CPU per request (approx over whole client run; includes 0.4s warmup, so compute
  # from server ticks divided by total requests = rate * (secs + 0.4) — better: report exact
  # server_cpu_ms_s = server CPU ms/s during run and server_cpu_us = ticks / (rate * wall_s)).
  wall_ms=$(( (rt1 - rt0) / 1000000 ))
  srv_cpu_us=$(awk -v dt="$((srv_t1 - srv_t0))" -v hz="$HZ" -v rate="$rate" -v wms="$wall_ms" 'BEGIN {
    if (rate > 0 && wms > 0) printf "%.3f", (dt * 1e6 / hz) / (rate * (wms / 1000.0));
    else print "0.000"
  }')
  extras="conns=$conns_got rss_anon_kib=$rss_anon vm_rss_kib=$vm_rss vm_hwm_kib=$vm_hwm"
fi

wall_ms=$(( (rt1 - rt0) / 1000000 ))
other=$(delta_ms "$CQ-before.txt" "$CQ-after.txt" "$ORIG_SPID $CPID $$ $PPID")
other_ms=$(awk -v m="$other" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.1f", m * 1000.0 / w; else print "0.0" }')
strata_ms=$(awk -v d="$((s1 - s0))" -v hz="$HZ" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.1f", d * 1e6 / hz / w; else print "0.0" }')
q_after=$(qpres)
fit_after=$(fitact)
qwen_after=$(qwenact)
contended=no
if [ "$fit_before" = active ] || [ "$fit_after" = active ]; then contended=yes; fi
if { [ "$qwen_before" = active ] || [ "$qwen_after" = active ]; } && awk -v p="$strata_ms" 'BEGIN { exit !(p > 20.0) }'; then contended=yes; fi
if awk -v m="$other_ms" 'BEGIN { exit !(m > 50.0) }'; then contended=yes; fi
lost=no
if [ "$q_before" != present ] || [ "$q_after" != present ] || [ "$fit_before" = active ] || [ "$fit_after" = active ]; then lost=yes; fi
echo "[$(date +%T)] row r=$r $TREE $SC rate=$rate rss_anon=$rss_anon vm_hwm=$vm_hwm srv_cpu=$srv_cpu_us q=$q_before/$q_after fit=$fit_before/$fit_after other=$other_ms strata=$strata_ms contended=$contended lost=$lost" >>"$O/row.log"
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
  "$r" "$HOSTN" "$COMMIT" "$TREE" "$SC" "$rate" "$srv_cpu_us" "$rss_anon" "$vm_hwm" "$units" "$errs" \
  "$la" "$q_before" "$q_after" "$fit_before" "$fit_after" "$qwen_before" "$qwen_after" \
  "$strata_ms" "$other_ms" "$contended" "$lost" "$extras"
