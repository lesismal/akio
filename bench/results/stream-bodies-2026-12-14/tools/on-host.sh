#!/usr/bin/env bash
# Runs M15-T08 measurements inside a single `quiet.sh run` window:
#   Part A: ADR-101 regression A/B (60547435e^ vs 60547435e), alternating rounds:
#     - client-bench (whole-body HTTP/1 client, 64 loops, 2 threads, epoll)
#     - h2c (http-bench 4 threads on CPUs 0-3, h2load 64 conns x 16 streams on CPUs 4-7,12-15)
#   Part B: Proxy-style relay on HEAD (stream-relay-bench), alternating rounds:
#     - upload (8 MiB x 32 conns, 64 KiB chunks): whole vs stream-len vs stream-chunked
#     - download-sized (8 MiB x 32 conns, 64 KiB chunks): whole vs stream-len vs stream-chunked
#     - download-slow (8 MiB x 32 conns, 64 KiB chunks, paced 2048 KiB/s/conn): whole vs stream-len
set -eu
DIR=${DIR:-/root/t08}
ROUNDS=${ROUNDS:-5}
SECS=${SECS:-5}
COMMIT=${COMMIT:-unknown}
SRV_CPUS=${SRV_CPUS:-0-3}
CLI_CPUS=${CLI_CPUS:-4-7,12-15}
BIN=$DIR/bin

# Stop fit-llm during the window if it is active or auto-restarting; quiet.sh restores baseline.
systemctl stop fit-llm.service 2>/dev/null || true
ulimit -n 65536 || true

cpu=$(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//')
echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $cpu, load $(cut -d' ' -f1-3 /proc/loadavg), commit $COMMIT, srv=$SRV_CPUS cli=$CLI_CPUS; fit-llm=$(systemctl is-active fit-llm.service 2>/dev/null || true)"

# Helper: read process CPU ticks (utime+stime) from /proc/<pid>/stat
proc_ticks() {
  awk '{print $14 + $15}' "/proc/$1/stat" 2>/dev/null || echo 0
}
CLK_TCK=$(getconf CLK_TCK)

# ---------------------------------------------------------------------------
# Part A: ADR-101 regression A/B (60547435e^ vs 60547435e)
# ---------------------------------------------------------------------------
AB_TSV=$DIR/raw-ab.tsv
AB_LOG=$DIR/run-ab.log
printf "suite\tcase\tvariant\tround\tvalue\tcpu_ns\n" >"$AB_TSV"
: >"$AB_LOG"

echo "# Part A: ADR-101 regression A/B ($ROUNDS rounds x ${SECS}s)"
for r in $(seq 1 "$ROUNDS"); do
  if (( r % 2 == 1 )); then
    order=(base adr101)
  else
    order=(adr101 base)
  fi

  # 1. client-bench (whole-body HTTP/1 path)
  for v in "${order[@]}"; do
    echo "# ab client-bench round=$r variant=$v load=$(cut -d' ' -f1-3 /proc/loadavg)" >>"$AB_LOG"
    out=$(taskset -c "$SRV_CPUS,$CLI_CPUS" "$BIN/client-bench-$v" "$SECS" 64 2 epoll h1 2>&1)
    echo "$out" >>"$AB_LOG"
    rps=$(echo "$out" | awk '{for(i=1;i<=NF;i++) if($i=="req/s") {print $(i-1); exit}}')
    # client-bench at 60547435e prints "cpu X.XXX s" or similar; extract ns/req if present, else compute
    cpu_s=$(echo "$out" | sed -n 's/.*cpu \([0-9.]*\) s.*/\1/p')
    nreq=$(echo "$out" | sed -n 's/.*(\([0-9]*\) in .*/\1/p')
    if [ -n "$cpu_s" ] && [ -n "$nreq" ] && [ "$nreq" -gt 0 ]; then
      ns=$(awk -v c="$cpu_s" -v n="$nreq" 'BEGIN {printf "%.0f", (c * 1e9) / n}')
    else
      ns=0
    fi
    printf "adr101-ab\tclient-bench-h1\t%s\t%d\t%s\t%s\n" "$v" "$r" "${rps:-FAILED}" "$ns" >>"$AB_TSV"
  done

  # 2. h2c (64 conns x 16 streams)
  for v in "${order[@]}"; do
    if [ "$v" = "adr101" ]; then off=1; else off=0; fi
    port=$((19100 + r * 2 + off))
    echo "# ab h2c round=$r variant=$v port=$port load=$(cut -d' ' -f1-3 /proc/loadavg)" >>"$AB_LOG"
    taskset -c "$SRV_CPUS" "$BIN/http-bench-$v" "127.0.0.1:$port" 4 epoll >/dev/null 2>&1 &
    spid=$!
    sleep 0.3
    t0=$(proc_ticks "$spid")
    out=$(taskset -c "$CLI_CPUS" h2load -t 4 -c 64 -m 16 -D "$SECS" --warm-up-time=1 "http://127.0.0.1:$port/plaintext" 2>&1 || true)
    t1=$(proc_ticks "$spid")
    kill "$spid" 2>/dev/null || true
    wait "$spid" 2>/dev/null || true
    echo "$out" | grep -E "finished in|requests:|status codes:" >>"$AB_LOG" || true
    rps=$(echo "$out" | awk '/finished in/{for(i=1;i<=NF;i++) if($i=="req/s,") {print $(i-1); exit}}')
    succ=$(echo "$out" | awk '/requests:/{for(i=1;i<=NF;i++) if($i=="succeeded,") {print $(i-1); exit}}')
    if [ -n "$succ" ] && [ "$succ" -gt 0 ]; then
      ns=$(awk -v dt="$((t1 - t0))" -v hz="$CLK_TCK" -v n="$succ" 'BEGIN {printf "%.0f", (dt / hz) * 1e9 / n}')
    else
      ns=0
    fi
    printf "adr101-ab\th2c-64x16\t%s\t%d\t%s\t%s\n" "$v" "$r" "${rps:-FAILED}" "$ns" >>"$AB_TSV"
  done
done

# ---------------------------------------------------------------------------
# Part B: Proxy-style relay (whole vs stream-len vs stream-chunked)
# ---------------------------------------------------------------------------
RELAY_TSV=$DIR/raw-relay.tsv
RELAY_LOG=$DIR/run-relay.log
printf "suite\tcase\tmode\tround\tmib_s\tproxy_cpu_us_mib\trss_mib\thwm_mib\n" >"$RELAY_TSV"
: >"$RELAY_LOG"

echo "# Part B: Proxy-style relay ($ROUNDS rounds x ${SECS}s)"
UP_PORT=19200
taskset -c "$CLI_CPUS" "$BIN/stream-relay-bench" upstream "127.0.0.1:$UP_PORT" 4 epoll >>"$RELAY_LOG" 2>&1 &
UP_PID=$!
trap 'kill "$UP_PID" 2>/dev/null || true' EXIT
sleep 0.4

run_relay_case() {
  local cname=$1
  local ckind=$2
  local mode=$3
  local round=$4
  local secs=$5
  local conc=$6
  local body_kib=$7
  local chunk_kib=$8
  local pace=$9
  local pport=$((19210 + round))

  echo "# relay case=$cname mode=$mode round=$round load=$(cut -d' ' -f1-3 /proc/loadavg)" >>"$RELAY_LOG"
  taskset -c "$SRV_CPUS" "$BIN/stream-relay-bench" proxy "127.0.0.1:$pport" "127.0.0.1:$UP_PORT" 4 epoll "$mode" >>"$RELAY_LOG" 2>&1 &
  local ppid=$!
  sleep 0.3
  local out
  out=$(taskset -c "$CLI_CPUS" "$BIN/stream-relay-bench" client "127.0.0.1:$pport" "$ckind" "$secs" "$conc" "$body_kib" "$chunk_kib" "$pace" 2>&1 || echo "FAILED")
  kill "$ppid" 2>/dev/null || true
  wait "$ppid" 2>/dev/null || true
  echo "$out" >>"$RELAY_LOG"

  if echo "$out" | grep -q "^relay-bench:"; then
    local mib_s cpu_us rss hwm
    mib_s=$(echo "$out" | awk '{print $2}')
    cpu_us=$(echo "$out" | sed -n 's/.*proxy_cpu \([0-9.]*\) us\/MiB.*/\1/p')
    rss=$(echo "$out" | sed -n 's/.*rss \([0-9.]*\) MiB.*/\1/p')
    hwm=$(echo "$out" | sed -n 's/.*hwm \([0-9.]*\) MiB.*/\1/p')
    printf "relay\t%s\t%s\t%d\t%s\t%s\t%s\t%s\n" "$cname" "$mode" "$round" "$mib_s" "$cpu_us" "$rss" "$hwm" >>"$RELAY_TSV"
  else
    printf "relay\t%s\t%s\t%d\tFAILED\t0\t0\t0\n" "$cname" "$mode" "$round" >>"$RELAY_TSV"
  fi
}

for r in $(seq 1 "$ROUNDS"); do
  # Rotate mode order across rounds
  case $(( (r - 1) % 3 )) in
    0) modes=(whole stream-len stream-chunked) ;;
    1) modes=(stream-len stream-chunked whole) ;;
    2) modes=(stream-chunked whole stream-len) ;;
  esac

  for m in "${modes[@]}"; do
    run_relay_case "upload-8m-32c" "upload" "$m" "$r" "$SECS" 32 8192 64 0
  done

  for m in "${modes[@]}"; do
    run_relay_case "download-8m-32c" "download-sized" "$m" "$r" "$SECS" 32 8192 64 0
  done

  if (( r % 2 == 1 )); then
    smodes=(whole stream-len)
  else
    smodes=(stream-len whole)
  fi
  for m in "${smodes[@]}"; do
    # 32 conns x 8 MiB at 2048 KiB/s/conn (~4s per request -> 1 full req/conn in 4s window)
    run_relay_case "download-slow-8m-32c" "download-sized" "$m" "$r" 3 32 8192 64 2048
  done
done

kill "$UP_PID" 2>/dev/null || true
wait "$UP_PID" 2>/dev/null || true
echo "# window done $(date -u +%FT%TZ): load $(cut -d' ' -f1-3 /proc/loadavg)"
