#!/usr/bin/env bash
# Same-run alternating A/B on gpu51 for the zero-allocation streamed-write optimization
# (M15-T08): compares `before` (commit e6cb7e6f, already in $DIR/bin/stream-relay-bench-before)
# against `after` (current HEAD) across streamed upload and download relay cases in one
# `quiet.sh run` window.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/t08}
ROUNDS=${1:-5}
SECS=${2:-5}
KH=/tmp/known_hosts_t08
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)

# Preserve `before` binary if not already saved.
"${SSH[@]}" "test -x $DIR/bin/stream-relay-bench-before || cp $DIR/bin/stream-relay-bench $DIR/bin/stream-relay-bench-before"

# Sync HEAD and build `after` under shared bench lock.
rsync -az --delete -e "$RSH" \
  --exclude '/.git' --exclude '/target' --exclude '/.claude' \
  --exclude '/fuzz' --exclude '/book' --exclude '/api' \
  "$ROOT/" "$HOST:$DIR/src/"

"${SSH[@]}" "source /root/.cargo/env && flock -s /root/bench.lock bash -c '
  set -eu
  cd $DIR/src
  CARGO_TARGET_DIR=$DIR/target-head cargo build --release -p akio-http --example stream-relay-bench
  cp $DIR/target-head/release/examples/stream-relay-bench $DIR/bin/stream-relay-bench-after
' && sha256sum $DIR/bin/stream-relay-bench-before $DIR/bin/stream-relay-bench-after"

# Run alternating A/B inside one quiet.sh window.
"${SSH[@]}" "COMMIT=$COMMIT DIR=$DIR ROUNDS=$ROUNDS SECS=$SECS /root/akio-bench/quiet.sh run bash -s" <<'REMOTE' 2>&1 | tee "$RES/raw/run-opt-ab.log"
set -eu
SRV_CPUS=0-3
CLI_CPUS=4-7,12-15
BIN=$DIR/bin
systemctl stop fit-llm.service 2>/dev/null || true
ulimit -n 65536 || true

TSV=$DIR/raw-opt-ab.tsv
LOG=$DIR/run-opt-ab-detail.log
printf "suite\tcase\tvariant\tround\tmib_s\tproxy_cpu_us_mib\trss_mib\thwm_mib\n" >"$TSV"
: >"$LOG"

echo "# opt-ab window $(date -u +%FT%TZ): commit=$COMMIT load=$(cut -d' ' -f1-3 /proc/loadavg) fit-llm=$(systemctl is-active fit-llm.service 2>/dev/null || true)"
UP_PORT=19400
taskset -c "$CLI_CPUS" "$BIN/stream-relay-bench-after" upstream "127.0.0.1:$UP_PORT" 4 epoll >>"$LOG" 2>&1 &
UP_PID=$!
trap 'kill "$UP_PID" 2>/dev/null || true' EXIT
sleep 0.4

run_one() {
  local cname=$1 ckind=$2 mode=$3 variant=$4 round=$5
  local pport=$((19410 + round))
  echo "# opt-ab case=$cname variant=$variant round=$round load=$(cut -d' ' -f1-3 /proc/loadavg)" >>"$LOG"
  taskset -c "$SRV_CPUS" "$BIN/stream-relay-bench-$variant" proxy "127.0.0.1:$pport" "127.0.0.1:$UP_PORT" 4 epoll "$mode" >>"$LOG" 2>&1 &
  local ppid=$!
  sleep 0.3
  local out
  out=$(taskset -c "$CLI_CPUS" "$BIN/stream-relay-bench-after" client "127.0.0.1:$pport" "$ckind" "$SECS" 32 8192 64 0 2>&1 || echo "FAILED")
  kill "$ppid" 2>/dev/null || true
  wait "$ppid" 2>/dev/null || true
  echo "$out" >>"$LOG"
  if echo "$out" | grep -q "^relay-bench:"; then
    local mib_s cpu_us rss hwm
    mib_s=$(echo "$out" | awk '{print $2}')
    cpu_us=$(echo "$out" | sed -n 's/.*proxy_cpu \([0-9.]*\) us\/MiB.*/\1/p')
    rss=$(echo "$out" | sed -n 's/.*rss \([0-9.]*\) MiB.*/\1/p')
    hwm=$(echo "$out" | sed -n 's/.*hwm \([0-9.]*\) MiB.*/\1/p')
    printf "opt-ab\t%s\t%s\t%d\t%s\t%s\t%s\t%s\n" "$cname" "$variant" "$round" "$mib_s" "$cpu_us" "$rss" "$hwm" >>"$TSV"
  else
    printf "opt-ab\t%s\t%s\t%d\tFAILED\t0\t0\t0\n" "$cname" "$variant" "$round" >>"$TSV"
  fi
}

for r in $(seq 1 "$ROUNDS"); do
  if (( r % 2 == 1 )); then
    order=(before after)
  else
    order=(after before)
  fi
  for v in "${order[@]}"; do
    run_one "upload-stream-len"     "upload"         "stream-len"     "$v" "$r"
  done
  for v in "${order[@]}"; do
    run_one "upload-stream-chunked" "upload"         "stream-chunked" "$v" "$r"
  done
  for v in "${order[@]}"; do
    run_one "download-stream-len"   "download-sized" "stream-len"     "$v" "$r"
  done
  for v in "${order[@]}"; do
    run_one "download-stream-chunked" "download-sized" "stream-chunked" "$v" "$r"
  done
done

kill "$UP_PID" 2>/dev/null || true
wait "$UP_PID" 2>/dev/null || true
echo "# opt-ab done $(date -u +%FT%TZ): load=$(cut -d' ' -f1-3 /proc/loadavg)"
REMOTE

rsync -az -e "$RSH" "$HOST:$DIR/raw-opt-ab.tsv" "$HOST:$DIR/run-opt-ab-detail.log" "$RES/raw/"
