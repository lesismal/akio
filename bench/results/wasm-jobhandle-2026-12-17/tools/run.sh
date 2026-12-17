#!/usr/bin/env bash
# One command for the M15-T50 comparison, from the working machine to the benchmark host:
# extract the tree before ADR-218 (2d7698620) and the ADR-218 docs tip (fabefd7a9), sync both
# and the branch tree, build the harnesses on the host, then launch the resumable runner
# detached (tools/go.sh under setsid/nohup: short per-row processes, rows appended as they come,
# quiet.sh windows restarted until ALLDONE or STOP), wait for it, fetch the raw rows and write
# the medians.
#
#   bench/results/wasm-jobhandle-2026-12-17/tools/run.sh [rounds]   # setup/build, launch or resume, wait, fetch
#   bench/results/wasm-jobhandle-2026-12-17/tools/run.sh fetch       # fetch the host output only
#   bench/results/wasm-jobhandle-2026-12-17/tools/run.sh clean       # removes DIR from the host
#
# Env: HOST (root@192.168.1.3), KEY (~/.ssh/id_ed25519_llm51), DIR (/root/t50), ROUNDS (7),
# SECS (2; pool/pool-busy/stop-run windows), JOBS (524288; accept/queue-hold count rows),
# QUEUE (4096; stop-queue queued jobs), INTERRUPT (2048; stop-queue withdrawals), CPUS (2-9),
# BASE (2d7698620), FEAT (fabefd7a9), RAW (raw), WAIT_S (3600: poll budget).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/t50}
ROUNDS=${ROUNDS:-7}
SECS=${SECS:-2}
JOBS=${JOBS:-524288}
QUEUE=${QUEUE:-4096}
INTERRUPT=${INTERRUPT:-2048}
CPUS=${CPUS:-2-9}
BASE=${BASE:-2d7698620}
FEAT=${FEAT:-fabefd7a9}
RAW=${RAW:-raw}
WAIT_S=${WAIT_S:-3600}
BASE_SHA=$(git -C "$ROOT" rev-parse "$BASE")
FEAT_SHA=$(git -C "$ROOT" rev-parse "$FEAT")
KH=/tmp/known_hosts_t50
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
ON_HOST=$DIR/src-cur/bench/results/wasm-jobhandle-2026-12-17/tools
EXCLUDES=(--exclude '/.git' --exclude '/target' --exclude '/.claude' --exclude '/fuzz' --exclude '/book' --exclude '/api')

if [ "${1:-}" = clean ]; then
  "${SSH[@]}" "rm -rf $DIR"
  echo "removed $DIR from $HOST"
  exit 0
fi
FETCH_ONLY=0
if [ "${1:-}" = fetch ]; then FETCH_ONLY=1; else ROUNDS=${1:-${ROUNDS:-7}}; fi

fetch() {
  mkdir -p "$RES/$RAW"
  rsync -az --delete --exclude before.txt --exclude after.txt --exclude host-after-clean.txt -e "$RSH" "$HOST:$DIR/$RAW/" "$RES/$RAW/"
  "${SSH[@]}" "source /root/.cargo/env 2>/dev/null; uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; free -h; cat /proc/loadavg; sysctl net.ipv4.ip_local_port_range net.ipv4.tcp_tw_reuse net.netfilter.nf_conntrack_max 2>/dev/null; ulimit -Hn; rustc --version; cargo --version; docker ps --format '{{.Names}}|{{.Image}}|{{.Status}}'; ls -l /root/bench.lock 2>/dev/null; sha256sum $DIR/bin/wasm-pool-bench-* $DIR/bin/wasm-pool-job-bench-* 2>/dev/null" >"$RES/$RAW/env.txt"
  "${SSH[@]}" "df -h /; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null; echo quiet=$([ -f /root/akio-bench/quiet.state ] && echo present || echo absent); cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null; docker ps --format '{{.Names}}|{{.Status}}'" >"$RES/$RAW/after.txt"
  "$HERE/medians.py" "$RES/$RAW/rows.tsv" | tee "$RES/$RAW/summary.md"
  echo "# rows: $(($(wc -l < "$RES/$RAW/rows.tsv") - 1)); failed: $([ -f "$RES/$RAW/failed.txt" ] && wc -l < "$RES/$RAW/failed.txt" || echo 0); ALLDONE: $([ -f "$RES/$RAW/ALLDONE" ] && echo yes || echo no); STOP: $([ -f "$RES/$RAW/STOP" ] && echo yes || echo no)"
}

if [ "$FETCH_ONLY" = 1 ]; then
  fetch
  exit 0
fi

remote_state() {
  "${SSH[@]}" "if [ -f $DIR/$RAW/ALLDONE ]; then echo done; elif [ -f $DIR/$RAW/STOP ]; then echo stop; elif pgrep -f '[g]o.sh $DIR/$RAW' >/dev/null 2>&1; then echo running; elif [ -f $DIR/$RAW/rows.tsv ]; then echo partial; else echo none; fi"
}
launch_go() {
  "${SSH[@]}" "cd $DIR && DIR=$DIR RAW=$RAW COMMIT=$COMMIT BASE=$BASE_SHA FEAT=$FEAT_SHA ROUNDS=$ROUNDS SECS=$SECS JOBS=$JOBS QUEUE=$QUEUE INTERRUPT=$INTERRUPT CPUS=$CPUS setsid nohup bash $ON_HOST/go.sh $DIR/$RAW < /dev/null > /dev/null 2>&1 & echo launched"
}

state=$(remote_state)
echo "# remote state: $state"
mkdir -p "$RES/$RAW"
if [ "$state" = none ] || [ "$state" = partial ]; then
  echo "# local $HOST $COMMIT base $BASE_SHA feat $FEAT_SHA RAW $RAW $(date -u +%FT%TZ)"
  "${SSH[@]}" "source /root/.cargo/env 2>/dev/null; df -h /; free -h; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null; pgrep -c strata || true; echo quiet=$([ -f /root/akio-bench/quiet.state ] && echo present || echo absent); docker ps --format '{{.Names}}|{{.Image}}|{{.Status}}'; ls -l /root/bench.lock 2>/dev/null; sysctl net.ipv4.ip_local_port_range net.ipv4.tcp_tw_reuse 2>/dev/null; ulimit -Hn; rustc --version" >"$RES/$RAW/before.txt"
  TMP=$(mktemp -d)
  mkdir -p "$TMP/base" "$TMP/feat"
  git -C "$ROOT" archive "$BASE_SHA" | tar -x -C "$TMP/base"
  git -C "$ROOT" archive "$FEAT_SHA" | tar -x -C "$TMP/feat"
  "${SSH[@]}" "mkdir -p $DIR/src-base $DIR/src-feat $DIR/src-cur"
  rsync -az --delete -e "$RSH" "${EXCLUDES[@]}" "$TMP/base/" "$HOST:$DIR/src-base/"
  rsync -az --delete -e "$RSH" "${EXCLUDES[@]}" "$TMP/feat/" "$HOST:$DIR/src-feat/"
  rsync -az --delete -e "$RSH" "${EXCLUDES[@]}" "$ROOT/" "$HOST:$DIR/src-cur/"
  rm -rf "$TMP"
  "${SSH[@]}" "DIR=$DIR bash $ON_HOST/on-host-build.sh"
  "${SSH[@]}" "rm -f $DIR/$RAW/STOP"
  state=$(remote_state)
fi
if [ "$state" = none ] || [ "$state" = partial ]; then
  launch_go
  sleep 5
fi

waited=0
relaunch=0
while :; do
  s=$(remote_state)
  if [ "$s" = done ] || [ "$s" = stop ]; then
    echo "# runner finished: $s"
    break
  fi
  if [ "$s" = partial ]; then
    relaunch=$((relaunch + 1))
    if [ "$relaunch" -gt 5 ]; then
      echo "# runner died repeatedly; giving up after $relaunch relaunches"
      break
    fi
    echo "# runner not running; relaunching ($relaunch)"
    launch_go
  fi
  if [ "$waited" -ge "$WAIT_S" ]; then
    echo "# timed out after $WAIT_S s; runner state $s"
    break
  fi
  sleep 10
  waited=$((waited + 10))
done
fetch
echo "# host build kept at $DIR for a rerun; remove it with $HERE/run.sh clean"
