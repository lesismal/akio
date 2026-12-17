#!/usr/bin/env bash
# One command for the M15-T48 LZ4 and Snappy comparison, from the working machine to the
# benchmark host: extract `base` (c2e27e561, main before the M15-T48 safe-Rust optimizations), sync
# both `base` and the branch tree `cur`, copy `tools/codec-bench` into `base`, build both
# binaries and prepare the corpus (Kafka-sized JSON batches + Silesia) on the host, then launch
# the resumable split runner detached (tools/go.sh under setsid/nohup + quiet.sh), poll until
# ALLDONE or STOP, fetch raw rows and compute medians.
#
#   bench/results/lz4-snappy-2026-12-17/tools/run.sh [rounds]   # build, launch/resume, wait, fetch
#   bench/results/lz4-snappy-2026-12-17/tools/run.sh fetch      # fetch host output only
#   bench/results/lz4-snappy-2026-12-17/tools/run.sh clean      # remove DIR on host and save host-after-clean.txt
#
# Env: HOST (root@192.168.1.3), KEY (~/.ssh/id_ed25519_llm51), DIR (/root/t48), ROUNDS (7),
# MS (350), WARMUP_MS (40), CPUS (2-9), BASE (c2e27e561), RAW (raw), WAIT_S (3600).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/t48}
ROUNDS=${ROUNDS:-7}
MS=${MS:-350}
WARMUP_MS=${WARMUP_MS:-40}
CPUS=${CPUS:-2-9}
BASE=${BASE:-c2e27e561}
RAW=${RAW:-raw}
WAIT_S=${WAIT_S:-3600}
BASE_SHA=$(git -C "$ROOT" rev-parse "$BASE")
KH=/tmp/known_hosts_t48
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
ON_HOST=$DIR/src-cur/bench/results/lz4-snappy-2026-12-17/tools
EXCLUDES=(--exclude '/.git' --exclude '/target' --exclude '/tools/codec-bench/target' --exclude '/.claude' --exclude '/fuzz' --exclude '/book' --exclude '/api')

if [ "${1:-}" = clean ]; then
  mkdir -p "$RES/$RAW"
  "${SSH[@]}" "rm -rf $DIR"
  "${SSH[@]}" "
    date -Is
    echo 't48:' \$([ -d $DIR ] && echo present || echo absent)
    echo 'quiet.state:' \$([ -f /root/akio-bench/quiet.state ] && echo present || echo absent)
    echo 'fit:' \$(systemctl is-active fit-llm.service 2>/dev/null || true) 'qwen:' \$(systemctl is-active qwen4.service 2>/dev/null || true) 'gnome:' \$(systemctl is-active gnome-remote-desktop.service 2>/dev/null || true)
    echo 'containers:' \$(docker ps --format '{{.Names}}:{{.Status}}' 2>/dev/null | tr '\n' ' ')
    echo 'server:' \$(pgrep -a -f 'codec-bench' || true)
    echo 'bench:' \$(pgrep -a -f 'go.sh|driver.sh|window.sh|row.sh' || true)
    echo 'df:' \$(df -h / | tail -1)
    echo 'load:' \$(cat /proc/loadavg | cut -d' ' -f1-3)
    echo 'conntrack:' \$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo n/a)
  " | tee "$RES/$RAW/host-after-clean.txt"
  echo "removed $DIR from $HOST and saved $RES/$RAW/host-after-clean.txt"
  exit 0
fi

FETCH_ONLY=0
if [ "${1:-}" = fetch ]; then FETCH_ONLY=1; else ROUNDS=${1:-${ROUNDS:-7}}; fi

fetch() {
  mkdir -p "$RES/$RAW"
  rsync -az --delete --exclude before.txt --exclude after.txt --exclude host-after-clean.txt -e "$RSH" "$HOST:$DIR/$RAW/" "$RES/$RAW/"
  "${SSH[@]}" "source /root/.cargo/env 2>/dev/null; uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; free -h; cat /proc/loadavg; ulimit -Hn; rustc --version; cargo --version; docker ps --format '{{.Names}}|{{.Image}}|{{.Status}}'; ls -l /root/bench.lock 2>/dev/null; ls -l $DIR/corpus; sha256sum $DIR/bin/codec-bench-* 2>/dev/null" >"$RES/$RAW/env.txt"
  "${SSH[@]}" "df -h /; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null; echo quiet=\$([ -f /root/akio-bench/quiet.state ] && echo present || echo absent); cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null; docker ps --format '{{.Names}}|{{.Status}}'" >"$RES/$RAW/after.txt"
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
  "${SSH[@]}" "cd $DIR && DIR=$DIR RAW=$RAW COMMIT=$COMMIT BASE=$BASE_SHA ROUNDS=$ROUNDS MS=$MS WARMUP_MS=$WARMUP_MS CPUS=$CPUS setsid nohup bash $ON_HOST/go.sh $DIR/$RAW < /dev/null > /dev/null 2>&1 & echo launched"
}

state=$(remote_state)
echo "# remote state: $state"
mkdir -p "$RES/$RAW"
if [ "$state" = none ] || [ "$state" = partial ]; then
  echo "# local $HOST $COMMIT base $BASE_SHA RAW $RAW $(date -u +%FT%TZ)"
  "${SSH[@]}" "source /root/.cargo/env 2>/dev/null; df -h /; free -h; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null; pgrep -c strata || true; echo quiet=\$([ -f /root/akio-bench/quiet.state ] && echo present || echo absent); docker ps --format '{{.Names}}|{{.Image}}|{{.Status}}'; ls -l /root/bench.lock 2>/dev/null; ulimit -Hn; rustc --version" >"$RES/$RAW/before.txt"
  TMP=$(mktemp -d)
  mkdir -p "$TMP/base"
  git -C "$ROOT" archive "$BASE_SHA" | tar -x -C "$TMP/base"
  "${SSH[@]}" "mkdir -p $DIR/src-base $DIR/src-cur"
  rsync -az --delete -e "$RSH" "${EXCLUDES[@]}" "$TMP/base/" "$HOST:$DIR/src-base/"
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
echo "# host build kept at $DIR until clean; run $HERE/run.sh clean"
