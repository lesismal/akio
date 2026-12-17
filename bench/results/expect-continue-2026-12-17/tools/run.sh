#!/usr/bin/env bash
# M15-T49 one-command runner from working machine to gpu51:
# extracts base (54b9c44ff, parent of 915182c53) and feat (6c62a3566, ADR-209 tip), syncs both
# and the branch worktree, builds expect-continue-bench (all three) and expect-continue-feat-bench
# (feat/cur only), launches the resumable split driver detached under quiet.sh, polls until
# ALLDONE or STOP, fetches raw/ and writes raw/summary.md.
#
#   bench/results/expect-continue-2026-12-17/tools/run.sh [rounds]
#   bench/results/expect-continue-2026-12-17/tools/run.sh fetch
#   bench/results/expect-continue-2026-12-17/tools/run.sh clean
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/t49}
ROUNDS=${ROUNDS:-7}
SECS=${SECS:-2}
CONC=${CONC:-64}
EXPECT_CONC=${EXPECT_CONC:-32}
REJECT_COUNT=${REJECT_COUNT:-2000}
REJECT_CONC=${REJECT_CONC:-16}
THREADS=${THREADS:-2}
CPUS=${CPUS:-2-9}
BASE=${BASE:-54b9c44ff}
FEAT=${FEAT:-6c62a3566}
RAW=${RAW:-raw}
WAIT_S=${WAIT_S:-3600}
BASE_SHA=$(git -C "$ROOT" rev-parse "$BASE")
FEAT_SHA=$(git -C "$ROOT" rev-parse "$FEAT")
KH=/tmp/known_hosts_t49
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
ON_HOST=$DIR/src-cur/bench/results/expect-continue-2026-12-17/tools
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
  "${SSH[@]}" "source /root/.cargo/env 2>/dev/null; uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; free -h; cat /proc/loadavg; sysctl net.ipv4.ip_local_port_range net.ipv4.tcp_tw_reuse net.netfilter.nf_conntrack_max 2>/dev/null; ulimit -Hn; rustc --version; cargo --version; docker ps --format '{{.Names}}|{{.Image}}|{{.Status}}'; ls -l /root/bench.lock 2>/dev/null; sha256sum $DIR/bin/expect-continue-* 2>/dev/null" >"$RES/$RAW/env.txt"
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
  "${SSH[@]}" "cd $DIR && DIR=$DIR RAW=$RAW COMMIT=$COMMIT BASE=$BASE_SHA FEAT=$FEAT_SHA ROUNDS=$ROUNDS SECS=$SECS CONC=$CONC EXPECT_CONC=$EXPECT_CONC REJECT_COUNT=$REJECT_COUNT REJECT_CONC=$REJECT_CONC THREADS=$THREADS CPUS=$CPUS setsid nohup bash $ON_HOST/go.sh $DIR/$RAW < /dev/null > /dev/null 2>&1 & echo launched"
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
