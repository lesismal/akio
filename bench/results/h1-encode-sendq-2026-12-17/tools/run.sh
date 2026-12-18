#!/usr/bin/env bash
# One command for the M15-T54 comparison on gpu51:
#   bench/results/h1-encode-sendq-2026-12-17/tools/run.sh [rounds]
#   bench/results/h1-encode-sendq-2026-12-17/tools/run.sh fetch
#   bench/results/h1-encode-sendq-2026-12-17/tools/run.sh clean
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/m15-t54}
ROUNDS=${ROUNDS:-7}
SECS=${SECS:-2}
INPROC_ROUNDS=${INPROC_ROUNDS:-800000}
CPUS_S=${CPUS_S:-0-3}
CPUS_L=${CPUS_L:-4-11}
CPUS_INPROC=${CPUS_INPROC:-2-9}
H2LOAD_T=${H2LOAD_T:-8}
H2LOAD_CONNS=${H2LOAD_CONNS:-256}
H2LOAD_PIPE=${H2LOAD_PIPE:-16}
SRV_THREADS=${SRV_THREADS:-4}
PORT_BASE=${PORT_BASE:-18200}
BASE=${BASE:-c2e27e561}
RAW=${RAW:-raw}
WAIT_S=${WAIT_S:-3600}
BASE_SHA=$(git -C "$ROOT" rev-parse "$BASE")
KH=/tmp/known_hosts_t54
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
ON_HOST=$DIR/src-cur/bench/results/h1-encode-sendq-2026-12-17/tools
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
  rsync -az --delete --exclude before.txt --exclude after.txt --exclude host-after-clean.txt \
    -e "$RSH" "$HOST:$DIR/$RAW/" "$RES/$RAW/"
  "${SSH[@]}" "uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; free -h; cat /proc/loadavg; sysctl net.ipv4.ip_local_port_range net.ipv4.tcp_tw_reuse net.netfilter.nf_conntrack_max net.netfilter.nf_conntrack_tcp_timeout_time_wait 2>/dev/null; ulimit -Hn; h2load --version 2>&1 | head -1; sha256sum $DIR/bin/encode-sendq-bench-* 2>/dev/null" >"$RES/$RAW/env.txt"
  "${SSH[@]}" "df -h /; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null; cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null" >"$RES/$RAW/after.txt"
  python3 "$HERE/medians.py" "$RES/$RAW/rows.tsv" | tee "$RES/$RAW/summary.md"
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
  "${SSH[@]}" "cd $DIR && DIR=$DIR RAW=$RAW COMMIT=$COMMIT ROUNDS=$ROUNDS SECS=$SECS INPROC_ROUNDS=$INPROC_ROUNDS CPUS_S=$CPUS_S CPUS_L=$CPUS_L CPUS_INPROC=$CPUS_INPROC H2LOAD_T=$H2LOAD_T H2LOAD_CONNS=$H2LOAD_CONNS H2LOAD_PIPE=$H2LOAD_PIPE SRV_THREADS=$SRV_THREADS PORT_BASE=$PORT_BASE setsid nohup bash $ON_HOST/go.sh $DIR/$RAW < /dev/null > /dev/null 2>&1 & echo launched"
}

state=$(remote_state)
echo "# remote state: $state"
mkdir -p "$RES/$RAW"
if [ "$state" = none ] || [ "$state" = partial ]; then
  echo "# local $HOST $COMMIT base $BASE_SHA RAW $RAW $(date -u +%FT%TZ)"
  "${SSH[@]}" "df -h /; free -h; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null; pgrep -c strata || true; sysctl net.ipv4.ip_local_port_range net.ipv4.tcp_tw_reuse 2>/dev/null; ulimit -Hn; h2load --version 2>&1 | head -1" >"$RES/$RAW/before.txt"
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
