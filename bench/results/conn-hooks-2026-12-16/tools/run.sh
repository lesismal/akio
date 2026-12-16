#!/usr/bin/env bash
# One command for the M15-T40 comparison, from the working machine to the benchmark host:
# extract the tree before A232 (f1f7aa619) and the A232 commit itself (7fc1db893), sync both and
# the branch tree, build conn-hook-bench on the host (base without --cfg akio_new: the plain
# modes; feat and cur with it: hooks and deadline too), run the timed rounds and the memory
# measurement inside one `quiet.sh run` window, fetch the raw lines and write the medians.
#
#   bench/results/conn-hooks-2026-12-16/tools/run.sh [rounds]
#   bench/results/conn-hooks-2026-12-16/tools/run.sh clean
#
# Env: HOST (root@192.168.1.3), KEY (~/.ssh/id_ed25519_llm51), DIR (/root/t40), ROUNDS (7),
# MEM_ROUNDS (3), SECS (2), CONNS (16), CPUS (2-9), MEM_CONNS (100000), SRC_IPS (256),
# CT_NEED (350000: free conntrack entries needed before a timed run), CT_MEM_NEED (150000:
# before a memory measurement), RUN_MAX_MS (15000: a timed run over this fails the window),
# BASE (f1f7aa619), FEAT (7fc1db893), RAW (raw: where this window's raw data and logs go, locally
# and on the host), ONLY (all: timed then memory; timed; mem). `clean` removes DIR.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/t40}
ROUNDS=${1:-${ROUNDS:-7}}
MEM_ROUNDS=${MEM_ROUNDS:-3}
RAW=${RAW:-raw}
ONLY=${ONLY:-all}
SECS=${SECS:-2}
CONNS=${CONNS:-16}
CPUS=${CPUS:-2-9}
MEM_CONNS=${MEM_CONNS:-100000}
SRC_IPS=${SRC_IPS:-256}
CT_NEED=${CT_NEED:-350000}
CT_MEM_NEED=${CT_MEM_NEED:-150000}
RUN_MAX_MS=${RUN_MAX_MS:-15000}
BASE=${BASE:-f1f7aa619}
FEAT=${FEAT:-7fc1db893}
BASE_SHA=$(git -C "$ROOT" rev-parse "$BASE")
FEAT_SHA=$(git -C "$ROOT" rev-parse "$FEAT")
KH=/tmp/known_hosts_t40
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
ON_HOST=$DIR/src-cur/bench/results/conn-hooks-2026-12-16/tools
EXCLUDES=(--exclude '/.git' --exclude '/target' --exclude '/.claude' --exclude '/fuzz' --exclude '/book' --exclude '/api')

if [ "${1:-}" = clean ]; then
  "${SSH[@]}" "rm -rf $DIR"
  echo "removed $DIR from $HOST"
  exit 0
fi

mkdir -p "$RES/$RAW"
echo "# local $HOST $COMMIT base $BASE_SHA feat $FEAT_SHA RAW $RAW ONLY $ONLY $(date -u +%FT%TZ)"
"${SSH[@]}" "df -h /; free -h; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null; pgrep -c strata || true; sysctl net.ipv4.ip_local_port_range net.ipv4.tcp_tw_reuse net.netfilter.nf_conntrack_max net.netfilter.nf_conntrack_tcp_timeout_time_wait 2>/dev/null; cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null; ulimit -Hn" >"$RES/$RAW/before.txt"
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
"${SSH[@]}" "COMMIT=$COMMIT BASE=$BASE_SHA FEAT=$FEAT_SHA DIR=$DIR RAW=$RAW ONLY=$ONLY ROUNDS=$ROUNDS MEM_ROUNDS=$MEM_ROUNDS SECS=$SECS CONNS=$CONNS MEM_CONNS=$MEM_CONNS CPUS=$CPUS SRC_IPS=$SRC_IPS CT_NEED=$CT_NEED CT_MEM_NEED=$CT_MEM_NEED RUN_MAX_MS=$RUN_MAX_MS \
  /root/akio-bench/quiet.sh run bash $ON_HOST/on-host.sh" 2>&1 | tee "$RES/$RAW/window.log"

rsync -az -e "$RSH" "$HOST:$DIR/$RAW/" "$RES/$RAW/"
"${SSH[@]}" "uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; free -h; cat /proc/loadavg; sysctl net.ipv4.ip_local_port_range net.ipv4.tcp_tw_reuse net.netfilter.nf_conntrack_max net.netfilter.nf_conntrack_tcp_timeout_time_wait 2>/dev/null; cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null; ulimit -Hn; sha256sum $DIR/bin/conn-plain-bench-* $DIR/bin/conn-hook-bench-* 2>/dev/null" >"$RES/$RAW/env.txt"
"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null; cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null" >"$RES/$RAW/after.txt"
"$HERE/medians.py" "$RES/$RAW/rows.tsv" "$RES/$RAW/mem.tsv" | tee "$RES/$RAW/summary.md"
echo "# host build kept at $DIR for a rerun; remove it with $HERE/run.sh clean"
