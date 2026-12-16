#!/usr/bin/env bash
# One command for the M15-T42 comparison, from the working machine to the benchmark host:
# extract the tree before A200 (fdd95418c) and the A200 commit itself (59800be97), sync both
# and the branch tree, build the harnesses on the host (http-target-server, abs-form-bench,
# quic-bench for all three trees; the same source in base, feat and cur), run the rounds
# inside one `quiet.sh run` window, fetch the raw rows and write the medians.
#
#   bench/results/http-targets-2026-12-16/tools/run.sh [rounds]
#   bench/results/http-targets-2026-12-16/tools/run.sh clean
#
# Env: HOST (root@192.168.1.3), KEY (~/.ssh/id_ed25519_llm51), DIR (/root/t42), ROUNDS (7),
# SECS (2), CPUS_S (0-3), CPUS_L (4-11), CPUS_INPROC (2-9), ABS_CONNS (32), H3_CONC (64),
# H2LOAD_T (8), PORT_BASE (18000), BASE (fdd95418c), FEAT (59800be97), RAW (raw), ONLY (all).
# `clean` removes DIR.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/t42}
ROUNDS=${1:-${ROUNDS:-7}}
RAW=${RAW:-raw}
ONLY=${ONLY:-all}
SECS=${SECS:-2}
CPUS_S=${CPUS_S:-0-3}
CPUS_L=${CPUS_L:-4-11}
CPUS_INPROC=${CPUS_INPROC:-2-9}
ABS_CONNS=${ABS_CONNS:-32}
H3_CONC=${H3_CONC:-64}
H2LOAD_T=${H2LOAD_T:-8}
PORT_BASE=${PORT_BASE:-18000}
BASE=${BASE:-fdd95418c}
FEAT=${FEAT:-59800be97}
BASE_SHA=$(git -C "$ROOT" rev-parse "$BASE")
FEAT_SHA=$(git -C "$ROOT" rev-parse "$FEAT")
KH=/tmp/known_hosts_t42
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
ON_HOST=$DIR/src-cur/bench/results/http-targets-2026-12-16/tools
EXCLUDES=(--exclude '/.git' --exclude '/target' --exclude '/.claude' --exclude '/fuzz' --exclude '/book' --exclude '/api')

if [ "${1:-}" = clean ]; then
  "${SSH[@]}" "rm -rf $DIR"
  echo "removed $DIR from $HOST"
  exit 0
fi

mkdir -p "$RES/$RAW"
echo "# local $HOST $COMMIT base $BASE_SHA feat $FEAT_SHA RAW $RAW ONLY $ONLY $(date -u +%FT%TZ)"
"${SSH[@]}" "df -h /; free -h; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null; pgrep -c strata || true; sysctl net.ipv4.ip_local_port_range net.ipv4.tcp_tw_reuse net.netfilter.nf_conntrack_max net.netfilter.nf_conntrack_tcp_timeout_time_wait 2>/dev/null; ulimit -Hn; h2load --version 2>&1 | head -1" >"$RES/$RAW/before.txt"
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
"${SSH[@]}" "COMMIT=$COMMIT BASE=$BASE_SHA FEAT=$FEAT_SHA DIR=$DIR RAW=$RAW ONLY=$ONLY ROUNDS=$ROUNDS SECS=$SECS CPUS_S=$CPUS_S CPUS_L=$CPUS_L CPUS_INPROC=$CPUS_INPROC ABS_CONNS=$ABS_CONNS H3_CONC=$H3_CONC H2LOAD_T=$H2LOAD_T PORT_BASE=$PORT_BASE \
  /root/akio-bench/quiet.sh run bash $ON_HOST/on-host.sh" 2>&1 | tee "$RES/$RAW/window.log"

rsync -az -e "$RSH" "$HOST:$DIR/$RAW/" "$RES/$RAW/"
"${SSH[@]}" "uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; free -h; cat /proc/loadavg; sysctl net.ipv4.ip_local_port_range net.ipv4.tcp_tw_reuse net.netfilter.nf_conntrack_max net.netfilter.nf_conntrack_tcp_timeout_time_wait 2>/dev/null; ulimit -Hn; h2load --version 2>&1 | head -1; sha256sum $DIR/bin/abs-form-bench-* $DIR/bin/http-target-server-* $DIR/bin/quic-bench-* 2>/dev/null" >"$RES/$RAW/env.txt"
"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg; systemctl is-active fit-llm.service qwen4.service 2>/dev/null; cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null" >"$RES/$RAW/after.txt"
"$HERE/medians.py" "$RES/$RAW/rows.tsv" | tee "$RES/$RAW/summary.md"
echo "# host build kept at $DIR for a rerun; remove it with $HERE/run.sh clean"
