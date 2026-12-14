#!/usr/bin/env bash
# One command for the M15-T14 WebSocket frame parsing, masking & UTF-8 A/B benchmark on gpu51:
#   1. Archives BASE_COMMIT (`before`, with ws-frame-bench) and syncs HEAD (`after`) to /root/t14.
#   2. Runs x86_64 native tests & clippy, and builds before/after binaries under flock -s.
#   3. Runs Part A (micro-bench) + Part B (end-to-end echo sanity) in one `quiet.sh run` window.
#   4. Fetches raw TSVs, logs and env.txt into bench/results/ws-frame-2026-12-14/raw/.
#
#   bench/results/ws-frame-2026-12-14/tools/run.sh [rounds=5] [echo_secs=4] [min_ms=150]
#   bench/results/ws-frame-2026-12-14/tools/run.sh clean
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/t14}
ROUNDS=${1:-${ROUNDS:-5}}
ECHO_SECS=${2:-${ECHO_SECS:-4}}
MIN_MS=${3:-${MIN_MS:-150}}
KH=/tmp/known_hosts_t14
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
BASE_COMMIT=${BASE_COMMIT:-f1438441}
AFTER_COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
ON_HOST=$DIR/after/bench/results/ws-frame-2026-12-14/tools

if [ "${1:-}" = clean ]; then
  "${SSH[@]}" "rm -rf $DIR && df -h /"
  echo "removed $DIR from $HOST"
  exit 0
fi

mkdir -p "$RES/raw"
echo "# local $HOST before=$BASE_COMMIT after=$AFTER_COMMIT $(date -u +%FT%TZ)"

# 1. Prepare remote dirs, sync HEAD (`after`), archive `before`.
"${SSH[@]}" "df -h / && mkdir -p $DIR/before $DIR/after $DIR/bin"
rsync -az --delete -e "$RSH" \
  --exclude '/.git' --exclude '/target' --exclude '/.claude' \
  --exclude '/book' --exclude '/api' \
  "$ROOT/" "$HOST:$DIR/after/"

if ! "${SSH[@]}" "test -f $DIR/before/Cargo.toml"; then
  git -C "$ROOT" archive "$BASE_COMMIT" | gzip -1 | "${SSH[@]}" "tar -xzf - -C $DIR/before"
fi

# 2. Verify x86_64 tests/clippy and build before/after binaries under shared lock.
"${SSH[@]}" "DIR=$DIR bash $ON_HOST/on-host-build.sh" 2>&1 | tee "$RES/raw/run-build.log"

# 3. Run alternating A/B in one quiet.sh window.
"${SSH[@]}" "DIR=$DIR ROUNDS=$ROUNDS ECHO_SECS=$ECHO_SECS MIN_MS=$MIN_MS BASE_COMMIT=$BASE_COMMIT AFTER_COMMIT=$AFTER_COMMIT \
  /root/akio-bench/quiet.sh run bash $ON_HOST/on-host.sh" 2>&1 | tee "$RES/raw/run.log"

# 4. Fetch raw TSVs, logs, and host environment metadata.
rsync -az -e "$RSH" "$HOST:$DIR/raw-*.tsv" "$HOST:$DIR/run-*.log" "$RES/raw/"
"${SSH[@]}" "uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; grep -m1 '^flags' /proc/cpuinfo | grep -oE 'sse2|ssse3|sse4_1|avx2|avx512f' | tr '\n' ' '; echo; cat /proc/loadavg; df -h / | tail -1" \
  >"$RES/raw/env.txt"
echo "# env:"
cat "$RES/raw/env.txt"
