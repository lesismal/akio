#!/usr/bin/env bash
# One command for the M15-T24 WebRTC media A/B, from the working machine to the benchmark host:
# sync the base revision and this worktree, build each into its own target directory, run the
# modes interleaved inside one `quiet.sh run` window, fetch the raw lines and write the medians.
#
#   bench/results/webrtc-2026-12-16/tools/run.sh [rounds] [seconds]
#   bench/results/webrtc-2026-12-16/tools/run.sh clean
#
# Only run it with the lead's window: docs/rules.md rule 17, one session at a time on the bench
# host. Env: HOST (default root@192.168.1.3), KEY (~/.ssh/id_ed25519_llm51), DIR (/root/t24),
# BASE (default `git merge-base main HEAD`), ROUNDS (7), SECS (5), CPUS (2-9),
# MODES ("media dc audio video"). `clean` removes DIR from the host.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/t24}
ROUNDS=${1:-${ROUNDS:-7}}
SECS=${2:-${SECS:-5}}
CPUS=${CPUS:-2-9}
MODES=${MODES:-"media dc audio video"}
BASE=${BASE:-$(git -C "$ROOT" merge-base main HEAD)}
KH=/tmp/known_hosts_t24
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
BASE_SHORT=$(git -C "$ROOT" rev-parse --short "$BASE")
ON_HOST=$DIR/src-new/bench/results/webrtc-2026-12-16/tools
EXCLUDES=(--exclude '/.git' --exclude '/target' --exclude '/.claude' --exclude '/fuzz' --exclude '/book' --exclude '/api')

if [ "${1:-}" = clean ]; then
  "${SSH[@]}" "rm -rf $DIR"
  echo "removed $DIR from $HOST"
  exit 0
fi

mkdir -p "$RES/raw"
echo "# local $HOST base $BASE_SHORT new $COMMIT $(date -u +%FT%TZ)"
# 1. Host facts before, and the base tree from git (the same crates, not the branch's changes).
"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg" >"$RES/raw/before.txt"
BASESRC=$(mktemp -d)
git -C "$ROOT" archive "$BASE" | tar -x -C "$BASESRC"
"${SSH[@]}" "mkdir -p $DIR/src-base $DIR/src-new"
rsync -az --delete -e "$RSH" "${EXCLUDES[@]}" "$BASESRC/" "$HOST:$DIR/src-base/"
rsync -az --delete -e "$RSH" "${EXCLUDES[@]}" "$ROOT/" "$HOST:$DIR/src-new/"
rm -rf "$BASESRC"

# 2. Build both sides, each into its own target directory (under the bench lock shared).
"${SSH[@]}" "DIR=$DIR bash $ON_HOST/on-host-build.sh"

# 3. The rounds, in one quiet window.
"${SSH[@]}" "COMMIT=$COMMIT BASE=$BASE_SHORT DIR=$DIR ROUNDS=$ROUNDS SECS=$SECS CPUS=$CPUS MODES='$MODES' \
  /root/akio-bench/quiet.sh run bash $ON_HOST/on-host.sh" 2>&1 | tee "$RES/raw/window.log"

# 4. Fetch, record the host facts after, write the medians table.
rsync -az -e "$RSH" "$HOST:$DIR/raw/" "$RES/raw/"
"${SSH[@]}" "uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; cat /proc/loadavg; df -h / | tail -1" \
  >"$RES/raw/env.txt"
"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg" >"$RES/raw/after.txt"
"$HERE/medians.py" "$RES/raw/runs.log" | tee "$RES/raw/summary.md"
echo "# host build kept at $DIR for a rerun; remove it with $HERE/run.sh clean"
