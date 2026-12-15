#!/usr/bin/env bash
# One command for the M15-T26 BitTorrent client comparison, from the working machine to the
# benchmark host: sync this worktree, build akio's bt-interop and put libtorrent under /root,
# create the torrent and the tmpfs data, run the four seeder->leecher pairs inside one
# `quiet.sh run` window, fetch the raw lines and write the medians.
#
#   bench/results/bittorrent-2026-12-16/tools/run.sh [rounds]
#   bench/results/bittorrent-2026-12-16/tools/run.sh clean
#
# Only run it with the lead's window: docs/rules.md rule 17, one session at a time on the bench
# host. Env: HOST (default root@192.168.1.3), KEY (~/.ssh/id_ed25519_llm51), DIR (/root/t26),
# SHM (/dev/shm/t26), MIB (1024), ROUNDS (7), CPUS (2-9). `clean` removes DIR and SHM.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RES=$(cd "$HERE/.." && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
HOST=${HOST:-root@192.168.1.3}
KEY=${KEY:-$HOME/.ssh/id_ed25519_llm51}
DIR=${DIR:-/root/t26}
SHM=${SHM:-/dev/shm/t26}
MIB=${MIB:-1024}
ROUNDS=${1:-${ROUNDS:-7}}
CPUS=${CPUS:-2-9}
KH=/tmp/known_hosts_t26
SSH=(ssh -i "$KEY" -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 "$HOST")
RSH="ssh -i $KEY -o UserKnownHostsFile=$KH -o StrictHostKeyChecking=accept-new"
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD)
ON_HOST=$DIR/src/bench/results/bittorrent-2026-12-16/tools
EXCLUDES=(--exclude '/.git' --exclude '/target' --exclude '/.claude' --exclude '/fuzz' --exclude '/book' --exclude '/api')

if [ "${1:-}" = clean ]; then
  "${SSH[@]}" "rm -rf $DIR $SHM"
  echo "removed $DIR and $SHM from $HOST"
  exit 0
fi

mkdir -p "$RES/raw"
echo "# local $HOST $COMMIT $(date -u +%FT%TZ)"
# 1. The worktree, then the host facts before.
"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg" >"$RES/raw/before.txt"
"${SSH[@]}" "mkdir -p $DIR/src"
rsync -az --delete -e "$RSH" "${EXCLUDES[@]}" "$ROOT/" "$HOST:$DIR/src/"

# 2. Build akio's bt-interop, fetch libtorrent under $DIR/lt, make the torrent and tmpfs data.
"${SSH[@]}" "DIR=$DIR SHM=$SHM MIB=$MIB bash $ON_HOST/on-host-build.sh"

# 3. The rounds, in one quiet window.
"${SSH[@]}" "COMMIT=$COMMIT DIR=$DIR SHM=$SHM MIB=$MIB ROUNDS=$ROUNDS CPUS=$CPUS \
  /root/akio-bench/quiet.sh run bash $ON_HOST/on-host.sh" 2>&1 | tee "$RES/raw/window.log"

# 4. Fetch, host facts after, medians table.
rsync -az -e "$RSH" "$HOST:$DIR/raw/" "$RES/raw/"
rsync -az -e "$RSH" "$HOST:$DIR/lt-install.log" "$HOST:$DIR/lt-version.txt" "$HOST:$DIR/torrent.hash" "$RES/raw/"
"${SSH[@]}" "uname -sr; nproc; grep -m1 'model name' /proc/cpuinfo; cat /proc/loadavg; df -h / /dev/shm | tail -3" \
  >"$RES/raw/env.txt"
"${SSH[@]}" "df -h /; uptime; cat /proc/loadavg" >"$RES/raw/after.txt"
"$HERE/medians.py" "$RES/raw/runs.tsv" | tee "$RES/raw/summary.md"
echo "# host build kept at $DIR and $SHM for a rerun; remove them with $HERE/run.sh clean"
