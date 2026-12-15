#!/usr/bin/env bash
# The M15-T26 BitTorrent comparison, inside one quiet.sh window: akio's client (bt-interop
# seed/leech, file storage) and libtorrent (lt-bench.py, file storage) in the same loopback
# swarm, TCP only, no encryption, no DHT/LSD/tracker. One akio seeder and one libtorrent
# seeder stay up; per round each of the four seeder->leecher pairs runs with a fresh leecher
# (empty directory), the pair order rotated by round. Writes $DIR/raw/runs.tsv (pair, round,
# bytes, secs, MiB/s), the leecher logs, run.log (window, host, load, fit-llm, commit) and
# seed-*.log. Called by tools/run.sh through quiet.sh run.
set -eu
DIR=${DIR:-/root/t26}
ROUNDS=${ROUNDS:-7}
CPUS=${CPUS:-2-9}
MIB=${MIB:-1024}
SHM=${SHM:-/dev/shm/t26}
COMMIT=${COMMIT:-unknown}
AKIO=$DIR/bin/bt-interop
LT=$DIR/src/tools/bench-ref/libtorrent-ref/lt-bench.py
set -a
. "$DIR/lt.env"
set +a
PY=$(command -v python3)
# fit-llm escapes quiet.sh's `systemctl is-active` check while it auto-restarts; stop it for
# the window (quiet.sh's baseline restore starts it again afterwards).
systemctl stop fit-llm.service >/dev/null 2>&1 || true
mkdir -p "$DIR/raw" "$SHM"
: >"$DIR/raw/runs.tsv"
printf 'pair\tround\tbytes\tsecs\tmibps\n' >>"$DIR/raw/runs.tsv"
SEED_AKIO=127.0.0.1:27100
SEED_LT=127.0.0.1:27101
for p in 27100 27101; do
  if ss -Hltn "sport = :$p" 2>/dev/null | grep -q .; then
    echo "port $p is in use" >&2
    exit 1
  fi
done
taskset -c "$CPUS" "$AKIO" seed "$DIR/bench.torrent" "$SHM/seed-akio" "$SEED_AKIO" \
  --no-utp --mse off --no-dht --timeout 600 >"$DIR/raw/seed-akio.log" 2>&1 &
SPID_AKIO=$!
taskset -c "$CPUS" "$PY" "$LT" seed "$DIR/bench.torrent" "$SHM/seed-lt" 27101 \
  >"$DIR/raw/seed-lt.log" 2>&1 &
SPID_LT=$!
trap 'kill $SPID_AKIO $SPID_LT 2>/dev/null || true' EXIT
for _ in $(seq 300); do grep -q "^seeding" "$DIR/raw/seed-akio.log" && break; sleep 0.2; done
for _ in $(seq 300); do grep -q "lt seeding" "$DIR/raw/seed-lt.log" && break; sleep 0.2; done
grep -q "^seeding" "$DIR/raw/seed-akio.log" || { echo "akio seeder not ready" >&2; exit 1; }
grep -q "lt seeding" "$DIR/raw/seed-lt.log" || { echo "libtorrent seeder not ready" >&2; exit 1; }
{
  echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//'), load $(cut -d' ' -f1-3 /proc/loadavg), commit $COMMIT, pinned to CPUs $CPUS, fit-llm $(systemctl is-active fit-llm.service 2>/dev/null || true), df $(df -h / | tail -1 | awk '{print $4}') free"
  echo "# akio: bt-interop seed/leech (file storage); libtorrent: $PY $(cat "$DIR/lt-version.txt"), lt-bench.py (file storage); TCP only, no uTP, no encryption, no DHT/LSD/tracker"
  echo "# torrent $(cat "$DIR/torrent.hash"), v1, piece length 262144 bytes, $MIB MiB, seed data and leecher data in $SHM (tmpfs)"
  echo "# pairs: akio-akio (akio seeder -> akio leecher), lt-lt, akio-lt (akio seeder -> libtorrent leecher), lt-akio; $ROUNDS rounds, pair order rotated by round"
} >"$DIR/raw/run.log"
for r in $(seq "$ROUNDS"); do
  fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
  [ "$fit" = active ] && fit="active CONTENDED"
  echo "# round $r load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit" >>"$DIR/raw/run.log"
  order=$(for p in akio-akio lt-lt akio-lt lt-akio; do echo "$p"; done | \
    awk -v r="$r" '{a[NR] = $0} END {n = NR; for (i = 0; i < n; i++) printf "%s ", a[(i + r - 1) % n + 1]}')
  for p in $order; do
    case $p in
      akio-akio) leech=akio; seeder=$SEED_AKIO ;;
      lt-lt) leech=lt; seeder=$SEED_LT ;;
      akio-lt) leech=lt; seeder=$SEED_AKIO ;;
      lt-akio) leech=akio; seeder=$SEED_LT ;;
    esac
    log=$DIR/raw/leech-$p-$r.log
    rm -rf "$SHM/leech" && mkdir -p "$SHM/leech"
    port=$((27300 + r * 10 + 1))
    if [ "$leech" = akio ]; then
      taskset -c "$CPUS" "$AKIO" leech "$DIR/bench.torrent" "$SHM/leech" "127.0.0.1:$port" \
        --peer "$seeder" --no-utp --mse off --no-dht --timeout 120 >"$log" 2>&1 || true
    else
      taskset -c "$CPUS" "$PY" "$LT" leech "$DIR/bench.torrent" "$SHM/leech" "$port" "$seeder" \
        --timeout 120 >"$log" 2>&1 || true
    fi
    line=$(grep -ah "^complete:" "$log" | tail -1)
    if [ -z "$line" ]; then
      printf '%s\t%s\tFAILED\tFAILED\tFAILED\n' "$p" "$r" >>"$DIR/raw/runs.tsv"
      echo "# round $r $p FAILED" >>"$DIR/raw/run.log"
    else
      bytes=$(printf '%s\n' "$line" | sed -E 's/^complete: ([0-9]+) bytes in ([0-9.]+)s \(([0-9.]+) MiB\/s\).*/\1/')
      secs=$(printf '%s\n' "$line" | sed -E 's/^complete: ([0-9]+) bytes in ([0-9.]+)s \(([0-9.]+) MiB\/s\).*/\2/')
      mibps=$(printf '%s\n' "$line" | sed -E 's/^complete: ([0-9]+) bytes in ([0-9.]+)s \(([0-9.]+) MiB\/s\).*/\3/')
      printf '%s\t%s\t%s\t%s\t%s\n' "$p" "$r" "$bytes" "$secs" "$mibps" >>"$DIR/raw/runs.tsv"
      echo "# round $r $p $mibps MiB/s" >>"$DIR/raw/run.log"
    fi
    fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
    [ "$fit" = active ] && fit="active CONTENDED"
    echo "# round $r $p done, load $(cut -d' ' -f1-3 /proc/loadavg), fit-llm $fit" >>"$DIR/raw/run.log"
  done
done
echo "# window done $(date -u +%FT%TZ): load $(cut -d' ' -f1-3 /proc/loadavg)" >>"$DIR/raw/run.log"
