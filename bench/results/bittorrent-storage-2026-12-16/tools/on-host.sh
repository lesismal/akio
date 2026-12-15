#!/usr/bin/env bash
# The M15-T34 comparison, inside one quiet.sh window: a torrent's own storage directory
# (AddOptions::dir, a FileStorage below it) against the storage opener
# (AddOptions::storage_opener, the caller's StorageOpener making the same FileStorage). One
# bt-storage-bench process per round, the two paths alternating order by round (odd rounds
# dir first), CPUs 2-9: `adds` small torrents each into a fresh directory (us per add) and one
# `mib` MiB download into a FileStorage (MiB/s), with the opener's call count (adds + 1: once
# per torrent). Writes $DIR/raw/runs.tsv (part, path, round, value), round-<r>.log, and
# run.log (window, host, commit, per round the load, fit-llm/qwen4 states, the strata
# processes' CPU ticks, the other processes' CPU and a CONTENDED mark). Called by tools/run.sh
# through quiet.sh run.
set -eu
DIR=${DIR:-/root/t34}
ROUNDS=${ROUNDS:-7}
ADDS=${ADDS:-2000}
MIB=${MIB:-256}
CPUS=${CPUS:-2-9}
COMMIT=${COMMIT:-unknown}
BIN=$DIR/target/release/examples/bt-storage-bench
SHM=${SHM:-/dev/shm/bt-storage-bench}
systemctl stop fit-llm.service >/dev/null 2>&1 || true
mkdir -p "$DIR/raw"
: >"$DIR/raw/runs.tsv"
printf 'part\tpath\tround\tvalue\n' >>"$DIR/raw/runs.tsv"
HZ=$(getconf CLK_TCK 2>/dev/null || echo 100)
# CPU ticks spent by the strata* processes (the qwen4 LLM campaign; quiet.sh stops
# fit-llm.service only, not qwen4.service).
strata_ticks() {
  local sum=0 p comm t
  for p in /proc/[0-9]*; do
    [ -r "$p/comm" ] || continue
    comm=$(cat "$p/comm" 2>/dev/null || true)
    case $comm in
      strata*)
        t=$(sed 's/.*) //' "$p/stat" 2>/dev/null | awk '{print $12 + $13}' || true)
        sum=$((sum + ${t:-0}))
        ;;
    esac
  done
  echo "$sum"
}
# Every process's CPU ticks (pid, utime+stime), for the "other" figure.
all_cpu() {
  local p st
  for p in /proc/[0-9]*; do
    st=$(sed 's/.*) //' "$p/stat" 2>/dev/null) || continue
    echo "${p#/proc/} $(awk '{print $12 + $13}' <<<"$st")"
  done
}
# ms of CPU in ticks added between two snapshots, leaving out the pids in $3.
delta_ms() {
  awk -v ex="$3" -v hz="$HZ" 'BEGIN { n = split(ex, e, " "); for (i = 1; i <= n; i++) skip[e[i]] = 1 }
    NR == FNR { a[$1] = $2; next }
    ($1 in a) && !($1 in skip) { d = $2 - a[$1]; if (d > 0) s += d }
    END { printf "%.1f", s * 1000 / hz }' "$1" "$2"
}
{
  echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//'), load $(cut -d' ' -f1-3 /proc/loadavg), commit $COMMIT, pinned to CPUs $CPUS, fit-llm $(systemctl is-active fit-llm.service 2>/dev/null || true), qwen4 $(systemctl is-active qwen4.service 2>/dev/null || true), df $(df -h / | tail -1 | awk '{print $4}') free"
  echo "# bt-storage-bench [round] [$ADDS] [$MIB]: one process per round, paths dir (AddOptions::dir, FileStorage below it) and opener (AddOptions::storage_opener, the caller's StorageOpener making the same FileStorage) alternating order by round; add = $ADDS small torrents each into a fresh dir (us per add), rate = one $MIB MiB download into a FileStorage (MiB/s the leecher's torrent took), opener-calls = the opener closure's calls (expected $ADDS+1: once per torrent); files under $SHM (tmpfs); $ROUNDS rounds, CPUs $CPUS"
  echo "# CONTENDED when fit-llm is active, or qwen4 is active and strata over 2% of a core, or another process used over 50 ms a second (other-ms/s)"
} >"$DIR/raw/run.log"
for r in $(seq "$ROUNDS"); do
  fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
  qwen=$(systemctl is-active qwen4.service 2>/dev/null || true)
  echo "# round $r start load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit qwen4 $qwen" >>"$DIR/raw/run.log"
  s0=$(strata_ticks)
  all_cpu >"$DIR/raw/cpu-$r-before.txt"
  t0=$(date +%s%N)
  taskset -c "$CPUS" "$BIN" "$r" "$ADDS" "$MIB" >"$DIR/raw/round-$r.log" 2>&1 &
  pid=$!
  wait "$pid" || {
    echo "round $r failed" >&2
    tail -5 "$DIR/raw/round-$r.log" >&2
    exit 1
  }
  t1=$(date +%s%N)
  s1=$(strata_ticks)
  all_cpu >"$DIR/raw/cpu-$r-after.txt"
  fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
  qwen=$(systemctl is-active qwen4.service 2>/dev/null || true)
  wall_ms=$(( (t1 - t0) / 1000000 ))
  pct=$(awk -v d="$((s1 - s0))" -v hz="$HZ" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.2f", d * 1000.0 / hz * 100.0 / w; else print "0.00" }')
  other=$(delta_ms "$DIR/raw/cpu-$r-before.txt" "$DIR/raw/cpu-$r-after.txt" "$pid $$")
  other_per_s=$(awk -v m="$other" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.1f", m * 1000.0 / w; else print "0.0" }')
  mark=""
  # if/elif so the precedence is explicit (bash would read `A || B && C` as `(A || B) && C`).
  if [ "$fit" = active ]; then
    mark=" CONTENDED"
  elif [ "$qwen" = active ] && awk -v p="$pct" 'BEGIN { exit !(p > 2.0) }'; then
    mark=" CONTENDED"
  elif awk -v m="$other_per_s" 'BEGIN { exit !(m > 50.0) }'; then
    mark=" CONTENDED"
  fi
  rm -f "$DIR/raw/cpu-$r-before.txt" "$DIR/raw/cpu-$r-after.txt"
  echo "# round $r done load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit qwen4 $qwen strata-cpu-pct $pct other-ms/s $other_per_s wall-ms $wall_ms$mark" >>"$DIR/raw/run.log"
  # BENCH add|rate <path> <round> <value>, BENCH opener-calls <round> <calls>
  grep -a '^BENCH add ' "$DIR/raw/round-$r.log" | awk -v r="$r" '{print $2 "\t" $3 "\t" r "\t" $5}' >>"$DIR/raw/runs.tsv"
  grep -a '^BENCH rate ' "$DIR/raw/round-$r.log" | awk -v r="$r" '{print "rate\t" $3 "\t" r "\t" $5}' >>"$DIR/raw/runs.tsv"
  calls=$(grep -a '^BENCH opener-calls ' "$DIR/raw/round-$r.log" | awk '{print $4}')
  [ -n "$calls" ] || {
    echo "round $r: no opener-calls line" >&2
    exit 1
  }
  if [ "$calls" != "$((ADDS + 1))" ]; then
    echo "round $r: opener called $calls times, expected $((ADDS + 1)) (once per torrent)" >&2
    exit 1
  fi
  printf 'opener-calls\t-\t%s\t%s\n' "$r" "$calls" >>"$DIR/raw/runs.tsv"
  grep -a '^BENCH ' "$DIR/raw/round-$r.log" | awk '{c += 1} END { exit !(c == 5) }' || {
    echo "round $r: expected 5 BENCH lines (add x2, rate x2, opener-calls)" >&2
    exit 1
  }
done
echo "# window done $(date -u +%FT%TZ): load $(cut -d' ' -f1-3 /proc/loadavg)" >>"$DIR/raw/run.log"
rmdir "$SHM" 2>/dev/null || true
