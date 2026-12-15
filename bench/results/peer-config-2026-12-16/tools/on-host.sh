#!/usr/bin/env bash
# The M15-T28 comparison, inside one quiet.sh window: a peer's own configuration on an
# RtcServer (ADR-187, akit A259) from the argument (`accept_offer_with`) against the server's
# closure (`accept_offer` with `RtcServer::config`). One round per process (the
# peer-config-bench example: accept + close of `PEERS` peers per path, server answer to both
# sides connected, one 8 kB VP8 stream, the server I/O thread's CPU), paths alternating order
# with the round number. Writes $DIR/raw/runs.tsv (part, path, round, value), round-*.log,
# run.log (window, host, commit, and per round the load, fit-llm and qwen4 state, the strata
# processes' CPU ticks over the round and a CONTENDED mark when they compete). Called by
# tools/run.sh through quiet.sh run.
set -eu
DIR=${DIR:-/root/t28}
ROUNDS=${ROUNDS:-7}
PEERS=${PEERS:-2000}
SECS=${SECS:-2}
CPUS=${CPUS:-2-9}
COMMIT=${COMMIT:-unknown}
BIN=$DIR/target/release/examples/peer-config-bench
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
{
  echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//'), load $(cut -d' ' -f1-3 /proc/loadavg), commit $COMMIT, pinned to CPUs $CPUS, fit-llm $(systemctl is-active fit-llm.service 2>/dev/null || true), qwen4 $(systemctl is-active qwen4.service 2>/dev/null || true), df $(df -h / | tail -1 | awk '{print $4}') free"
  echo "# peer-config-bench: one process per round; accept = accept and close of $PEERS peers per path (us per peer), setup = server answer to both sides connected (ms), media = 8 kB VP8 stream over $SECS s after 1 s warm (MB/s the server peer received), srv-cpu = the server I/O thread per media MB (us/MB, 0 off Linux); paths closure (server's config closure) and with (accept_offer_with), order alternating by round; $ROUNDS rounds, CPUs $CPUS"
} >"$DIR/raw/run.log"
for r in $(seq "$ROUNDS"); do
  fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
  qwen=$(systemctl is-active qwen4.service 2>/dev/null || true)
  echo "# round $r load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit qwen4 $qwen" >>"$DIR/raw/run.log"
  s0=$(strata_ticks)
  t0=$(date +%s%N)
  taskset -c "$CPUS" "$BIN" "$r" "$PEERS" "$SECS" >"$DIR/raw/round-$r.log" 2>&1 || {
    echo "peer-config-bench round $r failed" >&2
    tail -5 "$DIR/raw/round-$r.log" >&2
    exit 1
  }
  t1=$(date +%s%N)
  s1=$(strata_ticks)
  fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
  qwen=$(systemctl is-active qwen4.service 2>/dev/null || true)
  wall_ms=$(( (t1 - t0) / 1000000 ))
  pct=$(awk -v d="$((s1 - s0))" -v hz="$HZ" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.2f", d * 1000.0 / hz * 100.0 / w; else print "0.00" }')
  mark=""
  # fit-llm active OR (qwen4 active AND strata over 2% of a core); written as if/elif so the
  # precedence is explicit (bash would read `A || B && C` as `(A || B) && C`).
  if [ "$fit" = active ]; then
    mark=" CONTENDED"
  elif [ "$qwen" = active ] && awk -v p="$pct" 'BEGIN { exit !(p > 2.0) }'; then
    mark=" CONTENDED"
  fi
  echo "# round $r done load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit qwen4 $qwen strata-cpu-pct $pct wall-ms $wall_ms$mark" >>"$DIR/raw/run.log"
  awk '/^BENCH /{print $2"\t"$3"\t"$4"\t"$5}' "$DIR/raw/round-$r.log" >>"$DIR/raw/runs.tsv"
  grep -c '^BENCH ' "$DIR/raw/round-$r.log" | grep -qx 8 || {
    echo "round $r: expected 8 BENCH lines" >&2
    exit 1
  }
done
echo "# window done $(date -u +%FT%TZ): load $(cut -d' ' -f1-3 /proc/loadavg)" >>"$DIR/raw/run.log"
