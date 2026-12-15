#!/usr/bin/env bash
# The M15-T32 comparison, inside one quiet.sh window: bt-bench's leecher with the in-order
# pick (BT_BENCH_SEQUENTIAL=1, ADR-199, akit A320) against rarest first, one seeder, the
# torrent 8 equal files (BT_BENCH_FILES=8) so each file's bytes had are reported. One bt-bench
# run per variant per round (8 transfers each), the variant order alternating by round, CPUs
# 2-9. Writes $DIR/raw/runs.tsv (variant, round, transfer, MiB/s, files in index order, file
# 0's completion %, file_progress us, ok), the bench logs, and run.log (window, host, commit,
# per run the load, fit-llm/qwen4 states, the strata processes' CPU ticks and a CONTENDED
# mark). Called by tools/run.sh through quiet.sh run.
set -eu
DIR=${DIR:-/root/s32}
ROUNDS=${ROUNDS:-7}
ARGS=${ARGS:-"512 8 tcp plain"}
FILES=${FILES:-8}
CPUS=${CPUS:-2-9}
COMMIT=${COMMIT:-unknown}
BIN=$DIR/target/release/examples/bt-bench
systemctl stop fit-llm.service >/dev/null 2>&1 || true
mkdir -p "$DIR/raw"
: >"$DIR/raw/runs.tsv"
printf 'variant\tround\ttransfer\tmibps\tfiles_in_order\tfile0_pct\tfp_us\tfp_ok\n' >>"$DIR/raw/runs.tsv"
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
  echo "# bt-bench $ARGS with BT_BENCH_FILES=$FILES (8 equal files): variant rarest (the default rarest-first pick) and sequence (BT_BENCH_SEQUENTIAL=1, the in-order pick), one seeder and one leecher in memory; one run per variant per round (8 transfers of 512 MiB each), variant order alternating by round; $ROUNDS rounds, CPUs $CPUS"
  echo "# columns: MiB/s per transfer; files in order = files 0..7 whose bytes were all had in index order; file0_pct = when file 0's bytes were all had (% of the transfer); fp_us = Torrent::file_progress() per call on the completed torrent; fp_ok = it returned every file's length"
} >"$DIR/raw/run.log"
for r in $(seq "$ROUNDS"); do
  if [ $((r % 2)) -eq 1 ]; then order="rarest sequence"; else order="sequence rarest"; fi
  for v in $order; do
    fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
    qwen=$(systemctl is-active qwen4.service 2>/dev/null || true)
    echo "# round $r $v start load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit qwen4 $qwen" >>"$DIR/raw/run.log"
    s0=$(strata_ticks)
    t0=$(date +%s%N)
    if [ "$v" = sequence ]; then
      taskset -c "$CPUS" env BT_BENCH_FILES="$FILES" BT_BENCH_SEQUENTIAL=1 "$BIN" $ARGS >"$DIR/raw/$v-$r.log" 2>&1 || {
        echo "$v round $r failed" >&2
        tail -5 "$DIR/raw/$v-$r.log" >&2
        exit 1
      }
    else
      taskset -c "$CPUS" env BT_BENCH_FILES="$FILES" "$BIN" $ARGS >"$DIR/raw/$v-$r.log" 2>&1 || {
        echo "$v round $r failed" >&2
        tail -5 "$DIR/raw/$v-$r.log" >&2
        exit 1
      }
    fi
    t1=$(date +%s%N)
    s1=$(strata_ticks)
    fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
    qwen=$(systemctl is-active qwen4.service 2>/dev/null || true)
    wall_ms=$(( (t1 - t0) / 1000000 ))
    pct=$(awk -v d="$((s1 - s0))" -v hz="$HZ" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.2f", d * 1000.0 / hz * 100.0 / w; else print "0.00" }')
    mark=""
    # fit-llm active OR (qwen4 active AND strata over 2% of a core); if/elif so the
    # precedence is explicit (bash would read `A || B && C` as `(A || B) && C`).
    if [ "$fit" = active ]; then
      mark=" CONTENDED"
    elif [ "$qwen" = active ] && awk -v p="$pct" 'BEGIN { exit !(p > 2.0) }'; then
      mark=" CONTENDED"
    fi
    echo "# round $r $v done load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit qwen4 $qwen strata-cpu-pct $pct wall-ms $wall_ms$mark" >>"$DIR/raw/run.log"
    grep -a '^round [0-9]*: ' "$DIR/raw/$v-$r.log" \
      | sed -E 's/^round ([0-9]+): ([0-9.]+) MiB\/s \(.*files in order ([0-9]+)\/([0-9]+), first file at ([0-9]+)% of the time, file_progress (ok|BAD) ([0-9.]+) us\).*/\1\t\2\t\3\t\5\t\7\t\6/' \
      | awk -v v="$v" -v r="$r" '{ print v "\t" r "\t" $0 }' >>"$DIR/raw/runs.tsv"
    [ "$(grep -c '^round [0-9]*: ' "$DIR/raw/$v-$r.log")" = 8 ] || {
      echo "$v round $r: expected 8 transfer lines" >&2
      exit 1
    }
    echo "# round $r $v $(grep '^median ' "$DIR/raw/$v-$r.log")" >>"$DIR/raw/run.log"
  done
done
echo "# window done $(date -u +%FT%TZ): load $(cut -d' ' -f1-3 /proc/loadavg)" >>"$DIR/raw/run.log"
