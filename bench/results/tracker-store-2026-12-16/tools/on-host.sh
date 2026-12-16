#!/usr/bin/env bash
# The M15-T36 comparison, inside one quiet.sh window: tracker store announces per second
# through TrackerServer::handle_udp and handle_http (ADR-196, akit A285), the tree before A285
# (base) against the tree with it (new), same binary source for both, no hooks set; then the
# bound / settings-in-place / hooks variants on the new tree (baseline against variant in one
# process). One process per (mode, tree) per round, the tree order alternating by round, CPUs
# 2-9. Writes $DIR/raw/bench.tsv (tree, mode, round, announces/s, answer bytes),
# $DIR/raw/variants.tsv (variant, round, a, b, c, d), the logs and run.log (window, host,
# commit, per round the load, fit-llm/qwen4 states, the strata processes' CPU ticks, the other
# processes' CPU and a CONTENDED mark). Called by tools/run.sh through quiet.sh run.
set -eu
DIR=${DIR:-/root/t36}
ROUNDS=${ROUNDS:-7}
ANNOUNCES=${ANNOUNCES:-200000}
PEERS=${PEERS:-200}
CPUS=${CPUS:-2-9}
COMMIT=${COMMIT:-unknown}
BASE=${BASE:-d6240cd62~1}
systemctl stop fit-llm.service >/dev/null 2>&1 || true
mkdir -p "$DIR/raw"
printf 'tree\tmode\tround\trate\tbytes\n' >"$DIR/raw/bench.tsv"
printf 'variant\tround\ta\tb\tc\td\n' >"$DIR/raw/variants.tsv"
HZ=$(getconf CLK_TCK 2>/dev/null || echo 100)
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
all_cpu() {
  local p st
  for p in /proc/[0-9]*; do
    st=$(sed 's/.*) //' "$p/stat" 2>/dev/null) || continue
    echo "${p#/proc/} $(awk '{print $12 + $13}' <<<"$st")"
  done
}
delta_ms() {
  awk -v ex="$3" -v hz="$HZ" 'BEGIN { n = split(ex, e, " "); for (i = 1; i <= n; i++) skip[e[i]] = 1 }
    NR == FNR { a[$1] = $2; next }
    ($1 in a) && !($1 in skip) { d = $2 - a[$1]; if (d > 0) s += d }
    END { printf "%.1f", s * 1000 / hz }' "$1" "$2"
}
run_one() {
  # $1 log path, rest: the command
  local log=$1
  shift
  "$@" >"$log" 2>&1 &
  local pid=$!
  wait "$pid" || {
    echo "failed: $*" >&2
    tail -5 "$log" >&2
    exit 1
  }
}
{
  echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//'), load $(cut -d' ' -f1-3 /proc/loadavg), commit $COMMIT, pinned to CPUs $CPUS, fit-llm $(systemctl is-active fit-llm.service 2>/dev/null || true), qwen4 $(systemctl is-active qwen4.service 2>/dev/null || true), df $(df -h / | tail -1 | awk '{print $4}') free"
  echo "# tracker-bench <round> <mode> [$ANNOUNCES] [$PEERS]: base = the tree before A285 ($BASE), new = the tree with A285 (branch), the SAME tracker-bench.rs source for both, no hooks set; modes udp, udp-churn, http-compact, http-noncompact, http-default, http-churn; one process per (mode, tree) per round, tree order alternating by round; announces/s and answer bytes per announce"
  echo "# tracker-store-bench (new tree only) <round> <variant> [$ANNOUNCES] [$PEERS]: baseline against variant in one process — hooks (allow_fn + authorize set), bound (max_total_peers 100 against 500000, max_peers_per_swarm 100000 both), settings (set_config swapped by a thread every 200 us); a, b = baseline and variant announces/s, c, d = evidence (hooks: hook calls, 0; bound: peers() base and variant; settings: peers() before and after)"
  echo "# CONTENDED when fit-llm is active, or qwen4 is active and strata over 2% of a core, or another process used over 50 ms a second (other-ms/s)"
} >"$DIR/raw/run.log"
MODES="udp udp-churn http-compact http-noncompact http-default http-churn"
for r in $(seq "$ROUNDS"); do
  fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
  qwen=$(systemctl is-active qwen4.service 2>/dev/null || true)
  echo "# round $r start load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit qwen4 $qwen" >>"$DIR/raw/run.log"
  s0=$(strata_ticks)
  all_cpu >"$DIR/raw/cpu-$r-before.txt"
  t0=$(date +%s%N)
  if [ $((r % 2)) -eq 1 ]; then torder="base new"; else torder="new base"; fi
  for mode in $MODES; do
    for tree in $torder; do
      log=$DIR/raw/bench-$tree-$mode-$r.log
      run_one "$log" taskset -c "$CPUS" "$DIR/bin/tracker-bench-$tree" "$r" "$mode" "$ANNOUNCES" "$PEERS"
      grep -a '^BENCH ' "$log" | awk -v t="$tree" -v r="$r" '{ print t "\t" $2 "\t" r "\t" $4 "\t" $5 }' >>"$DIR/raw/bench.tsv"
      grep -aq "^BENCH $mode $r " "$log" || {
        echo "mode $mode tree $tree round $r: no BENCH line" >&2
        exit 1
      }
    done
  done
  for v in hooks bound settings; do
    log=$DIR/raw/variant-$v-$r.log
    run_one "$log" taskset -c "$CPUS" "$DIR/bin/tracker-store-bench-new" "$r" "$v" "$ANNOUNCES" "$PEERS"
    awk -v v="$v" -v r="$r" '/^BENCH /{ print v "\t" r "\t" $4 "\t" $5 "\t" $6 "\t" $7 }' "$log" >>"$DIR/raw/variants.tsv"
    grep -aq "^BENCH $v $r " "$log" || {
      echo "variant $v round $r: no BENCH line" >&2
      exit 1
    }
  done
  t1=$(date +%s%N)
  s1=$(strata_ticks)
  all_cpu >"$DIR/raw/cpu-$r-after.txt"
  fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
  qwen=$(systemctl is-active qwen4.service 2>/dev/null || true)
  wall_ms=$(( (t1 - t0) / 1000000 ))
  pct=$(awk -v d="$((s1 - s0))" -v hz="$HZ" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.2f", d * 1000.0 / hz * 100.0 / w; else print "0.00" }')
  other=$(delta_ms "$DIR/raw/cpu-$r-before.txt" "$DIR/raw/cpu-$r-after.txt" "$$")
  other_per_s=$(awk -v m="$other" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.1f", m * 1000.0 / w; else print "0.0" }')
  mark=""
  if [ "$fit" = active ]; then
    mark=" CONTENDED"
  elif [ "$qwen" = active ] && awk -v p="$pct" 'BEGIN { exit !(p > 2.0) }'; then
    mark=" CONTENDED"
  elif awk -v m="$other_per_s" 'BEGIN { exit !(m > 50.0) }'; then
    mark=" CONTENDED"
  fi
  rm -f "$DIR/raw/cpu-$r-before.txt" "$DIR/raw/cpu-$r-after.txt"
  echo "# round $r done load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit qwen4 $qwen strata-cpu-pct $pct other-ms/s $other_per_s wall-ms $wall_ms$mark" >>"$DIR/raw/run.log"
done
echo "# window done $(date -u +%FT%TZ): load $(cut -d' ' -f1-3 /proc/loadavg)" >>"$DIR/raw/run.log"
