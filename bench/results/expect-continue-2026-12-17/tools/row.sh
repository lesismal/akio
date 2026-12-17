#!/usr/bin/env bash
# M15-T49: one row — <out> <round> <tree> <scenario>. Runs as its own short process pinned to
# CPUs 2-9 with ulimit -n 65536, prints one tab-separated row on stdout and exits 0.
set -uo pipefail
O=$1; r=$2; TREE=$3; SC=$4
DIR=${DIR:-/root/t49}
SECS=${SECS:-2}
CONC=${CONC:-64}
EXPECT_CONC=${EXPECT_CONC:-32}
REJECT_COUNT=${REJECT_COUNT:-2000}
REJECT_CONC=${REJECT_CONC:-16}
THREADS=${THREADS:-2}
CPUS=${CPUS:-2-9}
HOSTN=$(hostname)
COMMIT=${COMMIT:-unknown}
QUIET_STATE=${QUIET_STATE:-/root/akio-bench/quiet.state}
HZ=$(getconf CLK_TCK 2>/dev/null || echo 100)
CQ="$O/cpu-$r-$TREE-$SC"
trap 'rm -f "$CQ-before.txt" "$CQ-after.txt"' EXIT

all_pid_cpu() {
  awk '{
    match($0, /.*\) /)
    rest = substr($0, RLENGTH + 1)
    split(rest, f, " ")
    print $1, f[12] + f[13]
  }' /proc/[0-9]*/stat 2>/dev/null
}
strata_ticks() {
  awk '{
    if ($0 ~ /^strata/) {
      pid = FILENAME; sub(/\/comm$/, "", pid); sub(/^.*\//, "", pid)
      stat = "/proc/" pid "/stat"
      if ((getline line < stat) > 0) {
        match(line, /.*\) /); rest = substr(line, RLENGTH + 1); split(rest, f, " ")
        sum += f[12] + f[13]
      }
      close(stat)
    }
  } END { print sum + 0 }' /proc/[0-9]*/comm 2>/dev/null
}
delta_ms() {
  awk -v ex="$3" -v hz="$HZ" 'BEGIN { n = split(ex, e, " "); for (i = 1; i <= n; i++) skip[e[i]] = 1 }
    NR == FNR { a[$1] = $2; next }
    ($1 in a) && !($1 in skip) { d = $2 - a[$1]; if (d > 0) s += d }
    END { printf "%.1f", s * 1000 / hz }' "$1" "$2"
}
qpres() { [ -f "$QUIET_STATE" ] && echo present || echo missing; }
fitact() { systemctl is-active fit-llm.service 2>/dev/null || true; }
qwenact() { systemctl is-active qwen4.service 2>/dev/null || true; }
field() {
  awk -v k="$2" '/^expect-continue-(feat-)?bench / { for (i = 1; i <= NF; i++) { n = split($i, a, "="); if (n == 2 && a[1] == k) { print a[2]; exit } } }' "$1"
}
extras_of() {
  awk '/^expect-continue-(feat-)?bench / { for (i = 1; i <= NF; i++) if ($i ~ /^errors=/) { out = ""; for (j = i + 1; j <= NF; j++) out = out " " $j; sub(/^ /, "", out); print out; exit } }' "$1"
}

case $SC in
  client-get) BIN=$DIR/bin/expect-continue-bench-$TREE; ARGS=(client-get "$SECS" "$CONC" "$THREADS") ;;
  client-post) BIN=$DIR/bin/expect-continue-bench-$TREE; ARGS=(client-post "$SECS" "$CONC" "$THREADS") ;;
  client-post-stream) BIN=$DIR/bin/expect-continue-bench-$TREE; ARGS=(client-post-stream "$SECS" "$CONC" "$THREADS") ;;
  server-expect-buf) BIN=$DIR/bin/expect-continue-bench-$TREE; ARGS=(server-expect-buf "$SECS" "$EXPECT_CONC" "$THREADS") ;;
  expect-buf) BIN=$DIR/bin/expect-continue-feat-bench-$TREE; ARGS=(expect-buf "$SECS" "$EXPECT_CONC" "$THREADS") ;;
  expect-stream) BIN=$DIR/bin/expect-continue-feat-bench-$TREE; ARGS=(expect-stream "$SECS" "$EXPECT_CONC" "$THREADS") ;;
  expect-detached) BIN=$DIR/bin/expect-continue-feat-bench-$TREE; ARGS=(expect-detached "$SECS" "$EXPECT_CONC" "$THREADS") ;;
  expect-reject) BIN=$DIR/bin/expect-continue-feat-bench-$TREE; ARGS=(expect-reject "$REJECT_COUNT" "$REJECT_CONC" "$THREADS") ;;
  *) echo "unknown scenario $SC" >&2; exit 1 ;;
esac

q_before=$(qpres)
fit_before=$(fitact)
qwen_before=$(qwenact)
la=$(cut -d' ' -f1 /proc/loadavg)
all_pid_cpu >"$CQ-before.txt"
s0=$(strata_ticks)
rt0=$(date +%s%N)

loadlog=$O/load-$SC-$TREE-$r.log
ulimit -n 65536 2>/dev/null || true
taskset -c "$CPUS" "$BIN" "${ARGS[@]}" >"$loadlog" 2>&1 &
lpid=$!
wait "$lpid" 2>/dev/null || true
rt1=$(date +%s%N)
s1=$(strata_ticks)
all_pid_cpu >"$CQ-after.txt"

units=$(field "$loadlog" units)
rate=$(field "$loadlog" rate)
cpu=$(field "$loadlog" cpu-us)
errs=$(field "$loadlog" errors)
if [ -z "$units" ] || [ -z "$rate" ] || [ -z "$cpu" ] || [ -z "$errs" ] || [ "$units" = "0" ] || [ "$errs" != "0" ]; then
  echo "[$(date +%T)] row r=$r $TREE $SC: no result (units=$units rate=$rate cpu=$cpu errors=$errs)" >>"$O/row.log"
  tail -3 "$loadlog" >>"$O/row.log" 2>/dev/null || true
  exit 0
fi
extras=$(extras_of "$loadlog")

wall_ms=$(( (rt1 - rt0) / 1000000 ))
other=$(delta_ms "$CQ-before.txt" "$CQ-after.txt" "$lpid $$ $PPID")
other_ms=$(awk -v m="$other" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.1f", m * 1000.0 / w; else print "0.0" }')
strata_ms=$(awk -v d="$((s1 - s0))" -v hz="$HZ" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.1f", d * 1e6 / hz / w; else print "0.0" }')
q_after=$(qpres)
fit_after=$(fitact)
qwen_after=$(qwenact)
contended=no
if [ "$fit_before" = active ] || [ "$fit_after" = active ]; then contended=yes; fi
if { [ "$qwen_before" = active ] || [ "$qwen_after" = active ]; } && awk -v p="$strata_ms" 'BEGIN { exit !(p > 20.0) }'; then contended=yes; fi
if awk -v m="$other_ms" 'BEGIN { exit !(m > 50.0) }'; then contended=yes; fi
lost=no
if [ "$q_before" != present ] || [ "$q_after" != present ] || [ "$fit_before" = active ] || [ "$fit_after" = active ]; then lost=yes; fi
echo "[$(date +%T)] row r=$r $TREE $SC rate=$rate units=$units cpu=$cpu q=$q_before/$q_after fit=$fit_before/$fit_after qwen=$qwen_before/$qwen_after other=$other_ms strata=$strata_ms contended=$contended lost=$lost" >>"$O/row.log"
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
  "$r" "$HOSTN" "$COMMIT" "$TREE" "$SC" "$rate" "$cpu" "0" "$cpu" "$units" "$errs" \
  "$la" "$q_before" "$q_after" "$fit_before" "$fit_after" "$qwen_before" "$qwen_after" \
  "$strata_ms" "$other_ms" "$contended" "$lost" "$extras"
