#!/usr/bin/env bash
# M15-T48: one row — <out> <round> <file> <codec> <op> <tool>. Its own short process pinned
# to CPUs 2-9; prints one tab-separated row on stdout and exits 0, or prints nothing on
# error so the driver retries.
set -uo pipefail
O=$1; r=$2; FILE=$3; CODEC=$4; OP=$5; TOOL=$6
DIR=${DIR:-/root/t48}
MS=${MS:-350}
WARMUP_MS=${WARMUP_MS:-40}
CPUS=${CPUS:-2-9}
HOSTN=$(hostname)
COMMIT=${COMMIT:-unknown}
QUIET_STATE=${QUIET_STATE:-/root/akio-bench/quiet.state}
HZ=$(getconf CLK_TCK 2>/dev/null || echo 100)
CQ="$O/.tmp-cpu-$r-$FILE-$CODEC-$OP-$TOOL"
LOADLOG="$O/.tmp-load-$r-$FILE-$CODEC-$OP-$TOOL.log"
trap 'rm -f "$CQ-before.txt" "$CQ-after.txt" "$LOADLOG"' EXIT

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
  awk -v k="$2" '{ for (i = 1; i <= NF; i++) { n = split($i, a, "="); if (n == 2 && a[1] == k) { print a[2]; exit } } }' "$1"
}

if [ "$TOOL" = "base" ]; then
  BIN=$DIR/bin/codec-bench-base
  ARG_TOOL=akio
else
  BIN=$DIR/bin/codec-bench-cur
  ARG_TOOL=$TOOL
fi

ROW_WARMUP=$WARMUP_MS
ROW_MS=$MS
if [ "$FILE" = "silesia.tar" ]; then
  ROW_WARMUP=0
  ROW_MS=400
fi

q_before=$(qpres)
fit_before=$(fitact)
qwen_before=$(qwenact)
la=$(cut -d' ' -f1 /proc/loadavg)
all_pid_cpu >"$CQ-before.txt"
s0=$(strata_ticks)
rt0=$(date +%s%N)

BENCH_WARMUP_MS="$ROW_WARMUP" BENCH_MS="$ROW_MS" \
  taskset -c "$CPUS" "$BIN" row "$CODEC" "$OP" "$ARG_TOOL" "$DIR/corpus/$FILE" >"$LOADLOG" 2>&1 &
lpid=$!
wait "$lpid" 2>/dev/null || true
rt1=$(date +%s%N)
s1=$(strata_ticks)
all_pid_cpu >"$CQ-after.txt"

units=$(field "$LOADLOG" units)
rate=$(field "$LOADLOG" rate)
cpu=$(field "$LOADLOG" cpu-us)
rawb=$(field "$LOADLOG" raw-bytes)
compb=$(field "$LOADLOG" comp-bytes)
ratio=$(field "$LOADLOG" ratio)
errs=$(field "$LOADLOG" errors)
if [ -z "$units" ] || [ -z "$rate" ] || [ -z "$cpu" ] || [ -z "$rawb" ] || [ -z "$compb" ] || [ -z "$ratio" ] || [ -z "$errs" ] || [ "$units" = "0" ] || [ "$errs" != "0" ]; then
  echo "[$(date +%T)] row r=$r $FILE $CODEC $OP $TOOL: no result (units=$units rate=$rate cpu=$cpu errors=$errs)" >>"$O/row.log"
  tail -5 "$LOADLOG" >>"$O/row.log" 2>/dev/null || true
  exit 0
fi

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

echo "[$(date +%T)] row r=$r $FILE $CODEC $OP $TOOL rate=$rate cpu_us=$cpu raw=$rawb comp=$compb wall_ms=$wall_ms q=$q_before/$q_after fit=$fit_before/$fit_after qwen=$qwen_before/$qwen_after other=$other_ms strata=$strata_ms contended=$contended lost=$lost" >>"$O/row.log"
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
  "$r" "$HOSTN" "$COMMIT" "$FILE" "$CODEC" "$OP" "$TOOL" \
  "$rate" "$cpu" "$units" "$rawb" "$compb" "$ratio" "$errs" \
  "$la" "$q_before" "$q_after" "$fit_before" "$fit_after" "$qwen_before" "$qwen_after" \
  "$strata_ms" "$other_ms" "$contended" "$lost"
