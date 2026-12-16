#!/usr/bin/env bash
# M15-T42: one row — <out> <round> <tree> <scenario> <port>. Its own short process; prints one
# tab-separated row on stdout and exits 0, or prints nothing when the run gave no rate, had
# errors or the server did not start (the driver retries it). quiet.state and the fit-llm and
# qwen4 service states are sampled before and after the row; CONTENDED_lost is set when the
# quiet window was not held (quiet.state missing before or after) or fit-llm was active.
set -uo pipefail
O=$1; r=$2; TREE=$3; SC=$4; PORT=$5
DIR=${DIR:-/root/t42}
SECS=${SECS:-2}
H2LOAD_T=${H2LOAD_T:-8}
ABS_CONNS=${ABS_CONNS:-32}
H3_CONC=${H3_CONC:-64}
CPUS_S=${CPUS_S:-0-3}
CPUS_L=${CPUS_L:-4-11}
CPUS_INPROC=${CPUS_INPROC:-2-9}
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
proc_jiffies() {
  awk '{ match($0, /.*\) /); rest = substr($0, RLENGTH + 1); split(rest, f, " "); print f[12] + f[13] }' \
    "/proc/$1/stat" 2>/dev/null || echo 0
}
strata_ticks() {
  awk '{
    if ($0 ~ /^strata/) {
      pid = FILENAME; sub(/^.*\//, "", pid); sub(/\/comm$/, "", pid)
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
h2load_rps() {
  awk '/^finished in/ { for (i = 1; i <= NF; i++) if ($i == "req/s,") { v = $(i - 1); gsub(",", "", v); print v; exit } }' "$1"
}
h2load_total() {
  awk '/^requests:/ { v = $2; gsub(",", "", v); print v; exit }' "$1"
}
h2load_errors() {
  awk '/^requests:/ { for (i = 1; i <= NF; i++) if ($i == "failed," || $i == "errored," || $i == "timeout") s += $(i - 1); print s + 0; exit }' "$1"
}
h3_rps() {
  awk '/^h3:/ { for (i = 1; i <= NF; i++) if ($i == "req/s") { print $(i - 1); exit } }' "$1"
}
h3_errors() {
  awk '/^h3:/ { for (i = 1; i <= NF; i++) if ($i == "errors,") { v = $(i - 1); gsub(/[^0-9]/, "", v); print v; exit } }' "$1"
}
h3_dg_out() {
  awk '/^h3:/ { for (i = 1; i <= NF; i++) if ($i == "out,") { print $(i - 2); exit } }' "$1"
}
h3_dg_in() {
  awk '/^h3:/ { for (i = 1; i <= NF; i++) if ($i == "in)") { print $(i - 1); exit } }' "$1"
}

q_before=$(qpres)
fit_before=$(fitact)
qwen_before=$(qwenact)
la=$(cut -d' ' -f1 /proc/loadavg)
rps=""; errs=""; cpu_us=""; dg_out=""; dg_in=""
other_ms="0.0"; strata_ms="0.0"

case $SC in
  h1-keepalive | h1-pipelined | h2c)
    srvlog=$O/server-$SC-$TREE-$r.log
    taskset -c "$CPUS_S" "$DIR/bin/http-target-server-$TREE" "127.0.0.1:$PORT" 4 epoll >"$srvlog" 2>&1 &
    spid=$!
    sleep 0.7
    if ! kill -0 "$spid" 2>/dev/null; then
      echo "[$(date +%T)] row r=$r $TREE $SC: server did not start" >>"$O/row.log"
      exit 0
    fi
    url="http://127.0.0.1:$PORT/plaintext"
    case $SC in
      h1-keepalive | h1-pipelined)
        taskset -c "$CPUS_L" h2load -D 1 -t 2 --h1 -c 16 "$url" >"$O/warm-$SC-$TREE-$r.log" 2>&1 &
        wait $! 2>/dev/null || true
        ;;
      h2c)
        taskset -c "$CPUS_L" h2load -D 1 -t 2 -c 16 "$url" >"$O/warm-$SC-$TREE-$r.log" 2>&1 &
        wait $! 2>/dev/null || true
        ;;
    esac
    all_pid_cpu >"$CQ-before.txt"
    sj0=$(proc_jiffies "$spid")
    s0=$(strata_ticks)
    rt0=$(date +%s%N)
    loadlog=$O/load-$SC-$TREE-$r.log
    case $SC in
      h1-keepalive) taskset -c "$CPUS_L" h2load -D "$SECS" -t "$H2LOAD_T" --h1 -c 256 "$url" >"$loadlog" 2>&1 & ;;
      h1-pipelined) taskset -c "$CPUS_L" h2load -D "$SECS" -t "$H2LOAD_T" --h1 -c 256 -m 16 "$url" >"$loadlog" 2>&1 & ;;
      h2c) taskset -c "$CPUS_L" h2load -D "$SECS" -t "$H2LOAD_T" -c 64 -m 16 "$url" >"$loadlog" 2>&1 & ;;
    esac
    lpid=$!
    wait "$lpid" 2>/dev/null || true
    rt1=$(date +%s%N)
    sj1=$(proc_jiffies "$spid")
    s1=$(strata_ticks)
    all_pid_cpu >"$CQ-after.txt"
    kill "$spid" 2>/dev/null || true
    wait "$spid" 2>/dev/null || true
    wall_ms=$(( (rt1 - rt0) / 1000000 ))
    other=$(delta_ms "$CQ-before.txt" "$CQ-after.txt" "$spid $lpid $$ $PPID")
    other_ms=$(awk -v m="$other" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.1f", m * 1000.0 / w; else print "0.0" }')
    strata_ms=$(awk -v d="$((s1 - s0))" -v hz="$HZ" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.1f", d * 1e6 / hz / w; else print "0.0" }')
    rps=$(h2load_rps "$loadlog")
    total=$(h2load_total "$loadlog")
    errs=$(h2load_errors "$loadlog")
    if [ -z "$rps" ] || [ -z "$total" ]; then
      echo "[$(date +%T)] row r=$r $TREE $SC: no h2load result" >>"$O/row.log"
      exit 0
    fi
    cpu_us=$(awk -v d="$((sj1 - sj0))" -v n="$total" 'BEGIN { if (n > 0) printf "%.2f", d * 10000.0 / n; else print "0.00" }')
    ;;
  h3 | h1-absolute | h1-origin-control)
    log=$O/$SC-$TREE-$r.log
    all_pid_cpu >"$CQ-before.txt"
    s0=$(strata_ticks)
    rt0=$(date +%s%N)
    case $SC in
      h3) taskset -c "$CPUS_INPROC" "$DIR/bin/quic-bench-$TREE" h3 "$SECS" "$H3_CONC" >"$log" 2>&1 & ;;
      h1-absolute) taskset -c "$CPUS_INPROC" "$DIR/bin/abs-form-bench-$TREE" absolute "$SECS" "$ABS_CONNS" epoll 2 >"$log" 2>&1 & ;;
      h1-origin-control) taskset -c "$CPUS_INPROC" "$DIR/bin/abs-form-bench-$TREE" origin "$SECS" "$ABS_CONNS" epoll 2 >"$log" 2>&1 & ;;
    esac
    hpid=$!
    wait "$hpid" 2>/dev/null || true
    rt1=$(date +%s%N)
    all_pid_cpu >"$CQ-after.txt"
    s1=$(strata_ticks)
    wall_ms=$(( (rt1 - rt0) / 1000000 ))
    other=$(delta_ms "$CQ-before.txt" "$CQ-after.txt" "$hpid $$ $PPID")
    other_ms=$(awk -v m="$other" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.1f", m * 1000.0 / w; else print "0.0" }')
    strata_ms=$(awk -v d="$((s1 - s0))" -v hz="$HZ" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.1f", d * 1e6 / hz / w; else print "0.0" }')
    case $SC in
      h3)
        rps=$(h3_rps "$log")
        dg_out=$(h3_dg_out "$log")
        dg_in=$(h3_dg_in "$log")
        errs=$(h3_errors "$log")
        ;;
      *)
        rps=$(field "$log" rate)
        cpu_us=$(field "$log" cpu-us)
        errs=$(field "$log" errors)
        ;;
    esac
    ;;
esac

q_after=$(qpres)
fit_after=$(fitact)
qwen_after=$(qwenact)

if [ -z "$rps" ] || [ -z "$errs" ]; then
  echo "[$(date +%T)] row r=$r $TREE $SC: no result" >>"$O/row.log"
  exit 0
fi
if [ "$errs" != 0 ] || awk -v r="$rps" 'BEGIN { exit !(r + 0 <= 0) }'; then
  echo "[$(date +%T)] row r=$r $TREE $SC: rps $rps errors $errs (failed run)" >>"$O/row.log"
  exit 0
fi
contended=no
if [ "$fit_before" = active ] || [ "$fit_after" = active ]; then contended=yes; fi
if { [ "$qwen_before" = active ] || [ "$qwen_after" = active ]; } && awk -v p="$strata_ms" 'BEGIN { exit !(p > 20.0) }'; then contended=yes; fi
if awk -v m="$other_ms" 'BEGIN { exit !(m > 50.0) }'; then contended=yes; fi
lost=no
if [ "$q_before" != present ] || [ "$q_after" != present ] || [ "$fit_before" = active ] || [ "$fit_after" = active ]; then lost=yes; fi
echo "[$(date +%T)] row r=$r $TREE $SC rps=$rps wall=$wall_ms q=$q_before/$q_after fit=$fit_before/$fit_after qwen=$qwen_before/$qwen_after other=$other_ms strata=$strata_ms contended=$contended lost=$lost" >>"$O/row.log"
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
  "$r" "$HOSTN" "$COMMIT" "$TREE" "$SC" "$rps" "$cpu_us" "$dg_out" "$dg_in" "$la" \
  "$q_before" "$q_after" "$fit_before" "$fit_after" "$qwen_before" "$qwen_after" \
  "$strata_ms" "$other_ms" "$contended" "$lost"
