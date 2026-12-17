#!/usr/bin/env bash
# M15-T54: one row — <out> <round> <tree> <scenario> <port>. Its own short process; prints one
# tab-separated row on stdout and exits 0.
set -uo pipefail
O=$1; r=$2; TREE=$3; SC=$4; PORT=$5
DIR=${DIR:-/root/m15-t54}
SECS=${SECS:-2}
INPROC_ROUNDS=${INPROC_ROUNDS:-800000}
H2LOAD_T=${H2LOAD_T:-8}
H2LOAD_CONNS=${H2LOAD_CONNS:-256}
H2LOAD_PIPE=${H2LOAD_PIPE:-16}
SRV_THREADS=${SRV_THREADS:-4}
CPUS_S=${CPUS_S:-0-3}
CPUS_L=${CPUS_L:-4-11}
CPUS_INPROC=${CPUS_INPROC:-2-9}
HOSTN=$(hostname)
COMMIT=${COMMIT:-unknown}
QUIET_STATE=${QUIET_STATE:-/root/akio-bench/quiet.state}
HZ=$(getconf CLK_TCK 2>/dev/null || echo 100)
CQ="$O/cpu-$r-$TREE-$SC"
spid=""
trap 'rm -f "$CQ-before.txt" "$CQ-after.txt"; [ -n "$spid" ] && kill "$spid" 2>/dev/null || true' EXIT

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
  awk -v k="$2" '/^encode-sendq-bench / { for (i = 1; i <= NF; i++) { n = split($i, a, "="); if (n == 2 && a[1] == k) { print a[2]; exit } } }' "$1"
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

q_before=$(qpres)
fit_before=$(fitact)
qwen_before=$(qwenact)
la=$(cut -d' ' -f1 /proc/loadavg)
rps=""; ns=""; errs=""; cpu_us=""
other_ms="0.0"; strata_ms="0.0"

case $SC in
  inproc-plain-off | inproc-plain-on | inproc-hdr-off | inproc-hdr-on)
    case $SC in
      inproc-plain-off) args=(inproc off "$INPROC_ROUNDS" plain) ;;
      inproc-plain-on) args=(inproc on "$INPROC_ROUNDS" plain) ;;
      inproc-hdr-off) args=(inproc off "$INPROC_ROUNDS" hdr) ;;
      inproc-hdr-on) args=(inproc on "$INPROC_ROUNDS" hdr) ;;
    esac
    log=$O/inproc-$SC-$TREE-$r.log
    all_pid_cpu >"$CQ-before.txt"
    s0=$(strata_ticks)
    rt0=$(date +%s%N)
    taskset -c "$CPUS_INPROC" "$DIR/bin/encode-sendq-bench-$TREE" "${args[@]}" >"$log" 2>&1 &
    hpid=$!
    wait "$hpid" 2>/dev/null || true
    rt1=$(date +%s%N)
    s1=$(strata_ticks)
    all_pid_cpu >"$CQ-after.txt"
    wall_ms=$(( (rt1 - rt0) / 1000000 ))
    other=$(delta_ms "$CQ-before.txt" "$CQ-after.txt" "$hpid $$ $PPID")
    other_ms=$(awk -v m="$other" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.1f", m * 1000.0 / w; else print "0.0" }')
    strata_ms=$(awk -v d="$((s1 - s0))" -v hz="$HZ" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.1f", d * 1e6 / hz / w; else print "0.0" }')
    rps=$(field "$log" rate)
    ns=$(field "$log" ns)
    cpu_us=$(field "$log" cpu-us)
    errs=$(field "$log" errors)
    ;;
  *)
    case $SC in
      epoll-ka-off) eng=epoll; tog=off; path=/plaintext; pipe=1 ;;
      epoll-ka-on) eng=epoll; tog=on; path=/plaintext; pipe=1 ;;
      epoll-pipe-off) eng=epoll; tog=off; path=/plaintext; pipe="$H2LOAD_PIPE" ;;
      epoll-pipe-on) eng=epoll; tog=on; path=/plaintext; pipe="$H2LOAD_PIPE" ;;
      ws-pipe-off) eng=ws; tog=off; path=/plaintext; pipe="$H2LOAD_PIPE" ;;
      ws-pipe-on) eng=ws; tog=on; path=/plaintext; pipe="$H2LOAD_PIPE" ;;
      uring-pipe-off) eng=uring; tog=off; path=/plaintext; pipe="$H2LOAD_PIPE" ;;
      uring-pipe-on) eng=uring; tog=on; path=/plaintext; pipe="$H2LOAD_PIPE" ;;
      epoll-hdr-off) eng=epoll; tog=off; path=/hdr; pipe="$H2LOAD_PIPE" ;;
      epoll-hdr-on) eng=epoll; tog=on; path=/hdr; pipe="$H2LOAD_PIPE" ;;
      *) echo "unknown scenario $SC" >&2; exit 1 ;;
    esac
    srvlog=$O/server-$SC-$TREE-$r.log
    ulimit -n 65536 2>/dev/null || true
    taskset -c "$CPUS_S" "$DIR/bin/encode-sendq-bench-$TREE" server "127.0.0.1:$PORT" "$SRV_THREADS" "$eng" "$tog" >"$srvlog" 2>&1 &
    spid=$!
    ready=0
    for _ in $(seq 1 40); do
      if ! kill -0 "$spid" 2>/dev/null; then
        break
      fi
      if grep -q "listening on" "$srvlog" 2>/dev/null; then
        ready=1
        break
      fi
      sleep 0.05
    done
    if [ "$ready" != 1 ]; then
      echo "[$(date +%T)] row r=$r $TREE $SC: server not ready" >>"$O/row.log"
      tail -3 "$srvlog" >>"$O/row.log" 2>/dev/null || true
      exit 0
    fi
    url="http://127.0.0.1:$PORT$path"
    taskset -c "$CPUS_L" h2load -D 1 -t 2 --h1 -c 16 "$url" >"$O/warm-$SC-$TREE-$r.log" 2>&1 &
    wait $! 2>/dev/null || true
    all_pid_cpu >"$CQ-before.txt"
    sj0=$(proc_jiffies "$spid")
    s0=$(strata_ticks)
    rt0=$(date +%s%N)
    loadlog=$O/load-$SC-$TREE-$r.log
    if [ "$pipe" -gt 1 ]; then
      taskset -c "$CPUS_L" h2load -D "$SECS" -t "$H2LOAD_T" --h1 -c "$H2LOAD_CONNS" -m "$pipe" "$url" >"$loadlog" 2>&1 &
    else
      taskset -c "$CPUS_L" h2load -D "$SECS" -t "$H2LOAD_T" --h1 -c "$H2LOAD_CONNS" "$url" >"$loadlog" 2>&1 &
    fi
    lpid=$!
    wait "$lpid" 2>/dev/null || true
    rt1=$(date +%s%N)
    sj1=$(proc_jiffies "$spid")
    s1=$(strata_ticks)
    all_pid_cpu >"$CQ-after.txt"
    srv_pid=$spid
    kill "$spid" 2>/dev/null || true
    wait "$spid" 2>/dev/null || true
    spid=""
    wall_ms=$(( (rt1 - rt0) / 1000000 ))
    other=$(delta_ms "$CQ-before.txt" "$CQ-after.txt" "$srv_pid $lpid $$ $PPID")
    other_ms=$(awk -v m="$other" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.1f", m * 1000.0 / w; else print "0.0" }')
    strata_ms=$(awk -v d="$((s1 - s0))" -v hz="$HZ" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.1f", d * 1e6 / hz / w; else print "0.0" }')
    rps=$(h2load_rps "$loadlog")
    total=$(h2load_total "$loadlog")
    errs=$(h2load_errors "$loadlog")
    if [ -z "$rps" ] || [ -z "$total" ]; then
      echo "[$(date +%T)] row r=$r $TREE $SC: no h2load result" >>"$O/row.log"
      exit 0
    fi
    ns=$(awk -v r="$rps" 'BEGIN { if (r > 0) printf "%.1f", 1e9 / r; else print "0.0" }')
    cpu_us=$(awk -v d="$((sj1 - sj0))" -v n="$total" -v hz="$HZ" 'BEGIN { if (n > 0) printf "%.3f", d * (1000000.0 / hz) / n; else print "0.000" }')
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
echo "[$(date +%T)] row r=$r $TREE $SC rps=$rps ns=$ns cpu=$cpu_us wall=$wall_ms q=$q_before/$q_after fit=$fit_before/$fit_after qwen=$qwen_before/$qwen_after other=$other_ms strata=$strata_ms contended=$contended lost=$lost" >>"$O/row.log"
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
  "$r" "$HOSTN" "$COMMIT" "$TREE" "$SC" "$rps" "$ns" "$cpu_us" "$la" \
  "$q_before" "$q_after" "$fit_before" "$fit_after" "$qwen_before" "$qwen_after" \
  "$strata_ms" "$other_ms" "$contended" "$lost"
