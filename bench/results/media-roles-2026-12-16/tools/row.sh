#!/usr/bin/env bash
# M15-T44: one row — <out> <round> <tree> <scenario> <port>. Its own short process; prints one
# tab-separated row on stdout and exits 0, or prints nothing when the run failed (the driver
# retries). quiet.state and the fit-llm and qwen4 service states are sampled before and after;
# CONTENDED_lost is set when the quiet window was not held.
set -uo pipefail
O=$1; r=$2; TREE=$3; SC=$4; PORT=$5
DIR=${DIR:-/root/t44}
SECS=${SECS:-2}
CPUS_S=${CPUS_S:-0-3}
CPUS_L=${CPUS_L:-4-11}
CPUS_INPROC=${CPUS_INPROC:-2-9}
PLAYERS=${PLAYERS:-100}
RATE_FANOUT=${RATE_FANOUT:-2000}
RATE_PUSH=${RATE_PUSH:-0}
RATE_SRT=${RATE_SRT:-0}
HLS_THREADS=${HLS_THREADS:-2}
RTSP_THREADS=${RTSP_THREADS:-2}
START_WORKERS=${START_WORKERS:-4}
WHEP_THREADS=${WHEP_THREADS:-4}
WHEP_DELAY_MS=${WHEP_DELAY_MS:-1500}
RATE_RTMPS=${RATE_RTMPS:-0}
MP4_RUNS=${MP4_RUNS:-200000}
SERVER_WAIT=${SERVER_WAIT:-0.5}
HOSTN=$(hostname)
COMMIT=${COMMIT:-unknown}
QUIET_STATE=${QUIET_STATE:-/root/akio-bench/quiet.state}
HZ=$(getconf CLK_TCK 2>/dev/null || echo 100)
CQ="$O/cpu-$r-$TREE-$SC"
trap 'rm -f "$CQ-before.txt" "$CQ-after.txt"' EXIT
STATS=$((PORT + 1))
MP4_FILE=${MP4_FILE:-}
if [ -z "$MP4_FILE" ]; then
  if [ -f "$DIR/mp4/large.mp4" ]; then
    MP4_FILE=$DIR/mp4/large.mp4
  else
    MP4_FILE=$DIR/src-cur/crates/akio-media/testdata/mp4/h264_aac.mp4
  fi
fi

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
svc_pair() {
  if [ "$1" = active ] || [ "$2" = active ]; then echo active; else echo "${2:-${1:-unknown}}"; fi
}
field() {
  awk -v k="$2" '{ for (i = 1; i <= NF; i++) { n = split($i, a, "="); if (n == 2 && a[1] == k) { print a[2]; exit } } }' "$1"
}
extras_of() {
  awk '/^media-roles-/ { for (i = 1; i <= NF; i++) if ($i ~ /^errors=/) { out = ""; for (j = i + 1; j <= NF; j++) out = out " " $j; sub(/^ /, "", out); print out; exit } }' "$1"
}

q_before=$(qpres)
fit_before=$(fitact)
qwen_before=$(qwenact)
la=$(cut -d' ' -f1 /proc/loadavg)
all_pid_cpu >"$CQ-before.txt"
s0=$(strata_ticks)
rt0=$(date +%s%N)

SRV_BIN=""; SRV_ARGS=(); LOAD_BIN=""; LOAD_PRE=(); LOAD_POST=(); NEED_PID=1; CPU_FIELD=server
case $SC in
  rtmp-fanout)
    SRV_BIN=$DIR/bin/media-roles-server-$TREE; SRV_ARGS=(rtmp "$PORT")
    LOAD_BIN=$DIR/bin/media-roles-bench-$TREE; LOAD_PRE=(rtmp-fanout "$PORT" "$PLAYERS" "$SECS"); LOAD_POST=("$RATE_FANOUT")
    ;;
  rtmp-push)
    SRV_BIN=$DIR/bin/media-roles-server-$TREE; SRV_ARGS=(rtmp "$PORT" "$STATS")
    LOAD_BIN=$DIR/bin/media-roles-bench-$TREE; LOAD_PRE=(rtmp-push "$PORT" "$STATS" "$SECS"); LOAD_POST=("$RATE_PUSH")
    CPU_FIELD=load
    ;;
  srt-push)
    SRV_BIN=$DIR/bin/media-roles-server-$TREE; SRV_ARGS=(srt "$PORT" "$STATS")
    LOAD_BIN=$DIR/bin/media-roles-bench-$TREE; LOAD_PRE=(srt-push "$PORT" "$STATS" "$SECS"); LOAD_POST=("$RATE_SRT")
    CPU_FIELD=load
    ;;
  hls-root)
    SRV_BIN=$DIR/bin/media-roles-server-$TREE; SRV_ARGS=(hls "$PORT")
    LOAD_BIN=$DIR/bin/media-roles-bench-$TREE; LOAD_PRE=(hls "$PORT" "$SECS"); LOAD_POST=("" ts "$HLS_THREADS")
    ;;
  hls-prefix)
    SRV_BIN=$DIR/bin/media-roles-feat-server-$TREE; SRV_ARGS=(hls "$PORT")
    LOAD_BIN=$DIR/bin/media-roles-bench-$TREE; LOAD_PRE=(hls "$PORT" "$SECS"); LOAD_POST=(/hls ts,fmp4 "$HLS_THREADS")
    ;;
  rtsp-request)
    SRV_BIN=$DIR/bin/media-roles-server-$TREE; SRV_ARGS=(rtsp "$PORT" "$STATS")
    LOAD_BIN=$DIR/bin/media-roles-bench-$TREE; LOAD_PRE=(rtsp "$PORT" "$SECS"); LOAD_POST=("$RTSP_THREADS")
    ;;
  rtsp-hook)
    SRV_BIN=$DIR/bin/media-roles-feat-server-$TREE; SRV_ARGS=(rtsp-hook "$PORT" "$STATS")
    LOAD_BIN=$DIR/bin/media-roles-bench-$TREE; LOAD_PRE=(rtsp "$PORT" "$SECS"); LOAD_POST=("$RTSP_THREADS")
    ;;
  rtmp-start)
    SRV_BIN=$DIR/bin/media-roles-server-$TREE; SRV_ARGS=(rtmp "$PORT")
    LOAD_BIN=$DIR/bin/media-roles-bench-$TREE; LOAD_PRE=(rtmp-start "$PORT" "$SECS"); LOAD_POST=("$START_WORKERS")
    ;;
  whep-offer)
    SRV_BIN=$DIR/bin/media-roles-server-$TREE; SRV_ARGS=(whep "$PORT")
    LOAD_BIN=$DIR/bin/media-roles-bench-$TREE; LOAD_PRE=(whep "$PORT" "$SECS"); LOAD_POST=("$WHEP_THREADS")
    ;;
  whep-wait)
    SRV_BIN=$DIR/bin/media-roles-feat-server-$TREE; SRV_ARGS=(whep-wait "$PORT" "$WHEP_DELAY_MS")
    LOAD_BIN=$DIR/bin/media-roles-bench-$TREE; LOAD_PRE=(whep "$PORT" "$SECS"); LOAD_POST=("$WHEP_THREADS")
    ;;
  rtmps-push)
    NEED_PID=0; CPU_FIELD=load
    LOAD_BIN=$DIR/bin/media-roles-feat-bench-$TREE; LOAD_PRE=(rtmps-push "$SECS" "$RATE_RTMPS")
    ;;
  mp4-probe)
    NEED_PID=0; CPU_FIELD=load
    LOAD_BIN=$DIR/bin/media-roles-feat-bench-$TREE; LOAD_PRE=(mp4-probe "$MP4_FILE" "$MP4_RUNS")
    ;;
  *) echo "unknown scenario $SC" >&2; exit 1 ;;
esac

spid=0
if [ -n "$SRV_BIN" ]; then
  taskset -c "$CPUS_S" "$SRV_BIN" "${SRV_ARGS[@]}" >"$O/server-$SC-$TREE-$r.log" 2>&1 &
  spid=$!
  sleep "$SERVER_WAIT"
  if ! kill -0 "$spid" 2>/dev/null; then
    echo "[$(date +%T)] row r=$r $TREE $SC: server did not start" >>"$O/row.log"
    exit 0
  fi
fi

loadlog=$O/load-$SC-$TREE-$r.log
cpus_load=$CPUS_L
if [ "$NEED_PID" = 0 ]; then cpus_load=$CPUS_INPROC; fi
if [ "$NEED_PID" = 1 ]; then
  taskset -c "$cpus_load" "$LOAD_BIN" "${LOAD_PRE[@]}" "$spid" "${LOAD_POST[@]}" >"$loadlog" 2>&1 &
else
  taskset -c "$cpus_load" "$LOAD_BIN" "${LOAD_PRE[@]}" >"$loadlog" 2>&1 &
fi
lpid=$!
wait "$lpid" 2>/dev/null || true
rt1=$(date +%s%N)
s1=$(strata_ticks)
all_pid_cpu >"$CQ-after.txt"
if [ "$spid" != 0 ]; then
  kill "$spid" 2>/dev/null || true
  wait "$spid" 2>/dev/null || true
fi

units=$(field "$loadlog" units)
rate=$(field "$loadlog" rate)
srv_cpu=$(field "$loadlog" server-cpu-us)
load_cpu=$(field "$loadlog" load-cpu-us)
errs=$(field "$loadlog" errors)
if [ -z "$units" ] || [ -z "$rate" ] || [ -z "$errs" ] || [ "$units" = "0" ] || [ "$errs" != "0" ]; then
  echo "[$(date +%T)] row r=$r $TREE $SC: no result (units=$units rate=$rate errors=$errs)" >>"$O/row.log"
  tail -3 "$loadlog" >>"$O/row.log" 2>/dev/null || true
  exit 0
fi
srv_cpu=${srv_cpu:-0}
load_cpu=${load_cpu:-0}
if [ "$CPU_FIELD" = server ]; then cpu_us=$srv_cpu; else cpu_us=$load_cpu; fi
extras=$(extras_of "$loadlog")

wall_ms=$(( (rt1 - rt0) / 1000000 ))
other=$(delta_ms "$CQ-before.txt" "$CQ-after.txt" "$spid $lpid $$ $PPID")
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
echo "[$(date +%T)] row r=$r $TREE $SC rate=$rate units=$units cpu=$cpu_us q=$q_before/$q_after fit=$fit_before/$fit_after qwen=$qwen_before/$qwen_after other=$other_ms strata=$strata_ms contended=$contended lost=$lost" >>"$O/row.log"
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
  "$r" "$HOSTN" "$COMMIT" "$TREE" "$SC" "$rate" "$cpu_us" "$srv_cpu" "$load_cpu" "$units" "$errs" \
  "$la" "$q_before" "$q_after" "$fit_before" "$fit_after" "$qwen_before" "$qwen_after" \
  "$strata_ms" "$other_ms" "$contended" "$lost" "$extras"
