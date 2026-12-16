#!/usr/bin/env bash
# The M15-T38 comparison, inside one quiet.sh window: WebSocket echo (wsq-bench ws h1|h2|h3,
# every message echoed by the server) for base = the tree before A236 (c32f75b0e~1), feat =
# the A236 commit, cur = the branch tree, the tree order rotating by round; the like-for-like
# h1 control with wsq-bench-onmsg (an on_message-only client handler, works on all three
# trees, recorded as proto h1m); and the relay of one WebSocket into another (ws-relay-bench
# on cur: paced by hold_reads / on_drain, drops, queue). One process per (proto, tree) per
# round and per relay mode and round, CPUs 2-9. Writes $DIR/$RAW/ws.tsv (tree, proto, round,
# msgs/s, cpu-us/msg, stalled, send-errors), $DIR/$RAW/relay.tsv (mode, round, delivered,
# accepted, dropped, errors, holds, drains, peak MiB, base MiB), the logs, and run.log.
# ONLY=all: echo h1/h2/h3, h1m and relay; ONLY=h1m: only the h1 control.
set -eu
DIR=${DIR:-/root/t38}
RAW=${RAW:-raw}
ONLY=${ONLY:-all}
ROUNDS=${ROUNDS:-7}
SECS=${SECS:-2}
CONNS=${CONNS:-32}
SIZE=${SIZE:-64}
MSG=${MSG:-16384}
SINK_US=${SINK_US:-200}
CPUS=${CPUS:-2-9}
COMMIT=${COMMIT:-unknown}
BASE=${BASE:-c32f75b0e~1}
FEAT=${FEAT:-c32f75b0e}
systemctl stop fit-llm.service >/dev/null 2>&1 || true
mkdir -p "$DIR/$RAW"
printf 'tree\tproto\tround\trate\tcpu\tstalled\terrors\n' >"$DIR/$RAW/ws.tsv"
printf 'mode\tround\tdelivered\taccepted\tdropped\terrors\tholds\tdrains\tpeak\tbase\n' >"$DIR/$RAW/relay.tsv"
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
  echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//'), load $(cut -d' ' -f1-3 /proc/loadavg), commit $COMMIT, pinned to CPUs $CPUS, fit-llm $(systemctl is-active fit-llm.service 2>/dev/null || true), qwen4 $(systemctl is-active qwen4.service 2>/dev/null || true), df $(df -h / | tail -1 | awk '{print $4}') free, ONLY $ONLY"
  echo "# wsq-bench ws <h1|h2|h3> $SECS $CONNS $SIZE epoll 2: echo, 32 connections, 64-byte messages, one in flight, 2 I/O threads; base = the tree before A236 ($BASE), feat = the A236 commit ($FEAT), cur = the branch tree (main + this harness); one process per (proto, tree) per round, the tree order rotating by round; msgs/s, CPU per message and the send errors"
  echo "# wsq-bench-onmsg ws h1 $SECS $CONNS $SIZE epoll 2 (proto h1m): the same h1 echo with an on_message-only client handler, which works on all three trees (before A236 the dial_blocking wrapper forwarded on_message, after it the default on_message_ref calls on_message): the like-for-like h1 control; same settings, one process per (tree) per round"
  echo "# ws-relay-bench (cur only) <mode> <round> $SECS $MSG $SINK_US: one WebSocket's messages forwarded into another; paced = the source's reads held over a 128 KiB destination watermark and resumed when it drains (hold_reads / on_drain, no drops), drops = the same relay dropping each message over the watermark, queue = always queued (sends refused at the engine's watermark); delivered and accepted msgs/s, explicit drops, send errors, holds and drains (the paced mode's mechanism), peak VmRSS in the window and before it"
  echo "# CONTENDED when fit-llm is active, or qwen4 is active and strata over 2% of a core, or another process used over 50 ms a second (other-ms/s)"
} >"$DIR/$RAW/run.log"
for r in $(seq "$ROUNDS"); do
  fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
  qwen=$(systemctl is-active qwen4.service 2>/dev/null || true)
  echo "# round $r start load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit qwen4 $qwen" >>"$DIR/$RAW/run.log"
  s0=$(strata_ticks)
  all_cpu >"$DIR/$RAW/cpu-$r-before.txt"
  t0=$(date +%s%N)
  case $((r % 3)) in
    1) order="base feat cur" ;;
    2) order="feat cur base" ;;
    *) order="cur base feat" ;;
  esac
  if [ "$ONLY" = all ] || [ "$ONLY" = echo ]; then
    for proto in h1 h2 h3; do
      for tree in $order; do
        log=$DIR/$RAW/ws-$tree-$proto-$r.log
        run_one "$log" taskset -c "$CPUS" "$DIR/bin/wsq-bench-$tree" ws "$proto" "$SECS" "$CONNS" "$SIZE" epoll 2
        grep -a '^ws-' "$log" | awk -v t="$tree" -v p="$proto" -v r="$r" '{ print t "\t" p "\t" r "\t" $3 "\t" $5 "\t" $15 "\t" $17 }' >>"$DIR/$RAW/ws.tsv"
        grep -aq "^ws-$proto msgs/s " "$log" || {
          echo "ws $proto tree $tree round $r: no result line" >&2
          exit 1
        }
      done
    done
  fi
  if [ "$ONLY" = all ] || [ "$ONLY" = h1m ]; then
    for tree in $order; do
      log=$DIR/$RAW/h1m-$tree-$r.log
      run_one "$log" taskset -c "$CPUS" "$DIR/bin/wsq-bench-onmsg-$tree" ws h1 "$SECS" "$CONNS" "$SIZE" epoll 2
      grep -a '^ws-' "$log" | awk -v t="$tree" -v p="h1m" -v r="$r" '{ print t "\t" p "\t" r "\t" $3 "\t" $5 "\t" $15 "\t" $17 }' >>"$DIR/$RAW/ws.tsv"
      grep -aq "^ws-h1 msgs/s " "$log" || {
        echo "h1m tree $tree round $r: no result line" >&2
        exit 1
      }
    done
  fi
  if [ "$ONLY" = all ] || [ "$ONLY" = relay ]; then
    for mode in paced drops queue; do
      log=$DIR/$RAW/relay-$mode-$r.log
      run_one "$log" taskset -c "$CPUS" "$DIR/bin/ws-relay-bench-cur" "$mode" "$r" "$SECS" "$MSG" "$SINK_US"
      grep -a '^BENCH relay ' "$log" | awk -v m="$mode" -v r="$r" '{ print m "\t" r "\t" $5 "\t" $6 "\t" $7 "\t" $8 "\t" $9 "\t" $10 "\t" $11 "\t" $12 }' >>"$DIR/$RAW/relay.tsv"
      grep -aq "^BENCH relay $mode $r " "$log" || {
        echo "relay $mode round $r: no result line" >&2
        exit 1
      }
    done
  fi
  t1=$(date +%s%N)
  s1=$(strata_ticks)
  all_cpu >"$DIR/$RAW/cpu-$r-after.txt"
  fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
  qwen=$(systemctl is-active qwen4.service 2>/dev/null || true)
  wall_ms=$(( (t1 - t0) / 1000000 ))
  pct=$(awk -v d="$((s1 - s0))" -v hz="$HZ" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.2f", d * 1000.0 / hz * 100.0 / w; else print "0.00" }')
  other=$(delta_ms "$DIR/$RAW/cpu-$r-before.txt" "$DIR/$RAW/cpu-$r-after.txt" "$$")
  other_per_s=$(awk -v m="$other" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.1f", m * 1000.0 / w; else print "0.0" }')
  mark=""
  if [ "$fit" = active ]; then
    mark=" CONTENDED"
  elif [ "$qwen" = active ] && awk -v p="$pct" 'BEGIN { exit !(p > 2.0) }'; then
    mark=" CONTENDED"
  elif awk -v m="$other_per_s" 'BEGIN { exit !(m > 50.0) }'; then
    mark=" CONTENDED"
  fi
  rm -f "$DIR/$RAW/cpu-$r-before.txt" "$DIR/$RAW/cpu-$r-after.txt"
  echo "# round $r done load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit qwen4 $qwen strata-cpu-pct $pct other-ms/s $other_per_s wall-ms $wall_ms$mark" >>"$DIR/$RAW/run.log"
done
echo "# window done $(date -u +%FT%TZ): load $(cut -d' ' -f1-3 /proc/loadavg)" >>"$DIR/$RAW/run.log"
