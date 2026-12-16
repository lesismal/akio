#!/usr/bin/env bash
# The M15-T42 comparison, inside one quiet.sh window: HTTP/1.1 keep-alive and pipelined
# plaintext (origin form: one byte test per target, 16 bytes more per Request), h2c and HTTP/3
# requests (one byte test on :path), and the absolute-form HTTP/1.1 request (the rare path A200
# splits and allocates), on base = the tree before A200 (fdd95418c), feat = the A200 commit
# (59800be97) and cur = the branch tree. One run per (scenario, tree) per round, the scenario
# and tree orders rotating by round, CPUs pinned. Writes $DIR/$RAW/rows.tsv (round, host,
# commit, tree, scenario, rps, cpu_us, dg_out, dg_in, load1, fit_llm, qwen4, strata_ms_s,
# other_ms_s, contended), the load/server/harness logs and run.log.
set -eu
DIR=${DIR:-/root/t42}
RAW=${RAW:-raw}
ROUNDS=${ROUNDS:-7}
SECS=${SECS:-2}
CPUS_S=${CPUS_S:-0-3}
CPUS_L=${CPUS_L:-4-11}
CPUS_INPROC=${CPUS_INPROC:-2-9}
ABS_CONNS=${ABS_CONNS:-32}
H3_CONC=${H3_CONC:-64}
H2LOAD_T=${H2LOAD_T:-8}
PORT_BASE=${PORT_BASE:-18000}
COMMIT=${COMMIT:-unknown}
BASE=${BASE:-fdd95418c}
FEAT=${FEAT:-59800be97}
systemctl stop fit-llm.service >/dev/null 2>&1 || true
mkdir -p "$DIR/$RAW"
HOST=$(hostname)
HZ=$(getconf CLK_TCK 2>/dev/null || echo 100)
PSEQ=0
printf 'round\thost\tcommit\ttree\tscenario\trps\tcpu_us\tdg_out\tdg_in\tload1\tfit_llm\tqwen4\tstrata_ms_s\tother_ms_s\tcontended\n' >"$DIR/$RAW/rows.tsv"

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
fit_state() { systemctl is-active fit-llm.service 2>/dev/null || true; }
qwen_state() { systemctl is-active qwen4.service 2>/dev/null || true; }
svc_pair() {
  if [ "$1" = active ] || [ "$2" = active ]; then echo active; else echo "${2:-${1:-unknown}}"; fi
}
field() {
  awk -v k="$2" '{ for (i = 1; i <= NF; i++) { n = split($i, a, "="); if (n == 2 && a[1] == k) { print a[2]; exit } } }' "$1"
}
h2load_rps() {
  awk '/^finished in/ { for (i = 1; i <= NF; i++) if ($i == "req/s,") { v = $(i - 1); gsub(",", "", v); print v } }' "$1" | tail -1
}
h2load_total() {
  awk '/^requests:/ { v = $2; gsub(",", "", v); print v }' "$1" | tail -1
}
h2load_errors() {
  awk '/^requests:/ { for (i = 1; i <= NF; i++) if ($i == "failed," || $i == "errored," || $i == "timeout") s += $(i - 1) } END { print s + 0 }' "$1" | tail -1
}
h3_rps() {
  awk '/^h3:/ { for (i = 1; i <= NF; i++) if ($i == "req/s") print $(i - 1) }' "$1" | tail -1
}
h3_errors() {
  awk '/^h3:/ { for (i = 1; i <= NF; i++) if ($i == "errors,") { v = $(i - 1); gsub(/[^0-9]/, "", v); print v } }' "$1" | tail -1
}
h3_dg_out() {
  awk '/^h3:/ { for (i = 1; i <= NF; i++) if ($i == "out,") print $(i - 2) }' "$1" | tail -1
}
h3_dg_in() {
  awk '/^h3:/ { for (i = 1; i <= NF; i++) if ($i == "in)") print $(i - 1) }' "$1" | tail -1
}
# Sets FIT, QWEN, STRATA_MS_S, OTHER_MS_S, CONTENDED from the before/after snapshots and the
# service states. CONTENDED is the fixed rule: fit-llm active, or qwen4 active and strata over
# 2% of a core (20 ms/s), or another process over 50 ms/s.
calc_hygiene() { # before after excludes wall_ms s0 s1 fit0 fit1 q0 q1
  local before=$1 after=$2 excl=$3 wall=$4 s0=$5 s1=$6 fit0=$7 fit1=$8 q0=$9 q1=${10}
  local other other_s
  other=$(delta_ms "$before" "$after" "$excl")
  other_s=$(awk -v m="$other" -v w="$wall" 'BEGIN { if (w > 0) printf "%.1f", m * 1000.0 / w; else print "0.0" }')
  STRATA_MS_S=$(awk -v d="$((s1 - s0))" -v hz="$HZ" -v w="$wall" 'BEGIN { if (w > 0) printf "%.1f", d * 1e6 / hz / w; else print "0.0" }')
  OTHER_MS_S=$other_s
  FIT=$(svc_pair "$fit0" "$fit1")
  QWEN=$(svc_pair "$q0" "$q1")
  CONTENDED=no
  if [ "$FIT" = active ]; then
    CONTENDED=yes
  elif [ "$QWEN" = active ] && awk -v p="$STRATA_MS_S" 'BEGIN { exit !(p > 20.0) }'; then
    CONTENDED=yes
  elif awk -v m="$OTHER_MS_S" 'BEGIN { exit !(m > 50.0) }'; then
    CONTENDED=yes
  fi
}

# h1-keepalive / h1-pipelined / h2c: http-target-server on CPUs 0-3, h2load on CPUs 4-11.
run_h2load() { # scenario tree round
  local sc=$1 tree=$2 r=$3
  PSEQ=$((PSEQ + 1))
  local port=$((PORT_BASE + PSEQ))
  local srvlog=$DIR/$RAW/server-$sc-$tree-$r.log
  taskset -c "$CPUS_S" "$DIR/bin/http-target-server-$tree" "127.0.0.1:$port" 4 epoll >"$srvlog" 2>&1 &
  local spid=$!
  sleep 0.7
  if ! kill -0 "$spid" 2>/dev/null; then
    echo "$sc tree $tree round $r: server did not start" >&2
    tail -5 "$srvlog" >&2
    exit 1
  fi
  local url="http://127.0.0.1:$port/plaintext"
  case $sc in
    h1-keepalive|h1-pipelined)
      taskset -c "$CPUS_L" h2load -D 1 -t 2 --h1 -c 16 "$url" >"$DIR/$RAW/warm-$sc-$tree-$r.log" 2>&1 || true ;;
    h2c)
      taskset -c "$CPUS_L" h2load -D 1 -t 2 -c 16 "$url" >"$DIR/$RAW/warm-$sc-$tree-$r.log" 2>&1 || true ;;
  esac
  all_pid_cpu >"$DIR/$RAW/cpu-$r-$tree-$sc-before.txt"
  local sj0 s0 fit0 qwen0 load1
  sj0=$(proc_jiffies "$spid")
  s0=$(strata_ticks)
  fit0=$(fit_state)
  qwen0=$(qwen_state)
  load1=$(cut -d' ' -f1 /proc/loadavg)
  local rt0
  rt0=$(date +%s%N)
  local loadlog=$DIR/$RAW/load-$sc-$tree-$r.log
  case $sc in
    h1-keepalive) taskset -c "$CPUS_L" h2load -D "$SECS" -t "$H2LOAD_T" --h1 -c 256 "$url" >"$loadlog" 2>&1 & ;;
    h1-pipelined) taskset -c "$CPUS_L" h2load -D "$SECS" -t "$H2LOAD_T" --h1 -c 256 -m 16 "$url" >"$loadlog" 2>&1 & ;;
    h2c) taskset -c "$CPUS_L" h2load -D "$SECS" -t "$H2LOAD_T" -c 64 -m 16 "$url" >"$loadlog" 2>&1 & ;;
  esac
  local lpid=$!
  wait "$lpid" 2>/dev/null || true
  local rt1 sj1 s1 fit1 qwen1
  rt1=$(date +%s%N)
  sj1=$(proc_jiffies "$spid")
  s1=$(strata_ticks)
  all_pid_cpu >"$DIR/$RAW/cpu-$r-$tree-$sc-after.txt"
  fit1=$(fit_state)
  qwen1=$(qwen_state)
  kill "$spid" 2>/dev/null || true
  wait "$spid" 2>/dev/null || true
  local rps total errs
  rps=$(h2load_rps "$loadlog")
  total=$(h2load_total "$loadlog")
  errs=$(h2load_errors "$loadlog")
  if [ -z "$rps" ] || [ -z "$total" ]; then
    echo "$sc tree $tree round $r: no h2load result" >&2
    tail -5 "$loadlog" >&2
    exit 1
  fi
  if [ "$errs" != 0 ] || awk -v r="$rps" 'BEGIN { exit !(r + 0 <= 0) }'; then
    echo "$sc tree $tree round $r: h2load rps $rps errors $errs (failed run)" >&2
    exit 1
  fi
  local cpu_us
  cpu_us=$(awk -v d="$((sj1 - sj0))" -v n="$total" 'BEGIN { if (n > 0) printf "%.2f", d * 10000.0 / n; else print "0.00" }')
  local wall_ms=$(( (rt1 - rt0) / 1000000 ))
  calc_hygiene "$DIR/$RAW/cpu-$r-$tree-$sc-before.txt" "$DIR/$RAW/cpu-$r-$tree-$sc-after.txt" "$spid $lpid $$" \
    "$wall_ms" "$s0" "$s1" "$fit0" "$fit1" "$qwen0" "$qwen1"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t\t\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$r" "$HOST" "$COMMIT" "$tree" "$sc" "$rps" "$cpu_us" "$load1" "$FIT" "$QWEN" "$STRATA_MS_S" "$OTHER_MS_S" "$CONTENDED" >>"$DIR/$RAW/rows.tsv"
  rm -f "$DIR/$RAW/cpu-$r-$tree-$sc-before.txt" "$DIR/$RAW/cpu-$r-$tree-$sc-after.txt"
  echo "# $sc $tree round $r rps $rps server-cpu-us $cpu_us other-ms/s $OTHER_MS_S strata-ms/s $STRATA_MS_S $CONTENDED" >>"$DIR/$RAW/run.log"
}

# h3 / h1-absolute / h1-origin-control: one process with both ends, on CPUs 2-9.
run_inproc() { # scenario tree round
  local sc=$1 tree=$2 r=$3
  local log=$DIR/$RAW/$sc-$tree-$r.log
  all_pid_cpu >"$DIR/$RAW/cpu-$r-$tree-$sc-before.txt"
  local s0 fit0 qwen0 load1
  s0=$(strata_ticks)
  fit0=$(fit_state)
  qwen0=$(qwen_state)
  load1=$(cut -d' ' -f1 /proc/loadavg)
  local rt0
  rt0=$(date +%s%N)
  case $sc in
    h3) taskset -c "$CPUS_INPROC" "$DIR/bin/quic-bench-$tree" h3 "$SECS" "$H3_CONC" >"$log" 2>&1 & ;;
    h1-absolute) taskset -c "$CPUS_INPROC" "$DIR/bin/abs-form-bench-$tree" absolute "$SECS" "$ABS_CONNS" epoll 2 >"$log" 2>&1 & ;;
    h1-origin-control) taskset -c "$CPUS_INPROC" "$DIR/bin/abs-form-bench-$tree" origin "$SECS" "$ABS_CONNS" epoll 2 >"$log" 2>&1 & ;;
  esac
  local hpid=$!
  wait "$hpid" 2>/dev/null || true
  local rt1
  rt1=$(date +%s%N)
  all_pid_cpu >"$DIR/$RAW/cpu-$r-$tree-$sc-after.txt"
  local s1 fit1 qwen1
  s1=$(strata_ticks)
  fit1=$(fit_state)
  qwen1=$(qwen_state)
  local wall_ms=$(( (rt1 - rt0) / 1000000 ))
  calc_hygiene "$DIR/$RAW/cpu-$r-$tree-$sc-before.txt" "$DIR/$RAW/cpu-$r-$tree-$sc-after.txt" "$hpid $$" \
    "$wall_ms" "$s0" "$s1" "$fit0" "$fit1" "$qwen0" "$qwen1"
  local rps cpu_us dg_out dg_in errs
  case $sc in
    h3)
      rps=$(h3_rps "$log")
      dg_out=$(h3_dg_out "$log")
      dg_in=$(h3_dg_in "$log")
      errs=$(h3_errors "$log")
      cpu_us=""
      ;;
    *)
      rps=$(field "$log" rate)
      cpu_us=$(field "$log" cpu-us)
      dg_out=""
      dg_in=""
      errs=$(field "$log" errors)
      ;;
  esac
  if [ -z "$rps" ] || [ -z "$errs" ]; then
    echo "$sc tree $tree round $r: no result line" >&2
    tail -5 "$log" >&2
    exit 1
  fi
  if [ "$errs" != 0 ] || awk -v r="$rps" 'BEGIN { exit !(r + 0 <= 0) }'; then
    echo "$sc tree $tree round $r: rps $rps errors $errs (failed run)" >&2
    exit 1
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$r" "$HOST" "$COMMIT" "$tree" "$sc" "$rps" "$cpu_us" "$dg_out" "$dg_in" "$load1" "$FIT" "$QWEN" "$STRATA_MS_S" "$OTHER_MS_S" "$CONTENDED" >>"$DIR/$RAW/rows.tsv"
  rm -f "$DIR/$RAW/cpu-$r-$tree-$sc-before.txt" "$DIR/$RAW/cpu-$r-$tree-$sc-after.txt"
  echo "# $sc $tree round $r rps $rps cpu-us $cpu_us dg-out $dg_out dg-in $dg_in other-ms/s $OTHER_MS_S strata-ms/s $STRATA_MS_S $CONTENDED" >>"$DIR/$RAW/run.log"
}

{
  echo "# window $(date -u +%FT%TZ): $HOST, $(uname -sr), $(nproc) CPUs, $(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//'), load $(cut -d' ' -f1-3 /proc/loadavg), commit $COMMIT, base $BASE, feat $FEAT, fit-llm $(systemctl is-active fit-llm.service 2>/dev/null || true), qwen4 $(systemctl is-active qwen4.service 2>/dev/null || true), df $(df -h / | tail -1 | awk '{print $4}') free, h2load $(h2load --version 2>&1 | head -1)"
  echo "# http-target-server (base/feat/cur, epoll, 4 I/O threads, CPUs $CPUS_S) + h2load (CPUs $CPUS_L, $H2LOAD_T threads): h1-keepalive = h2load -D $SECS -t $H2LOAD_T --h1 -c 256; h1-pipelined = h2load -D $SECS -t $H2LOAD_T --h1 -c 256 -m 16; h2c = h2load -D $SECS -t $H2LOAD_T -c 64 -m 16 (prior knowledge); 1 s warm-up then the timed load, a fresh server per row; GET /plaintext; cpu_us = server CPU per request from /proc/<server pid>/stat over the timed load divided by h2load's total requests"
  echo "# quic-bench h3 $SECS $H3_CONC (base/feat/cur, CPU $CPUS_INPROC): HTTP/3 GET / requests, 64 in flight on one connection, server and client in one process; rps and datagrams per request as it prints them; no cpu_us"
  echo "# abs-form-bench (base/feat/cur, CPU $CPUS_INPROC): origin / absolute $SECS $ABS_CONNS epoll 2; in-process fallback server + blocking clients, one request at a time per connection; absolute = GET http://a.example/plaintext HTTP/1.1 with Host: a.example; cpu_us = process CPU (both ends) per request from /proc/self/stat in the timed window"
  echo "# one run per (scenario, tree) per round, scenario order and tree order rotating by round, $ROUNDS rounds"
  echo "# CONTENDED when fit-llm is active, or qwen4 is active and the strata processes used over 2% of a core (20 ms/s), or another process used over 50 ms/s (other-ms/s: every process alive across the row except the benchmark/load processes and the harness shell, so it includes the strata processes as in T40; strata-ms/s is the strata processes alone)"
} >"$DIR/$RAW/run.log"
scenarios=(h1-keepalive h1-pipelined h2c h3 h1-absolute h1-origin-control)
for r in $(seq "$ROUNDS"); do
  echo "# round $r start load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $(systemctl is-active fit-llm.service 2>/dev/null || true) qwen4 $(systemctl is-active qwen4.service 2>/dev/null || true)" >>"$DIR/$RAW/run.log"
  for j in 0 1 2 3 4 5; do
    sc=${scenarios[$(((j + r - 1) % 6))]}
    for k in 0 1 2; do
      case $(((k + r - 1) % 3)) in
        0) tree=base ;;
        1) tree=feat ;;
        *) tree=cur ;;
      esac
      case $sc in
        h1-keepalive | h1-pipelined | h2c) run_h2load "$sc" "$tree" "$r" ;;
        *) run_inproc "$sc" "$tree" "$r" ;;
      esac
    done
  done
  echo "# round $r done load $(cut -d' ' -f1-3 /proc/loadavg)" >>"$DIR/$RAW/run.log"
done
echo "# window done $(date -u +%FT%TZ): load $(cut -d' ' -f1-3 /proc/loadavg)" >>"$DIR/$RAW/run.log"
