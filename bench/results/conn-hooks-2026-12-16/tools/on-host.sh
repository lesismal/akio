#!/usr/bin/env bash
# The M15-T40 comparison, inside one quiet.sh window: the TCP accept rate (churn: connect, one
# 64 B echo, shutdown write, read to the server's close) and HTTP/1.1 short connections
# (GET /plaintext with Connection: close, read to the server's close). Plain (no hooks) runs
# conn-plain-bench on base = the tree before A232 (f1f7aa619), feat = the A232 commit
# (7fc1db893) and cur = the branch tree; hooks (on_accept + on_close: one boxed wrapper per
# connection) and deadline (close_after(60 s) in on_accept: a posted task and a wheel timer per
# connection) run conn-hook-bench on feat and cur. Then the memory per connection of 100,000
# idle connections: plain from conn-plain-bench on base/feat/cur, hooks and deadline (1 h
# deadline) from conn-hook-bench on feat/cur. One process per (scenario, tree) per round, the
# trees alternating order, CPUs 2-9. Writes $DIR/$RAW/rows.tsv (scenario, tree, round, rate,
# cpu-us/conn, accepted, closed, connect-errors), $DIR/$RAW/mem.tsv (tree, mode, round, conns,
# rss-before KiB, rss-after KiB, per-connection bytes), the logs, and run.log.
set -eu
DIR=${DIR:-/root/t40}
RAW=${RAW:-raw}
ONLY=${ONLY:-all}
ROUNDS=${ROUNDS:-7}
MEM_ROUNDS=${MEM_ROUNDS:-3}
SECS=${SECS:-2}
CONNS=${CONNS:-16}
CPUS=${CPUS:-2-9}
MEM_CONNS=${MEM_CONNS:-100000}
SRC_IPS=${SRC_IPS:-256}
COMMIT=${COMMIT:-unknown}
BASE=${BASE:-f1f7aa619}
FEAT=${FEAT:-7fc1db893}
systemctl stop fit-llm.service >/dev/null 2>&1 || true
ulimit -n 1048576 2>/dev/null || true
mkdir -p "$DIR/$RAW"
printf 'scenario\ttree\tround\trate\tcpu\taccepted\tclosed\terrors\n' >"$DIR/$RAW/rows.tsv"
printf 'tree\tmode\tround\tconns\trss_before\trss_after\tper_conn\n' >"$DIR/$RAW/mem.tsv"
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
# field <log> <key>: the value of key=value on the harness's result line.
field() {
  awk -v k="$2" '{ for (i = 1; i <= NF; i++) { n = split($i, a, "="); if (n == 2 && a[1] == k) { print a[2]; exit } } }' "$1"
}
{
  echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//'), load $(cut -d' ' -f1-3 /proc/loadavg), commit $COMMIT, pinned to CPUs $CPUS, fit-llm $(systemctl is-active fit-llm.service 2>/dev/null || true), qwen4 $(systemctl is-active qwen4.service 2>/dev/null || true), df $(df -h / | tail -1 | awk '{print $4}') free, ONLY $ONLY, ulimit -n $(ulimit -n), port range $(sysctl -n net.ipv4.ip_local_port_range 2>/dev/null || echo '?'), tcp_tw_reuse $(sysctl -n net.ipv4.tcp_tw_reuse 2>/dev/null || echo '?'), CONN_SRC_IPS $SRC_IPS"
  echo "# conn-plain-bench churn|http plain $SECS $CONNS epoll 2 (base, feat, cur) and conn-hook-bench churn|http hooks|deadline $SECS $CONNS epoll 2 (feat, cur): an in-process TCP echo server (churn: each client connects, sends 64 B, shuts its send direction and reads the echo to the server's close) or HTTP/1.1 server (http: GET /plaintext -> Hello, World! with Connection: close, read to the server's close) on 2 epoll I/O threads, $CONNS blocking clients over and over; 500 ms warm-up then $SECS s; base = the tree before A232 ($BASE), feat = the A232 commit ($FEAT), cur = the branch tree (main + this harness); rate = connections/s, cpu-us = the whole machine's busy CPU per connection; accepted/closed = the listener's on_accept/on_close calls (0 without hooks); still-open = connections accepted but not closed after the clients stop (waited up to 2 s); connect-errors = client dials that failed (retried)"
  echo "# conn-plain-bench / conn-hook-bench mem-server <mode> / mem-client <addr> $MEM_CONNS: the TCP echo server holds $MEM_CONNS idle connections from mem-client (4 client threads, source addresses from $SRC_IPS loopback addresses, 127.0.0.1 and up; CONN_SRC_IPS=0 would dial unbound), epoll, 2 I/O threads; deadline = close_after(1 h) per connection; VmRSS of the server before and after, per connection; tree/mode list: base plain, feat/cur plain, hooks, deadline; $MEM_ROUNDS rounds"
  echo "# CONTENDED when fit-llm is active, or qwen4 is active and strata over 2% of a core, or another process used over 50 ms a second (other-ms/s)"
} >"$DIR/$RAW/run.log"
if [ "$ONLY" = all ] || [ "$ONLY" = timed ]; then
  for r in $(seq "$ROUNDS"); do
    fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
    qwen=$(systemctl is-active qwen4.service 2>/dev/null || true)
    echo "# timed round $r start load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit qwen4 $qwen" >>"$DIR/$RAW/run.log"
    s0=$(strata_ticks)
    all_cpu >"$DIR/$RAW/cpu-$r-before.txt"
    t0=$(date +%s%N)
    for j in 0 1 2 3 4 5; do
      s=$(printf '%s\n' churn-plain churn-hooks churn-deadline http-plain http-hooks http-deadline |
        sed -n "$(((j + r - 1) % 6 + 1))p")
      kind=${s%-*}
      mode=${s#*-}
      if [ "$mode" = plain ]; then
        trees=(base feat cur)
        k=$(((r - 1) % 3))
      else
        trees=(feat cur)
        k=$(((r - 1) % 2))
      fi
      m=${#trees[@]}
      for i in 0 1 2; do
        [ "$i" -lt "$m" ] || break
        tree=${trees[$(((i + k) % m))]}
        if [ "$mode" = plain ]; then
          bin=$DIR/bin/conn-plain-bench-$tree
        else
          bin=$DIR/bin/conn-hook-bench-$tree
        fi
        log=$DIR/$RAW/$s-$tree-$r.log
        run_one "$log" taskset -c "$CPUS" "$bin" "$kind" "$mode" "$SECS" "$CONNS" epoll 2
        grep -aq "^$kind mode=$mode " "$log" || {
          echo "$s tree $tree round $r: no result line" >&2
          exit 1
        }
        rate=$(field "$log" rate)
        cpu=$(field "$log" cpu-us)
        acc=$(field "$log" accepted)
        closed=$(field "$log" closed)
        still=$(field "$log" still-open)
        err=$(field "$log" connect-errors)
        if [ "$acc" != "$closed" ] || [ "$still" != 0 ]; then
          echo "$s tree $tree round $r: on_accept $acc, on_close $closed, still-open $still (on_close must be once per connection)" >&2
          exit 1
        fi
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$s" "$tree" "$r" "$rate" "$cpu" "$acc" "$closed" "$err" >>"$DIR/$RAW/rows.tsv"
      done
    done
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
    echo "# timed round $r done load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit qwen4 $qwen strata-cpu-pct $pct other-ms/s $other_per_s wall-ms $wall_ms$mark" >>"$DIR/$RAW/run.log"
  done
fi
if [ "$ONLY" = all ] || [ "$ONLY" = mem ]; then
  if [ "$(ulimit -n)" -lt $((MEM_CONNS + 1000)) ]; then
    echo "ulimit -n $(ulimit -n) is below $MEM_CONNS connections + 1000" >&2
    exit 1
  fi
  for m in $(seq "$MEM_ROUNDS"); do
    fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
    qwen=$(systemctl is-active qwen4.service 2>/dev/null || true)
    echo "# mem round $m start load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit qwen4 $qwen" >>"$DIR/$RAW/run.log"
    ms0=$(strata_ticks)
    all_cpu >"$DIR/$RAW/cpum-$m-before.txt"
    mt0=$(date +%s%N)
    for j in 0 1 2 3 4 5 6; do
      c=$(printf '%s\n' base:plain feat:plain feat:hooks feat:deadline cur:plain cur:hooks cur:deadline |
        sed -n "$(((j + m - 1) % 7 + 1))p")
      tree=${c%:*}
      mode=${c#*:}
      if [ "$mode" = plain ]; then
        bin=$DIR/bin/conn-plain-bench-$tree
      else
        bin=$DIR/bin/conn-hook-bench-$tree
      fi
      log=$DIR/$RAW/mem-server-$tree-$mode-$m.log
      clog=$DIR/$RAW/mem-client-$tree-$mode-$m.log
      taskset -c "$CPUS" "$bin" mem-server "$mode" >"$log" 2>&1 &
      spid=$!
      ready=0
      for _ in $(seq 1 100); do
        grep -aq '^READY ' "$log" && { ready=1; break; }
        sleep 0.1
      done
      if [ "$ready" != 1 ]; then
        echo "mem $tree $mode round $m: mem-server did not start" >&2
        kill "$spid" 2>/dev/null || true
        exit 1
      fi
      addr=$(awk '/^READY / { print $2; exit }' "$log")
      fd0=$(ls "/proc/$spid/fd" | wc -l | tr -d ' ')
      rss0=$(awk '/^VmRSS:/ { print $2; exit }' "/proc/$spid/status")
      CONN_SRC_IPS=$SRC_IPS taskset -c "$CPUS" "$bin" mem-client "$addr" "$MEM_CONNS" >"$clog" 2>&1 &
      cpid=$!
      connected=0
      for _ in $(seq 1 1800); do
        grep -aq '^CONNECTED ' "$clog" && { connected=1; break; }
        sleep 0.1
      done
      if [ "$connected" != 1 ]; then
        echo "mem $tree $mode round $m: mem-client did not dial $MEM_CONNS connections" >&2
        kill "$cpid" "$spid" 2>/dev/null || true
        exit 1
      fi
      fds=$fd0
      for _ in $(seq 1 3000); do
        fds=$(ls "/proc/$spid/fd" | wc -l | tr -d ' ')
        [ "$fds" -ge $((fd0 + MEM_CONNS)) ] && break
        sleep 0.1
      done
      if [ "$fds" -lt $((fd0 + MEM_CONNS)) ]; then
        echo "mem $tree $mode round $m: mem-server accepted $((fds - fd0)) of $MEM_CONNS" >&2
        kill "$cpid" "$spid" 2>/dev/null || true
        exit 1
      fi
      sleep 2
      rss1=$(awk '/^VmRSS:/ { print $2; exit }' "/proc/$spid/status")
      fds1=$(ls "/proc/$spid/fd" | wc -l | tr -d ' ')
      kill "$cpid" "$spid" 2>/dev/null || true
      wait "$cpid" 2>/dev/null || true
      wait "$spid" 2>/dev/null || true
      per=$(( (rss1 - rss0) * 1024 / MEM_CONNS ))
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$tree" "$mode" "$m" "$MEM_CONNS" "$rss0" "$rss1" "$per" >>"$DIR/$RAW/mem.tsv"
      echo "# mem $tree $mode round $m accepted $((fds1 - fd0)) $MEM_CONNS rss-before $rss0 KiB rss-after $rss1 KiB per-conn $per B" >>"$DIR/$RAW/run.log"
      sleep 1
    done
    mt1=$(date +%s%N)
    ms1=$(strata_ticks)
    all_cpu >"$DIR/$RAW/cpum-$m-after.txt"
    fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
    qwen=$(systemctl is-active qwen4.service 2>/dev/null || true)
    mwall_ms=$(( (mt1 - mt0) / 1000000 ))
    mpct=$(awk -v d="$((ms1 - ms0))" -v hz="$HZ" -v w="$mwall_ms" 'BEGIN { if (w > 0) printf "%.2f", d * 1000.0 / hz * 100.0 / w; else print "0.00" }')
    mother=$(delta_ms "$DIR/$RAW/cpum-$m-before.txt" "$DIR/$RAW/cpum-$m-after.txt" "$$")
    mother_per_s=$(awk -v x="$mother" -v w="$mwall_ms" 'BEGIN { if (w > 0) printf "%.1f", x * 1000.0 / w; else print "0.0" }')
    mark=""
    if [ "$fit" = active ]; then
      mark=" CONTENDED"
    elif [ "$qwen" = active ] && awk -v p="$mpct" 'BEGIN { exit !(p > 2.0) }'; then
      mark=" CONTENDED"
    elif awk -v x="$mother_per_s" 'BEGIN { exit !(x > 50.0) }'; then
      mark=" CONTENDED"
    fi
    rm -f "$DIR/$RAW/cpum-$m-before.txt" "$DIR/$RAW/cpum-$m-after.txt"
    echo "# mem round $m done load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit qwen4 $qwen strata-cpu-pct $mpct other-ms/s $mother_per_s wall-ms $mwall_ms$mark" >>"$DIR/$RAW/run.log"
  done
fi
echo "# window done $(date -u +%FT%TZ): load $(cut -d' ' -f1-3 /proc/loadavg)" >>"$DIR/$RAW/run.log"
