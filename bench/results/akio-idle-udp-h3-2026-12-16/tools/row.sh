#!/bin/bash
# M15-T41: one row — <out> <round> <variant> <scenario> <backend> <port>. Its own short process;
# prints one tab-separated row on stdout and exits 0, or refuses (no row) when the load gave no
# rate. quiet.state presence and fit-llm service state are sampled before and after the row.
set -uo pipefail
O=$1; r=$2; variant=$3; sc=$4; be=$5; PORT=$6
W=${W:-/root/m15t41}
SECS=${SECS:-2}
IDLE_MS=${IDLE_MS:-60000}
CPUS_S=${CPUS_S:-0-3}; CPUS_L=${CPUS_L:-4-11}; CPUS_Q=${CPUS_Q:-0-7}
QUIET_STATE=${QUIET_STATE:-/root/akio-bench/quiet.state}
case $variant in
    base) D=$W/tb/release; E=$W/tb/release/echo-bench;;
    feat) D=$W/tf/release; E=$W/tf/release/echo-bench;;
esac
all_pid_cpu() { awk '{split(FILENAME,p,"/"); print p[3], $14+$15}' /proc/[0-9]*/stat 2>/dev/null || true; }
jiffies() { awk '{print $14+$15}' "/proc/$1/stat" 2>/dev/null || echo 0; }
engine_pids() { for p in /proc/[0-9]*; do c=$(cat "$p/comm" 2>/dev/null) || continue; case $c in strata-host|strata-vision|strata) echo "${p#/proc/}" ;; esac; done; }
engine_jiffies() { local s=0 p; for p in $(engine_pids); do s=$((s + $(jiffies $p))); done; echo "$s"; }
other_ms() { awk -v ex="$3" -v ex2="$4" 'NR==FNR { a[$1]=$2; next } $1 != ex && $1 != ex2 && ($1 in a) { d=$2-a[$1]; if (d>0) s+=d } END { printf "%.1f", s*10 }' "$1" "$2" || echo "0.0"; }
qpres() { [ -f "$QUIET_STATE" ] && echo present || echo missing; }
fitact() { systemctl is-active fit-llm.service 2>/dev/null || true; }

q_before=$(qpres); fit_before=$(fitact)
la=$(cut -d' ' -f1 /proc/loadavg)
envs=()
spid=""; lpid=""
case $sc in
    h1ka|h1pi)
        b=$([ "$be" = ws ] && echo work-stealing || echo "$be")
        taskset -c "$CPUS_S" "$D/examples/http-bench" "127.0.0.1:$PORT" 4 "$b" > "$O/server.txt" 2>&1 &
        spid=$!
        ;;
    echo)
        [ "$be" = epoll ] && envs=(AKIO_DEFAULT_SCHEDULING=event-loops)
        if [ "$variant" = feat ]; then envs+=("AKIO_IDLE_MS=$IDLE_MS"); fi
        b=$([ "$be" = uring ] && echo uring || echo epoll)
        env "${envs[@]}" taskset -c "$CPUS_S" "$D/examples/bench-server" tcp "127.0.0.1:$PORT" 4 "$b" echo > "$O/server.txt" 2>&1 &
        spid=$!
        ;;
    udp)
        b=$([ "$be" = uring ] && echo uring || echo epoll)
        taskset -c "$CPUS_S" "$D/examples/bench-server" udp "127.0.0.1:$PORT" 4 "$b" echo > "$O/server.txt" 2>&1 &
        spid=$!
        ;;
esac

if [ "$sc" = h3 ]; then
    all_pid_cpu > "$O/pids.before"; eng0=$(engine_jiffies)
    t0=$(date +%s.%N)
    taskset -c "$CPUS_Q" "$D/examples/quic-bench" h3 "$SECS" 32 > "$O/load.txt" 2>&1 &
    lpid=$!; wait "$lpid" 2>/dev/null || true
    t1=$(date +%s.%N); eng1=$(engine_jiffies)
    all_pid_cpu > "$O/pids.after"
else
    sleep 0.7
    case $sc in
        h1ka|h1pi) taskset -c "$CPUS_L" h2load -D 1 -t 2 -c 16 --h1 "http://127.0.0.1:$PORT/plaintext" > /dev/null 2>&1 &;;
        echo) taskset -c "$CPUS_L" "$E" "127.0.0.1:$PORT" 16 64 1 4 tcp > /dev/null 2>&1 &;;
        udp) taskset -c "$CPUS_L" "$E" "127.0.0.1:$PORT" 16 64 1 4 udp > /dev/null 2>&1 &;;
    esac
    wpid=$!; wait "$wpid" 2>/dev/null || true
    all_pid_cpu > "$O/pids.before"; eng0=$(engine_jiffies)
    t0=$(date +%s.%N)
    case $sc in
        h1ka) taskset -c "$CPUS_L" h2load -D "$SECS" -t 8 --h1 -c 256 "http://127.0.0.1:$PORT/plaintext" > "$O/load.txt" 2>&1 &;;
        h1pi) taskset -c "$CPUS_L" h2load -D "$SECS" -t 8 --h1 -c 256 -m 16 "http://127.0.0.1:$PORT/plaintext" > "$O/load.txt" 2>&1 &;;
        echo) taskset -c "$CPUS_L" "$E" "127.0.0.1:$PORT" 256 64 "$SECS" 8 tcp > "$O/load.txt" 2>&1 &;;
        udp) taskset -c "$CPUS_L" "$E" "127.0.0.1:$PORT" 64 64 "$SECS" 8 udp > "$O/load.txt" 2>&1 &;;
    esac
    lpid=$!; wait "$lpid" 2>/dev/null || true
    t1=$(date +%s.%N); eng1=$(engine_jiffies)
    all_pid_cpu > "$O/pids.after"
    kill "$spid" 2>/dev/null || true; wait "$spid" 2>/dev/null || true
fi
q_after=$(qpres); fit_after=$(fitact)

wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f", b-a}')
# awk exits after its first match: no `| head -1` (a closed pipe + pipefail can kill the pipe).
rps=$(awk '/req\/s/ && /mode=/ { for (i=1; i<=NF; i++) if ($i=="req/s") { gsub(",","",$(i-1)); print int($(i-1)); exit } } /^finished in/ { for (i=1; i<=NF; i++) if ($i=="req/s,") { gsub(",","",$(i-1)); print int($(i-1)); exit } } /^h3: / { for (i=1; i<=NF; i++) if ($i=="req/s") { print int($(i-1)); exit } }' "$O/load.txt" 2>/dev/null || true)
case "$rps" in ''|0) echo "row r=$r $variant $sc/$be: no rps (wall=$wall)" >> "$O/row.log"; exit 0;; esac

other=$(other_ms "$O/pids.before" "$O/pids.after" "${spid:-0}" "$lpid")
other_s=$(awk -v m="$other" -v w="$wall" 'BEGIN{printf "%.1f", m/w}')
eng_s=$(awk -v a="$eng0" -v b="$eng1" -v w="$wall" 'BEGIN{printf "%.1f", (b-a)*10/w}')
contended=no; awk -v m="$other_s" 'BEGIN{exit !(m+0 > 50)}' && contended=yes
lost=no
if [ "$q_before" = present ] && [ "$q_after" = missing ]; then lost=yes; fi
if [ "$fit_before" = active ] || [ "$fit_after" = active ]; then lost=yes; fi
echo "[$(date +%T)] row r=$r $variant $sc/$be rps=$rps wall=$wall lost=$lost" >> "$O/row.log"
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$r" "$la" "$variant" "$sc" "$be" "$rps" "$other_s" "$eng_s" "$contended" \
    "$q_before" "$q_after" "$fit_before" "$fit_after" "$lost"
