#!/bin/bash
# M15-T41: idle timeout per connection, UDP listener removal, HTTP/3 GOAWAY (ADR-155, akit A78/A22)
# — same-run A/B, alternating rounds: base = 5a9580286^ (the tree the batch was written against;
# not main), feat = 9a8c13f94 (the three commits: idle timeout, UDP listeners added/removed/
# drained, H3 GOAWAY; already on main). Same harness source in both except one added switch in
# feat's bench-server.rs (AKIO_IDLE_MS -> Config::idle_timeout; the field does not exist in base).
# Combinations: HTTP/1.1 plaintext keep-alive and pipelined (h2load --h1), TCP echo with the idle
# timeout armed in feat (epoll, io_uring, work stealing), 64 B per-peer UDP echo (epoll, io_uring),
# HTTP/3 requests (quic-bench h3). Server CPUs 0-3, load 4-11, 4 rounds.
#
#   quiet.sh run tools/run.sh
set -euo pipefail
trap 'echo "run.sh: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
W=${W:-/root/m15t41}
ROUNDS=${ROUNDS:-4}
START_ROUND=${START_ROUND:-1}
SECS=${SECS:-2}
CPUS_S=${CPUS_S:-0-3}
CPUS_L=${CPUS_L:-4-11}
CPUS_Q=${CPUS_Q:-0-7}
IDLE_MS=${IDLE_MS:-60000}
O=$W/run-$(date +%Y%m%d-%H%M%S)
mkdir -p "$O"
cd "$W"
if pgrep -x bench-server > /dev/null || pgrep -x http-bench > /dev/null; then
    echo "run.sh: a bench server is running already" >&2; exit 1
fi
{
    date -Is; uname -a; nproc; uptime; df -h / | tail -1
    ps -eo pcpu,args --sort=-pcpu | head -6
    cat "$W/src/COMMIT" 2>/dev/null || echo unknown
    sha256sum "$W/tb/release/examples/bench-server" "$W/tb/release/examples/http-bench" "$W/tb/release/echo-bench" \
              "$W/tb/release/examples/quic-bench" "$W/tf/release/examples/bench-server" \
              "$W/tf/release/examples/http-bench" "$W/tf/release/echo-bench" "$W/tf/release/examples/quic-bench"
} > "$O/env.txt"
all_pid_cpu() { awk '{split(FILENAME,p,"/"); print p[3], $14+$15}' /proc/[0-9]*/stat 2>/dev/null; }
jiffies() { awk '{print $14+$15}' "/proc/$1/stat" 2>/dev/null || echo 0; }
engine_pids() { for p in /proc/[0-9]*; do c=$(cat "$p/comm" 2>/dev/null) || continue; case $c in strata-host|strata-vision|strata) echo "${p#/proc/}" ;; esac; done; }
engine_jiffies() { local s=0 p; for p in $(engine_pids); do s=$((s + $(jiffies $p))); done; echo "$s"; }
other_ms() { awk -v ex="$3" -v ex2="$4" 'NR==FNR { a[$1]=$2; next } $1 != ex && $1 != ex2 && ($1 in a) { d=$2-a[$1]; if (d>0) s+=d } END { printf "%.1f", s*10 }' "$1" "$2"; }
echo -e "round\tload\tvariant\tscenario\tbackend\trps\tother_ms_per_s\tengine_ms_per_s\tcontended" > "$O/rows.tsv"
combos=(h1ka-epoll h1ka-uring h1pi-epoll h1pi-uring echo-epoll echo-uring echo-ws udp-epoll udp-uring h3)
sleep 3
for r in $(seq "$START_ROUND" $(( START_ROUND + ROUNDS - 1 ))); do
    if [ $((r % 2)) = 1 ]; then order="base feat"; else order="feat base"; fi
    for variant in $order; do
        case $variant in base) D=$W/tb/release; E=$W/tb/release/echo-bench;; feat) D=$W/tf/release; E=$W/tf/release/echo-bench;; esac
        for k in 0 1 2 3 4 5 6 7 8 9; do
            c=${combos[$(( (r - 1 + k) % 10 ))]}
            sc=${c%-*}; be=${c#*-}
            PORT=$(( 8300 + r * 100 + k ))
            [ "$variant" = feat ] && PORT=$(( PORT + 50 ))
            la=$(cut -d' ' -f1 /proc/loadavg)
            envs=()
            case $sc in
                h1ka|h1pi)
                    b=$([ "$be" = ws ] && echo work-stealing || echo "$be")
                    taskset -c "$CPUS_S" "$D/examples/http-bench" "127.0.0.1:$PORT" 4 "$b" > "$O/server.txt" 2>&1 &
                    ;;
                echo)
                    [ "$be" = epoll ] && envs=(AKIO_DEFAULT_SCHEDULING=event-loops)
                    if [ "$variant" = feat ] && [ "$sc" = echo ]; then envs+=("AKIO_IDLE_MS=$IDLE_MS"); fi
                    b=$([ "$be" = uring ] && echo uring || echo epoll)
                    env "${envs[@]}" taskset -c "$CPUS_S" "$D/examples/bench-server" tcp "127.0.0.1:$PORT" 4 "$b" echo > "$O/server.txt" 2>&1 &
                    ;;
                udp)
                    b=$([ "$be" = uring ] && echo uring || echo epoll)
                    taskset -c "$CPUS_S" "$D/examples/bench-server" udp "127.0.0.1:$PORT" 4 "$b" echo > "$O/server.txt" 2>&1 &
                    ;;
            esac
            if [ "$sc" = h3 ]; then
                spid=""; lpid=""
                all_pid_cpu > "$O/pids.before"; eng0=$(engine_jiffies)
                t0=$(date +%s.%N)
                taskset -c "$CPUS_Q" "$D/examples/quic-bench" h3 "$SECS" 32 > "$O/load.txt" 2>&1 &
                lpid=$!; wait "$lpid" 2>/dev/null || true
                t1=$(date +%s.%N); eng1=$(engine_jiffies)
                all_pid_cpu > "$O/pids.after"
            else
                spid=$!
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
            wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f", b-a}')
            # No `| head -1`: with `set -o pipefail` a head that closes the pipe early can
            # make awk die of SIGPIPE and the assignment fail, ending the whole driver; awk
            # itself exits after its first match.
            rps=$(awk '/req\/s/ && /mode=/ { for (i=1; i<=NF; i++) if ($i=="req/s") { gsub(",","",$(i-1)); print int($(i-1)); exit } } /^finished in/ { for (i=1; i<=NF; i++) if ($i=="req/s,") { gsub(",","",$(i-1)); print int($(i-1)); exit } } /^h3: / { for (i=1; i<=NF; i++) if ($i=="req/s") { print int($(i-1)); exit } }' "$O/load.txt")
            other=$(other_ms "$O/pids.before" "$O/pids.after" "${spid:-0}" "$lpid")
            other_s=$(awk -v m="$other" -v w="$wall" 'BEGIN{printf "%.1f", m/w}')
            eng_s=$(awk -v a="$eng0" -v b="$eng1" -v w="$wall" 'BEGIN{printf "%.1f", (b-a)*10/w}')
            contended=no; awk -v m="$other_s" 'BEGIN{exit !(m+0 > 50)}' && contended=yes
            echo "[$r/$variant/$sc/$be] rps=$rps wall=$wall" >> "$O/raw.log"
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$r" "$la" "$variant" "$sc" "$be" "$rps" "$other_s" "$eng_s" "$contended" | tee -a "$O/rows.tsv"
        done
    done
done
echo done > "$O/done"
echo "rows in $O/rows.tsv" >&2
