#!/bin/bash
# M15-T39: a connection's own send-queue bound (ADR-181, akit A234) — same-run A/B, alternating
# rounds: TCP echo (64 B, 256 conns), HTTP/1.1 plaintext keep-alive and pipelined (-c 256, -m 16),
# each on epoll event loops, io_uring and work stealing. base = d9434ee3e^ (the tree the feature
# was written against; not main), feat = d9434ee3e (the feature); the same harness source in both
# trees (bench-server, http-bench, echo-bench; the feature commit touches none of them).
# Server on CPUs 0-3, load on CPUs 4-11, 5 rounds, 9 combinations a round in rotating order.
#
#   quiet.sh run tools/run.sh
set -euo pipefail
trap 'echo "run.sh: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
W=${W:-/root/m15t39}
ROUNDS=${ROUNDS:-5}
SECS=${SECS:-2}
CPUS_S=${CPUS_S:-0-3}
CPUS_L=${CPUS_L:-4-11}
O=$W/run-$(date +%Y%m%d-%H%M%S)
mkdir -p "$O"
cd "$W"
if pgrep -x bench-server > /dev/null || pgrep -x http-bench > /dev/null; then
    echo "run.sh: a bench server is running already" >&2; exit 1
fi
{
    date -Is; uname -a; nproc; uptime; df -h / | tail -1
    ps -eo pcpu,args --sort=-pcpu | head -6
    cat "$W/src/COMMIT" 2>/dev/null || git -C "$W/src" rev-parse HEAD 2>/dev/null || echo unknown
    sha256sum "$W/tb/release/examples/bench-server" "$W/tb/release/examples/http-bench" "$W/tb/release/echo-bench" \
              "$W/tf/release/examples/bench-server" "$W/tf/release/examples/http-bench" "$W/tf/release/echo-bench"
} > "$O/env.txt"
all_pid_cpu() { awk '{split(FILENAME,p,"/"); print p[3], $14+$15}' /proc/[0-9]*/stat 2>/dev/null; }
jiffies() { # pid -> utime+stime
    awk '{print $14+$15}' "/proc/$1/stat" 2>/dev/null || echo 0
}
engine_pids() { for p in /proc/[0-9]*; do c=$(cat "$p/comm" 2>/dev/null) || continue; case $c in strata-host|strata-vision|strata) echo "${p#/proc/}" ;; esac; done; }
engine_jiffies() { local s=0 p; for p in $(engine_pids); do s=$((s + $(jiffies $p))); done; echo "$s"; }
other_ms() { # before after excl_pid1 excl_pid2 -> ms of all other processes
    awk -v ex="$3" -v ex2="$4" 'NR==FNR { a[$1]=$2; next } $1 != ex && $1 != ex2 && ($1 in a) { d=$2-a[$1]; if (d>0) s+=d } END { printf "%.1f", s*10 }' "$1" "$2"
}
echo -e "round\tload\tvariant\tscenario\tbackend\trps\tother_ms_per_s\tengine_ms_per_s\tcontended" > "$O/rows.tsv"
combos=(echo-epoll echo-uring echo-ws plain-epoll plain-uring plain-ws pipe-epoll pipe-uring pipe-ws)
sleep 3
for r in $(seq 1 "$ROUNDS"); do
    # base and feat on every combination each round; the order of the two alternates per round.
    if [ $((r % 2)) = 1 ]; then order="base feat"; else order="feat base"; fi
    for variant in $order; do
        case $variant in base) D=$W/tb/release; E=$W/tb/release/echo-bench;; feat) D=$W/tf/release; E=$W/tf/release/echo-bench;; esac
        for k in 0 1 2 3 4 5 6 7 8; do
            c=${combos[$(( (r - 1 + k) % 9 ))]}
            sc=${c%-*}; be=${c#*-}
            PORT=$(( 7700 + r * 100 + k ))
            [ "$variant" = feat ] && PORT=$(( PORT + 50 ))
            la=$(cut -d' ' -f1 /proc/loadavg)
            envs=()
            case $sc in
                echo)
                    [ "$be" = epoll ] && envs=(AKIO_DEFAULT_SCHEDULING=event-loops)
                    b=$([ "$be" = uring ] && echo uring || echo epoll)
                    env "${envs[@]}" taskset -c "$CPUS_S" "$D/examples/bench-server" tcp "127.0.0.1:$PORT" 4 "$b" echo > "$O/server.txt" 2>&1 &
                    ;;
                *)
                    b=$([ "$be" = ws ] && echo work-stealing || echo "$be")
                    taskset -c "$CPUS_S" "$D/examples/http-bench" "127.0.0.1:$PORT" 4 "$b" > "$O/server.txt" 2>&1 &
                    ;;
            esac
            spid=$!
            sleep 0.7
            case $sc in
                echo) taskset -c "$CPUS_L" "$E" "127.0.0.1:$PORT" 16 64 1 4 tcp > /dev/null 2>&1 &;;
                plain|pipe) taskset -c "$CPUS_L" h2load -D 1 -t 2 -c 16 --h1 "http://127.0.0.1:$PORT/plaintext" > /dev/null 2>&1 &;;
            esac
            wpid=$!; wait "$wpid" 2>/dev/null || true
            all_pid_cpu > "$O/pids.before"; eng0=$(engine_jiffies)
            t0=$(date +%s.%N)
            case $sc in
                echo) taskset -c "$CPUS_L" "$E" "127.0.0.1:$PORT" 256 64 "$SECS" 8 tcp > "$O/load.txt" 2>&1 &;;
                plain) taskset -c "$CPUS_L" h2load -D "$SECS" -t 8 --h1 -c 256 "http://127.0.0.1:$PORT/plaintext" > "$O/load.txt" 2>&1 &;;
                pipe) taskset -c "$CPUS_L" h2load -D "$SECS" -t 8 --h1 -c 256 -m 16 "http://127.0.0.1:$PORT/plaintext" > "$O/load.txt" 2>&1 &;;
            esac
            lpid=$!; wait "$lpid" 2>/dev/null || true
            t1=$(date +%s.%N); eng1=$(engine_jiffies)
            all_pid_cpu > "$O/pids.after"
            kill "$spid" 2>/dev/null || true; wait "$spid" 2>/dev/null || true
            wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f", b-a}')
            rps=$(awk '/req\/s/ && /mode=/ { for (i=1; i<=NF; i++) if ($i=="req/s") { gsub(",","",$(i-1)); print int($(i-1)) } } /^finished in/ { for (i=1; i<=NF; i++) if ($i=="req/s,") { gsub(",","",$(i-1)); print int($(i-1)) } }' "$O/load.txt" | head -1)
            other=$(other_ms "$O/pids.before" "$O/pids.after" "$spid" "$lpid")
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
