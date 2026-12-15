#!/bin/bash
# M15-T27: TURN relay: the server threads' CPU per relayed datagram with no hook, on_relay,
# on_event and both, same-run, alternating rounds under quiet.sh.
#
#   quiet.sh run tools/run.sh          # ROUNDS=7, ARGS="8 4 1" (pairs secs threads)
#
# The benchmark's own sender and receiver threads (4 per pair) are the load of the machine while
# a run is in it, so the load average is not a contention signal here; each row records the CPU
# of every other process on the host over the run instead (other_ms_per_s, from /proc/<pid>/stat,
# the benchmark's own pid excluded) and marks the row contended when that is over 50 ms a second.
set -euo pipefail
trap 'echo "run.sh: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
W=${W:-/root/m15t27}
ROUNDS=${ROUNDS:-7}
ARGS=${ARGS:-"8 4 1"}
BIN=${BIN:-$W/t/release/examples/turn-relay-bench}
O=$W/run-$(date +%Y%m%d-%H%M%S)
mkdir -p "$O"
cd "$W"

if pgrep -x turn-relay-benc > /dev/null; then
    echo "run.sh: a turn relay bench is running already; not starting over it" >&2
    exit 1
fi
{
    date -Is
    uname -a
    nproc
    uptime
    df -h / | tail -1
    ps -eo pcpu,args --sort=-pcpu | head -6
    git -C "$W/src" rev-parse HEAD 2>/dev/null || cat "$W/src/COMMIT" 2>/dev/null || echo unknown
    cargo --version 2>/dev/null || true
} > "$O/env.txt"

# Every process's own CPU: `<pid> <jiffies>`.
all_pid_cpu() { awk '{split(FILENAME,p,"/"); print p[3], $14+$15}' /proc/[0-9]*/stat 2>/dev/null; }
# Jiffies a set of pids used between two snapshots, excluding one pid (the benchmark).
delta_ms() { # before after exclude_pid
    awk -v ex="$3" 'NR==FNR { a[$1]=$2; next } $1 != ex && ($1 in a) { d=$2-a[$1]; if (d>0) s+=d } END { printf "%.1f", s*10 }' "$1" "$2"
}
# Jiffies the strata engine used between two snapshots (its host/vision processes).
engine_ms() { # before after
    awk 'NR==FNR { a[$1]=$2; next } $1 in a { d=$2-a[$1]; if (d>0) s+=d } END { printf "%.1f", s*10 }' "$1" "$2"
}
engine_pids() {
    for p in /proc/[0-9]*; do
        c=$(cat "$p/comm" 2>/dev/null) || continue
        case $c in strata-host|strata-vision|strata) echo "${p#/proc/}" ;; esac
    done
}

echo -e "round\tload\tvariant\tpairs\tthreads\ttotal_per_s\tsrv_us_per_dgram\thook_bytes\thook_events\tsrv_ms_per_s\tother_ms_per_s\tengine_ms_per_s\tcontended" > "$O/rows.tsv"
variants=(none relay event both)
for r in $(seq 1 "$ROUNDS"); do
    for k in 0 1 2 3; do
        v=${variants[$(( (r - 1 + k) % 4 ))]}
        la=$(cut -d' ' -f1 /proc/loadavg)
        all_pid_cpu > "$O/pids.before"
        engine_pids > "$O/engine.pids"
        t0=$(date +%s.%N)
        TURN_BENCH_HOOK="$v" "$BIN" $ARGS > "$O/line.txt" 2>&1 &
        bpid=$!
        wait "$bpid"
        t1=$(date +%s.%N)
        all_pid_cpu > "$O/pids.after"
        line=$(cat "$O/line.txt")
        echo "[$r/$v] $line" >> "$O/raw.log"
        wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f", b-a}')
        total=$(sed -n 's/.* total=\([0-9.]*\)\/s.*/\1/p' <<<"$line")
        srv=$(sed -n 's/.* srv-cpu-us\/dgram=\([0-9.]*\).*/\1/p' <<<"$line")
        hb=$(sed -n 's/.* hook-bytes=\([0-9]*\).*/\1/p' <<<"$line")
        he=$(sed -n 's/.* hook-events=\([0-9]*\).*/\1/p' <<<"$line")
        other=$(delta_ms "$O/pids.before" "$O/pids.after" "$bpid")
        eng=0
        if [ -s "$O/engine.pids" ]; then
            eng=$(awk -v pids="$(tr '\n' ' ' < "$O/engine.pids")" 'NR==FNR { a[$1]=$2; next } $1 in a && (index(" " pids " ", " " $1 " ") > 0) { d=$2-a[$1]; if (d>0) s+=d } END { printf "%.1f", s*10 }' "$O/pids.before" "$O/pids.after")
        fi
        other_s=$(awk -v m="$other" -v w="$wall" 'BEGIN{printf "%.1f", m/w}')
        eng_s=$(awk -v m="$eng" -v w="$wall" 'BEGIN{printf "%.1f", m/w}')
        srv_s=$(awk -v us="$srv" -v tot="$total" 'BEGIN{printf "%.2f", us*tot/1000}')
        contended=no
        awk -v m="$other_s" 'BEGIN{exit !(m+0 > 50)}' && contended=yes
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$r" "$la" "$v" "${ARGS%% *}" "$(awk '{print $3}' <<<"$ARGS")" "$total" "$srv" "$hb" "$he" "$srv_s" "$other_s" "$eng_s" "$contended" \
            | tee -a "$O/rows.tsv"
    done
done
echo done > "$O/done"
echo "rows in $O/rows.tsv" >&2
