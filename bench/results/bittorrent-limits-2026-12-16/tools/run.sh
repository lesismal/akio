#!/bin/bash
# M15-T29: BitTorrent peer filter, connection and dial bounds, disk queue, limits in place:
# same-run A/B of bt-bench with them off and on, under quiet.sh.
#
#   quiet.sh run tools/run.sh          # ROUNDS=7, ARGS="256 3 tcp plain"
#
# The bench is the same binary in every row; the environment switches the client features on:
#   base    nothing
#   filter  BT_BENCH_FILTER=1           an accept-all PeerFilter (called per connection or dial)
#   bounds  BT_BENCH_BOUNDS=1           max_conns=2, max_half_open=1, max_peers_per_torrent=2
#   inplace BT_BENCH_INPLACE=1          Client::set_limits / set_filter every 10 ms while transferring
#   all     all three
#
# Contention: "other" is every other process's CPU (/proc/<pid>/stat, utime+stime; the benchmark's
# pid excluded). The driver's own short-lived commands do not appear in it (they are not present
# in both snapshots); its long-lived shell does. "engine" is the qwen/strata processes' own CPU.
# A row is contended when "other" is over 50 ms a second.
set -euo pipefail
trap 'echo "run.sh: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
W=${W:-/root/m15t29}
ROUNDS=${ROUNDS:-7}
ARGS=${ARGS:-"256 3 tcp plain"}
BIN=${BIN:-$W/t/release/examples/bt-bench}
O=$W/run-$(date +%Y%m%d-%H%M%S)
mkdir -p "$O"
cd "$W"
if pgrep -x bt-bench > /dev/null; then
    echo "run.sh: a bt-bench is running already; not starting over it" >&2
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
    sha256sum "$BIN"
} > "$O/env.txt"

# "Other" is every other process's CPU (/proc/<pid>/stat, utime+stime), the benchmark's own pid
# excluded: the same rule as the T27 harness. (A machine-wide /proc/stat busy figure was tried
# first: its per-CPU jiffy rounding leaves the difference of two 2.5 s sums off by up to ~160 ms,
# less than the benchmark's own CPU, so it cannot resolve 50 ms a second.)
all_pid_cpu() { awk '{split(FILENAME,p,"/"); print p[3], $14+$15}' /proc/[0-9]*/stat 2>/dev/null; }
delta_ms() { awk -v ex="$3" 'NR==FNR { a[$1]=$2; next } $1 != ex && ($1 in a) { d=$2-a[$1]; if (d>0) s+=d } END { printf "%.1f", s*10 }' "$1" "$2"; }
engine_pids() {
    for p in /proc/[0-9]*; do
        c=$(cat "$p/comm" 2>/dev/null) || continue
        case $c in strata-host|strata-vision|strata) echo "${p#/proc/}" ;; esac
    done
}
engine_jiffies() { # sum of the engine pids' utime+stime
    local s=0 p
    for p in $(engine_pids); do
        s=$((s + $(awk '{print $14+$15}' "/proc/$p/stat" 2>/dev/null || echo 0)))
    done
    echo "$s"
}

echo -e "round\tload\tvariant\tlimits\tmedian_mibs\trounds_mibs\tinplace_changes\tfilter_calls\tother_ms_per_s\tengine_ms_per_s\tcontended" > "$O/rows.tsv"
variants=(base filter bounds inplace all)
for r in $(seq 1 "$ROUNDS"); do
    for k in 0 1 2 3 4; do
        v=${variants[$(( (r - 1 + k) % 5 ))]}
        envs=()
        case $v in
        filter) envs=(BT_BENCH_FILTER=1) ;;
        bounds) envs=(BT_BENCH_BOUNDS=1) ;;
        inplace) envs=(BT_BENCH_INPLACE=1) ;;
        all) envs=(BT_BENCH_FILTER=1 BT_BENCH_BOUNDS=1 BT_BENCH_INPLACE=1) ;;
        esac
        la=$(cut -d' ' -f1 /proc/loadavg)
        all_pid_cpu > "$O/pids.before"
        eng0=$(engine_jiffies)
        t0=$(date +%s.%N)
        env "${envs[@]}" "$BIN" $ARGS > "$O/line.txt" 2>&1 &
        bpid=$!
        wait "$bpid"
        t1=$(date +%s.%N)
        eng1=$(engine_jiffies)
        all_pid_cpu > "$O/pids.after" 
        line=$(cat "$O/line.txt")
        echo "[$r/$v] $line" >> "$O/raw.log"
        wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f", b-a}')
        median=$(sed -n 's/^median \([0-9.]*\) MiB\/s.*/\1/p' <<<"$line")
        rounds=$(sed -n 's/^round [0-9]*: \([0-9.]*\) MiB\/s.*/\1/p' <<<"$line" | paste -sd, -)
        limits=$(sed -n 's/^limits \(max_conns=.*\)$/\1/p' <<<"$line" | head -1)
        changes=$(sed -n 's/.*in-place changes \([0-9]*\).*/\1/p' <<<"$line" | awk '{s+=$1} END{print s+0}')
        calls=$(sed -n 's/.*filter calls \([0-9]*\)).*/\1/p' <<<"$line" | awk '{s+=$1} END{print s+0}')
        other=$(delta_ms "$O/pids.before" "$O/pids.after" "$bpid")
        other_s=$(awk -v m="$other" -v w="$wall" 'BEGIN{printf "%.1f", m/w}')
        eng_s=$(awk -v a="$eng0" -v b="$eng1" -v w="$wall" 'BEGIN{printf "%.1f", (b-a)*10/w}')
        contended=no
        awk -v m="$other_s" 'BEGIN{exit !(m+0 > 50)}' && contended=yes
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$r" "$la" "$v" "$limits" "$median" "$rounds" "$changes" "$calls" "$other_s" "$eng_s" "$contended" \
            | tee -a "$O/rows.tsv"
    done
done
echo done > "$O/done"
echo "rows in $O/rows.tsv" >&2
