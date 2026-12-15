#!/bin/bash
# M15-T27: same-run A/B of the trial that removes the second allocation lookup per relayed
# datagram (`pass` looked the client's allocation up again) against the base binary.
#
#   quiet.sh run tools/ab.sh           # ROUNDS=7, ARGS="8 4 1", B1/B2 the two binaries
#
# Both binaries are the same tree, one with the trial patch; rows alternate their order per round.
set -euo pipefail
trap 'echo "ab.sh: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
W=${W:-/root/m15t27}
ROUNDS=${ROUNDS:-7}
ARGS=${ARGS:-"8 4 1"}
B1=${B1:-$W/bin/base}
B2=${B2:-$W/bin/trial}
O=$W/ab-$(date +%Y%m%d-%H%M%S)
mkdir -p "$O"
cd "$W"
if pgrep -x turn-relay-benc > /dev/null; then
    echo "ab.sh: a turn relay bench is running already; not starting over it" >&2
    exit 1
fi
{
    date -Is
    uname -a
    nproc
    uptime
    df -h / | tail -1
    git -C "$W/src" rev-parse HEAD 2>/dev/null || cat "$W/src/COMMIT" 2>/dev/null || echo unknown
    sha256sum "$B1" "$B2"
} > "$O/env.txt"
all_pid_cpu() { awk '{split(FILENAME,p,"/"); print p[3], $14+$15}' /proc/[0-9]*/stat 2>/dev/null; }
delta_ms() { awk -v ex="$3" 'NR==FNR { a[$1]=$2; next } $1 != ex && ($1 in a) { d=$2-a[$1]; if (d>0) s+=d } END { printf "%.1f", s*10 }' "$1" "$2"; }
echo -e "round\tload\thook\tbinary\ttotal_per_s\tsrv_us_per_dgram\tsrv_ms_per_s\tother_ms_per_s\tcontended" > "$O/rows.tsv"
for r in $(seq 1 "$ROUNDS"); do
    for h in none both; do
        if [ $((r % 2)) = 1 ]; then order="base trial"; else order="trial base"; fi
        for b in $order; do
            if [ "$b" = base ]; then bin=$B1; else bin=$B2; fi
            la=$(cut -d' ' -f1 /proc/loadavg)
            all_pid_cpu > "$O/pids.before"
            t0=$(date +%s.%N)
            TURN_BENCH_HOOK="$h" "$bin" $ARGS > "$O/line.txt" 2>&1 &
            bpid=$!
            wait "$bpid"
            t1=$(date +%s.%N)
            all_pid_cpu > "$O/pids.after"
            line=$(cat "$O/line.txt")
            echo "[$r/$h/$b] $line" >> "$O/raw.log"
            wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f", b-a}')
            total=$(sed -n 's/.* total=\([0-9.]*\)\/s.*/\1/p' <<<"$line")
            srv=$(sed -n 's/.* srv-cpu-us\/dgram=\([0-9.]*\).*/\1/p' <<<"$line")
            other=$(delta_ms "$O/pids.before" "$O/pids.after" "$bpid")
            other_s=$(awk -v m="$other" -v w="$wall" 'BEGIN{printf "%.1f", m/w}')
            srv_s=$(awk -v us="$srv" -v tot="$total" 'BEGIN{printf "%.2f", us*tot/1000}')
            contended=no
            awk -v m="$other_s" 'BEGIN{exit !(m+0 > 50)}' && contended=yes
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
                "$r" "$la" "$h" "$b" "$total" "$srv" "$srv_s" "$other_s" "$contended" \
                | tee -a "$O/rows.tsv"
        done
    done
done
echo done > "$O/done"
echo "rows in $O/rows.tsv" >&2
