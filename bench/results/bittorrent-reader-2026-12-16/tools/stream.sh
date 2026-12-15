#!/bin/bash
# M15-T33 part (b): streaming one torrent's file through Reader at a paced seeder: the time to
# the first byte and to each range (the reader's ranges in order), against the same torrent
# downloaded whole with no reader (wait_complete); alternating rounds, CPUs 2-9, quiet.sh.
#
#   quiet.sh run tools/stream.sh      # ROUNDS=7 MIB=32 RANGE_KIB=4096 RATE_KIB=16384
set -euo pipefail
trap 'echo "stream.sh: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
W=${W:-/root/m15t33}
ROUNDS=${ROUNDS:-7}
CPUS=${CPUS:-2-9}
MIB=${MIB:-32}
RANGE_KIB=${RANGE_KIB:-4096}
RATE_KIB=${RATE_KIB:-16384}
BIN=${BIN:-$W/t/release/examples/bt-reader-bench}
O=$W/stream-$(date +%Y%m%d-%H%M%S)
mkdir -p "$O"
cd "$W"
if pgrep -x 'bt-reader-bench' > /dev/null || pgrep -f 'examples/bt-reader-bench' > /dev/null; then echo "stream.sh: a bt-reader-bench is running already" >&2; exit 1; fi
{
    date -Is; uname -a; nproc; uptime; df -h / | tail -1
    ps -eo pcpu,args --sort=-pcpu | head -6
    git -C "$W/src" rev-parse HEAD 2>/dev/null || echo unknown
    sha256sum "$BIN"
} > "$O/env.txt"
all_pid_cpu() { awk '{split(FILENAME,p,"/"); print p[3], $14+$15}' /proc/[0-9]*/stat 2>/dev/null; }
delta_ms() { awk -v ex="$3" 'NR==FNR { a[$1]=$2; next } $1 != ex && ($1 in a) { d=$2-a[$1]; if (d>0) s+=d } END { printf "%.1f", s*10 }' "$1" "$2"; }
engine_pids() { for p in /proc/[0-9]*; do c=$(cat "$p/comm" 2>/dev/null) || continue; case $c in strata-host|strata-vision|strata) echo "${p#/proc/}" ;; esac; done; }
engine_jiffies() { local s=0 p; for p in $(engine_pids); do s=$((s + $(awk '{print $14+$15}' "/proc/$p/stat" 2>/dev/null || echo 0))); done; echo "$s"; }
echo -e "round\tload\tvariant\tfirst_byte_ms\tcomplete_ms\teach_ms\ttotal_ms\tother_ms_per_s\tengine_ms_per_s\tcontended" > "$O/rows.tsv"
for r in $(seq 1 "$ROUNDS"); do
    if [ $((r % 2)) = 1 ]; then order="reader plain"; else order="plain reader"; fi
    for v in $order; do
        la=$(cut -d' ' -f1 /proc/loadavg)
        all_pid_cpu > "$O/pids.before"; eng0=$(engine_jiffies)
        t0=$(date +%s.%N)
        taskset -c "$CPUS" "$BIN" "$v" "$MIB" "$RANGE_KIB" "$RATE_KIB" > "$O/line.txt" 2>&1 &
        bpid=$!; wait "$bpid"; t1=$(date +%s.%N)
        eng1=$(engine_jiffies); all_pid_cpu > "$O/pids.after"
        line=$(cat "$O/line.txt"); echo "[$r/$v] $line" >> "$O/raw.log"
        wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f", b-a}')
        if [ "$v" = reader ]; then
            first=$(sed -n 's/.*first_byte_ms \([0-9.]*\).*/\1/p' <<<"$line")
            each=$(sed -n 's/.*each_ms \([0-9.,]*\) total.*/\1/p' <<<"$line")
            total=$(sed -n 's/.*total_ms \([0-9.]*\).*/\1/p' <<<"$line")
            complete=""
        else
            first=""; each=""; total=""
            complete=$(sed -n 's/^plain complete_ms \([0-9.]*\).*/\1/p' <<<"$line")
        fi
        other=$(delta_ms "$O/pids.before" "$O/pids.after" "$bpid")
        other_s=$(awk -v m="$other" -v w="$wall" 'BEGIN{printf "%.1f", m/w}')
        eng_s=$(awk -v a="$eng0" -v b="$eng1" -v w="$wall" 'BEGIN{printf "%.1f", (b-a)*10/w}')
        contended=no; awk -v m="$other_s" 'BEGIN{exit !(m+0 > 50)}' && contended=yes
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$r" "$la" "$v" "$first" "$complete" "$each" "$total" "$other_s" "$eng_s" "$contended" | tee -a "$O/rows.tsv"
    done
done
echo done > "$O/done"
echo "rows in $O/rows.tsv" >&2
