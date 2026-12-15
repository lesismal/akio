#!/bin/bash
# M15-T33 part (a): bt-bench A/B, no reader and no priorities: the feature commit
# 906253d36 (ADR-196, akit A287: a reader of a torrent's bytes, file priorities) against its
# parent 9772e107 (the tree it was written against), the same bt-bench file in both
# (git diff 9772e107 906253d36 -- crates/akio-bittorrent/examples/bt-bench.rs is empty), the
# default inner loop, 256 MiB, 5 rounds per call, TCP plain, CPUs 2-9, alternating rounds.
#
#   quiet.sh run tools/ab.sh          # ROUNDS=7
set -euo pipefail
trap 'echo "ab.sh: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
W=${W:-/root/m15t33}
ROUNDS=${ROUNDS:-7}
CPUS=${CPUS:-2-9}
B1=${B1:-$W/tb/release/examples/bt-bench}   # base: 9772e107, before the reader and priorities
B2=${B2:-$W/tf/release/examples/bt-bench}   # feat: 906253d36, with them
B3=${B3:-$W/t/release/examples/bt-bench}    # cur: the branch (main dcd01fce + this harness)
ARGS=${ARGS:-"256 5 tcp plain"}
O=$W/ab-$(date +%Y%m%d-%H%M%S)
mkdir -p "$O"
cd "$W"
if pgrep -x bt-bench > /dev/null; then echo "ab.sh: a bt-bench is running already" >&2; exit 1; fi
{
    date -Is; uname -a; nproc; uptime; df -h / | tail -1
    ps -eo pcpu,args --sort=-pcpu | head -6
    git -C "$W/src" rev-parse HEAD 2>/dev/null || echo unknown
    sha256sum "$B1" "$B2" "$B3"
} > "$O/env.txt"
all_pid_cpu() { awk '{split(FILENAME,p,"/"); print p[3], $14+$15}' /proc/[0-9]*/stat 2>/dev/null; }
delta_ms() { awk -v ex="$3" 'NR==FNR { a[$1]=$2; next } $1 != ex && ($1 in a) { d=$2-a[$1]; if (d>0) s+=d } END { printf "%.1f", s*10 }' "$1" "$2"; }
engine_pids() { for p in /proc/[0-9]*; do c=$(cat "$p/comm" 2>/dev/null) || continue; case $c in strata-host|strata-vision|strata) echo "${p#/proc/}" ;; esac; done; }
engine_jiffies() { local s=0 p; for p in $(engine_pids); do s=$((s + $(awk '{print $14+$15}' "/proc/$p/stat" 2>/dev/null || echo 0))); done; echo "$s"; }
echo -e "round\tload\tvariant\tmedian_mibs\tother_ms_per_s\tengine_ms_per_s\tcontended" > "$O/rows.tsv"
variants=(base feat cur)
for r in $(seq 1 "$ROUNDS"); do
    for k in 0 1 2; do
        v=${variants[$(( (r - 1 + k) % 3 ))]}
        if [ "$v" = base ]; then bin=$B1; elif [ "$v" = feat ]; then bin=$B2; else bin=$B3; fi
        la=$(cut -d' ' -f1 /proc/loadavg)
        all_pid_cpu > "$O/pids.before"; eng0=$(engine_jiffies)
        t0=$(date +%s.%N)
        taskset -c "$CPUS" "$bin" $ARGS > "$O/line.txt" 2>&1 &
        bpid=$!; wait "$bpid"; t1=$(date +%s.%N)
        eng1=$(engine_jiffies); all_pid_cpu > "$O/pids.after"
        line=$(cat "$O/line.txt"); echo "[$r/$v] $line" >> "$O/raw.log"
        wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f", b-a}')
        median=$(sed -n 's/^median \([0-9.]*\) MiB\/s.*/\1/p' <<<"$line")
        other=$(delta_ms "$O/pids.before" "$O/pids.after" "$bpid")
        other_s=$(awk -v m="$other" -v w="$wall" 'BEGIN{printf "%.1f", m/w}')
        eng_s=$(awk -v a="$eng0" -v b="$eng1" -v w="$wall" 'BEGIN{printf "%.1f", (b-a)*10/w}')
        contended=no; awk -v m="$other_s" 'BEGIN{exit !(m+0 > 50)}' && contended=yes
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$r" "$la" "$v" "$median" "$other_s" "$eng_s" "$contended" | tee -a "$O/rows.tsv"
    done
done
echo done > "$O/done"
echo "rows in $O/rows.tsv" >&2
