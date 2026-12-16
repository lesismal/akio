#!/bin/bash
# M15-T37: a BitTorrent client on the caller's engine against its own (ADR-196, akit A283):
# bt-bench, same torrent/payload, TCP and uTP, 7 rounds, the process pinned to CPUs 2-9:
#   base   = bt-bench of 55a687f10^ (the tree the caller-engine commit was written against)
#   own    = bt-bench of the branch, the client's own engine (default)
#   caller = bt-bench of the branch, BT_BENCH_ENGINE=1 (the client on a caller's engine)
#
#   quiet.sh run tools/run.sh     # TCP: bt-bench 256 5; uTP: bt-bench 32 3 (uTP here is ~14 MiB/s)
set -euo pipefail
trap 'echo "run.sh: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
W=${W:-/root/m15t37}
ROUNDS=${ROUNDS:-7}
CPUS=${CPUS:-2-9}
B0=${B0:-$W/tb/release/examples/bt-bench}
B1=${B1:-$W/t/release/examples/bt-bench}
TCP_ARGS=${TCP_ARGS:-"256 5"}
UTP_ARGS=${UTP_ARGS:-"32 3"}
O=$W/run-$(date +%Y%m%d-%H%M%S)
mkdir -p "$O"
cd "$W"
if pgrep -x bt-bench > /dev/null; then echo "run.sh: a bt-bench is running already" >&2; exit 1; fi
{
    date -Is; uname -a; nproc; uptime; df -h / | tail -1
    ps -eo pcpu,args --sort=-pcpu | head -6
    git -C "$W/src" rev-parse HEAD 2>/dev/null || echo unknown
    sha256sum "$B0" "$B1"
} > "$O/env.txt"
all_pid_cpu() { awk '{split(FILENAME,p,"/"); print p[3], $14+$15}' /proc/[0-9]*/stat 2>/dev/null; }
delta_ms() { awk -v ex="$3" 'NR==FNR { a[$1]=$2; next } $1 != ex && ($1 in a) { d=$2-a[$1]; if (d>0) s+=d } END { printf "%.1f", s*10 }' "$1" "$2"; }
engine_pids() { for p in /proc/[0-9]*; do c=$(cat "$p/comm" 2>/dev/null) || continue; case $c in strata-host|strata-vision|strata) echo "${p#/proc/}" ;; esac; done; }
engine_jiffies() { local s=0 p; for p in $(engine_pids); do s=$((s + $(awk '{print $14+$15}' "/proc/$p/stat" 2>/dev/null || echo 0))); done; echo "$s"; }
echo -e "round\tload\tvariant\ttransport\tmedian_mibs\tother_ms_per_s\tengine_ms_per_s\tcontended" > "$O/rows.tsv"
combos=(base-tcp base-utp own-tcp own-utp caller-tcp caller-utp)
sleep 3
for r in $(seq 1 "$ROUNDS"); do
    for k in 0 1 2 3 4 5; do
        v=${combos[$(( (r - 1 + k) % 6 ))]}
        variant=${v%-*}; transport=${v#*-}
        if [ "$variant" = base ]; then bin=$B0; envs=(); else bin=$B1; fi
        if [ "$variant" = caller ]; then envs=(BT_BENCH_ENGINE=1); fi
        if [ "$transport" = utp ]; then args=$UTP_ARGS; else args=$TCP_ARGS; fi
        la=$(cut -d' ' -f1 /proc/loadavg)
        all_pid_cpu > "$O/pids.before"; eng0=$(engine_jiffies)
        t0=$(date +%s.%N)
        env "${envs[@]}" taskset -c "$CPUS" "$bin" $args "$transport" plain > "$O/line.txt" 2>&1 &
        bpid=$!; wait "$bpid"; t1=$(date +%s.%N)
        eng1=$(engine_jiffies); all_pid_cpu > "$O/pids.after"
        line=$(cat "$O/line.txt"); echo "[$r/$variant/$transport] $line" >> "$O/raw.log"
        wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f", b-a}')
        median=$(sed -n 's/^median \([0-9.]*\) MiB\/s.*/\1/p' <<<"$line")
        other=$(delta_ms "$O/pids.before" "$O/pids.after" "$bpid")
        other_s=$(awk -v m="$other" -v w="$wall" 'BEGIN{printf "%.1f", m/w}')
        eng_s=$(awk -v a="$eng0" -v b="$eng1" -v w="$wall" 'BEGIN{printf "%.1f", (b-a)*10/w}')
        contended=no; awk -v m="$other_s" 'BEGIN{exit !(m+0 > 50)}' && contended=yes
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$r" "$la" "$variant" "$transport" "$median" "$other_s" "$eng_s" "$contended" | tee -a "$O/rows.tsv"
    done
done
echo done > "$O/done"
echo "rows in $O/rows.tsv" >&2
