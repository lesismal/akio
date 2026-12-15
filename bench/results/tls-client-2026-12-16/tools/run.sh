#!/bin/bash
# M15-T31: a TLS client over the caller's blocking transport against the async `Tls` path:
# same handshakes and records, same server (an akio engine listening with Tls::server), same-run,
# alternating rounds under quiet.sh, CPUs pinned with taskset.
#
#   quiet.sh run tools/run.sh            # ROUNDS=7 CPUS=2-9
set -euo pipefail
trap 'echo "run.sh: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
W=${W:-/root/m15t31}
ROUNDS=${ROUNDS:-7}
CPUS=${CPUS:-2-9}
BIN=${BIN:-$W/t/release/examples/tls-client-bench}
O=$W/run-$(date +%Y%m%d-%H%M%S)
mkdir -p "$O"
cd "$W"
if pgrep -x tls-client-benc > /dev/null; then
    echo "run.sh: a tls-client-bench is running already; not starting over it" >&2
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
    taskset -pc $$
} > "$O/env.txt"

# "other": every process's CPU but the benchmark's (_proc/<pid>/stat utime+stime); its
# short-lived commands do not appear (not in both snapshots), its long-lived shell does.
# "engine": the qwen/strata processes' own CPU. A row is contended when "other" is over 50 ms/s.
all_pid_cpu() { awk '{split(FILENAME,p,"/"); print p[3], $14+$15}' /proc/[0-9]*/stat 2>/dev/null; }
delta_ms() { awk -v ex="$3" 'NR==FNR { a[$1]=$2; next } $1 != ex && ($1 in a) { d=$2-a[$1]; if (d>0) s+=d } END { printf "%.1f", s*10 }' "$1" "$2"; }
engine_pids() {
    for p in /proc/[0-9]*; do
        c=$(cat "$p/comm" 2>/dev/null) || continue
        case $c in strata-host|strata-vision|strata) echo "${p#/proc/}" ;; esac
    done
}
engine_jiffies() {
    local s=0 p
    for p in $(engine_pids); do s=$((s + $(awk '{print $14+$15}' "/proc/$p/stat" 2>/dev/null || echo 0))); done
    echo "$s"
}

echo -e "round\tload\tmode\tscenario\tvalue\tother_ms_per_s\tengine_ms_per_s\tcontended" > "$O/rows.tsv"
for r in $(seq 1 "$ROUNDS"); do
    if [ $((r % 2)) = 1 ]; then order="async blocking"; else order="blocking async"; fi
    for mode in $order; do
        la=$(cut -d' ' -f1 /proc/loadavg)
        all_pid_cpu > "$O/pids.before"
        eng0=$(engine_jiffies)
        t0=$(date +%s.%N)
        taskset -c "$CPUS" "$BIN" "$mode" all > "$O/line.txt" 2>&1 &
        bpid=$!
        wait "$bpid"
        t1=$(date +%s.%N)
        eng1=$(engine_jiffies)
        all_pid_cpu > "$O/pids.after"
        line=$(cat "$O/line.txt")
        echo "[$r/$mode] $line" >> "$O/raw.log"
        wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f", b-a}')
        other=$(delta_ms "$O/pids.before" "$O/pids.after" "$bpid")
        other_s=$(awk -v m="$other" -v w="$wall" 'BEGIN{printf "%.1f", m/w}')
        eng_s=$(awk -v a="$eng0" -v b="$eng1" -v w="$wall" 'BEGIN{printf "%.1f", (b-a)*10/w}')
        contended=no
        awk -v m="$other_s" 'BEGIN{exit !(m+0 > 50)}' && contended=yes
        awk -v mode="$mode" -v r="$r" -v la="$la" -v o="$other_s" -v e="$eng_s" -v c="$contended" '
            /^handshakes / { printf "%s\t%s\t%s\thandshakes\t%s\t%s\t%s\t%s\n", r, la, mode, $3, o, e, c }
            /^records / { printf "%s\t%s\t%s\trecords-%s\t%s\t%s\t%s\t%s\n", r, la, mode, $3, $4, o, e, c }
        ' <<<"$line" | tee -a "$O/rows.tsv"
    done
done
echo done > "$O/done"
echo "rows in $O/rows.tsv" >&2
