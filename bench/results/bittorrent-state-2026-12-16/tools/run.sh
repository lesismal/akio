#!/bin/bash
# M15-T35: a torrent's trackers, peer sources, web seeds, recheck in place, and a build of chosen
# files (ADR-196, akit A288): the state reads, the record sizes, the builds (path, chosen files,
# the stop flag) and the recheck (in place against remove-and-add), 7 rounds under quiet.sh, the
# process pinned to CPUs 2-9.
#
#   quiet.sh run tools/run.sh
set -euo pipefail
trap 'echo "run.sh: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
W=${W:-/root/m15t35}
ROUNDS=${ROUNDS:-7}
CPUS=${CPUS:-2-9}
BIN=${BIN:-$W/t/release/examples/bt-state-bench}
DIR=${DIR:-$W/build}
O=$W/run-$(date +%Y%m%d-%H%M%S)
mkdir -p "$O"
cd "$W"
if pgrep -x bt-state-bench > /dev/null; then echo "run.sh: bt-state-bench is running already" >&2; exit 1; fi
# 8 files of 32 MiB (sparse: read as zeros, the hashing is the work).
mkdir -p "$DIR"
for i in 0 1 2 3 4 5 6 7; do [ -f "$DIR/f$i.bin" ] || truncate -s 32M "$DIR/f$i.bin"; done
{
    date -Is; uname -a; nproc; uptime; df -h / | tail -1
    ps -eo pcpu,args --sort=-pcpu | head -6
    git -C "$W/src" rev-parse HEAD 2>/dev/null || cat "$W/src/COMMIT" 2>/dev/null || echo unknown
    sha256sum "$BIN"
    ls -l "$DIR" | head -3
} > "$O/env.txt"
all_pid_cpu() { awk '{split(FILENAME,p,"/"); print p[3], $14+$15}' /proc/[0-9]*/stat 2>/dev/null; }
delta_ms() { awk -v ex="$3" 'NR==FNR { a[$1]=$2; next } $1 != ex && ($1 in a) { d=$2-a[$1]; if (d>0) s+=d } END { printf "%.1f", s*10 }' "$1" "$2"; }
engine_pids() { for p in /proc/[0-9]*; do c=$(cat "$p/comm" 2>/dev/null) || continue; case $c in strata-host|strata-vision|strata) echo "${p#/proc/}" ;; esac; done; }
engine_jiffies() { local s=0 p; for p in $(engine_pids); do s=$((s + $(awk '{print $14+$15}' "/proc/$p/stat" 2>/dev/null || echo 0))); done; echo "$s"; }
echo -e "round\tload\tbench\tmetric\tvalue\tother_ms_per_s\tengine_ms_per_s\tcontended" > "$O/rows.tsv"
# Let the window settle (services stopped, the profile set) before the first row.
sleep 3

emit() { # round mode line
    local r=$1 m=$2 line=$3 la=$4 other=$5 eng=$6 contended=$7 v k
    while IFS=$'\t' read -r k v; do
        [ -n "$k" ] || continue
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$r" "$la" "$m" "$k" "$v" "$other" "$eng" "$contended" | tee -a "$O/rows.tsv"
    done
}

for r in $(seq 1 "$ROUNDS"); do
    for m in state build recheck; do
        la=$(cut -d' ' -f1 /proc/loadavg)
        all_pid_cpu > "$O/pids.before"; eng0=$(engine_jiffies)
        t0=$(date +%s.%N)
        if [ "$m" = build ]; then
            taskset -c "$CPUS" "$BIN" build "$DIR" > "$O/line.txt" 2>&1 &
        else
            taskset -c "$CPUS" "$BIN" "$m" > "$O/line.txt" 2>&1 &
        fi
        bpid=$!; wait "$bpid"; t1=$(date +%s.%N)
        eng1=$(engine_jiffies); all_pid_cpu > "$O/pids.after"
        line=$(cat "$O/line.txt"); echo "[$r/$m] $line" >> "$O/raw.log"
        wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f", b-a}')
        other=$(delta_ms "$O/pids.before" "$O/pids.after" "$bpid")
        other_s=$(awk -v m="$other" -v w="$wall" 'BEGIN{printf "%.1f", m/w}')
        eng_s=$(awk -v a="$eng0" -v b="$eng1" -v w="$wall" 'BEGIN{printf "%.1f", (b-a)*10/w}')
        contended=no; awk -v m="$other_s" 'BEGIN{exit !(m+0 > 50)}' && contended=yes
        kv=$(awk '
            /^state trackers / { sub("med_us=", "", $4); print "trackers_us\t" $4 }
            /^state web_seeds / { sub("med_us=", "", $4); print "web_seeds_us\t" $4 }
            /^state peers / { sub("med_us=", "", $4); print "peers_us\t" $4 }
            /^state peers_connected / { sub("med_us=", "", $4); print "peers_connected_us\t" $4 }
            /^state sizes / { sub("peer_info=", "", $3); sub("peer_source=", "", $4); print "peer_info_bytes\t" $3; print "peer_source_bytes\t" $4 }
            /^build path_all / { sub("mibps=", "", $5); print "path_all_mibps\t" $5 }
            /^build files_all / { sub("mibps=", "", $5); print "files_all_mibps\t" $5 }
            /^build files_chosen2 / { sub("mibps=", "", $5); print "files_chosen2_mibps\t" $5 }
            /^build files_all_stopflag / { sub("mibps=", "", $5); print "files_all_stopflag_mibps\t" $5 }
            /^build stopped_after_us=/ { sub("stopped_after_us=", "", $2); print "stopped_us\t" $2 }
            /^recheck inplace / { sub("ms=", "", $3); print "recheck_inplace_ms\t" $3 }
            /^recheck readd / { sub("ms=", "", $3); print "recheck_readd_ms\t" $3 }
        ' <<<"$line")
        emit "$r" "$m" "$line" "$la" "$other_s" "$eng_s" "$contended" <<<"$kv"
    done
done
echo done > "$O/done"
echo "rows in $O/rows.tsv" >&2
