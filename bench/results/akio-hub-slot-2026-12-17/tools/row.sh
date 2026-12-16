#!/bin/bash
# M15-T45: one row <out> <round> <variant> <mode> — its own short process: hub-bench <mode> 1,
# the median line printed above; quiet.state presence and fit-llm state before/after.
set -uo pipefail
O=$1; r=$2; variant=$3; mode=$4
W=${W:-/root/m15t45}
case $variant in
    base) BIN=${BIN:-$W/tb/release/examples/hub-bench};;
    feat) BIN=${BIN:-$W/tf/release/examples/hub-bench};;
esac
SECS=${SECS:-1}
QUIET_STATE=${QUIET_STATE:-/root/akio-bench/quiet.state}
qpres() { [ -f "$QUIET_STATE" ] && echo present || echo missing; }
fitact() { systemctl is-active fit-llm.service 2>/dev/null || true; }
all_pid_cpu() { awk '{split(FILENAME,p,"/"); print p[3], $14+$15}' /proc/[0-9]*/stat 2>/dev/null || true; }
jiffies() { awk '{print $14+$15}' "/proc/$1/stat" 2>/dev/null || echo 0; }
engine_pids() { for p in /proc/[0-9]*; do c=$(cat "$p/comm" 2>/dev/null) || continue; case $c in strata-host|strata-vision|strata) echo "${p#/proc/}" ;; esac; done; }
engine_jiffies() { local s=0 p; for p in $(engine_pids); do s=$((s + $(jiffies $p))); done; echo "$s"; }
other_ms() { awk -v ex="$3" 'NR==FNR { a[$1]=$2; next } $1 != ex && ($1 in a) { d=$2-a[$1]; if (d>0) s+=d } END { printf "%.1f", s*10 }' "$1" "$2" || echo "0.0"; }
q_before=$(qpres); fit_before=$(fitact)
la=$(cut -d' ' -f1 /proc/loadavg)
all_pid_cpu > "$O/pids.before"; eng0=$(engine_jiffies)
t0=$(date +%s.%N)
taskset -c 2-9 "$BIN" "$mode" "$SECS" 1024 > "$O/load.txt" 2>&1 &
pid=$!; wait "$pid" 2>/dev/null || true
t1=$(date +%s.%N); eng1=$(engine_jiffies)
all_pid_cpu > "$O/pids.after"
q_after=$(qpres); fit_after=$(fitact)
wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.3f", b-a}')
per=$(awk '/^hub-bench / { for (i=1;i<=NF;i++) if ($i ~ /^per_s=/) { sub("per_s=","",$i); print $i; exit } }' "$O/load.txt" 2>/dev/null || true)
hook=$(awk '/^hub-bench / { for (i=1;i<=NF;i++) if ($i ~ /^hook_calls=/) { sub("hook_calls=","",$i); print $i; exit } }' "$O/load.txt" 2>/dev/null || true)
case "$per" in ''|0) echo "row r=$r $variant $mode: no rate" >> "$O/row.log"; exit 0;; esac
other=$(other_ms "$O/pids.before" "$O/pids.after" "$pid")
other_s=$(awk -v m="$other" -v w="$wall" 'BEGIN{printf "%.1f", m/w}')
eng_s=$(awk -v a="$eng0" -v b="$eng1" -v w="$wall" 'BEGIN{printf "%.1f", (b-a)*10/w}')
contended=no; awk -v m="$other_s" 'BEGIN{exit !(m+0 > 50)}' && contended=yes
lost=no
[ "$q_before" = present ] && [ "$q_after" = missing ] && lost=yes
if [ "$fit_before" = active ] || [ "$fit_after" = active ]; then lost=yes; fi
echo "[$(date +%T)] r=$r $variant $mode per_s=$per hook=$hook lost=$lost" >> "$O/row.log"
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$r" "$la" "$variant" "$mode" "$per" "${hook:-0}" "$other_s" "$eng_s" "$contended" \
    "$q_before" "$q_after" "$fit_before" "$fit_after" "$lost"
