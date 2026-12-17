#!/bin/bash
# M15-T46: one row <out> <round> <tool> <case> — its own short process pinned to CPUs 2-9,
# recording quiet.state presence, fit-llm state, load average, other-process CPU ms/s and
# strata engine CPU ms/s before/after.
set -uo pipefail
O=$1; r=$2; tool=$3; case_name=$4
W=${W:-/root/m15t46}
MS=${MS:-500}
export KEY2048=${KEY2048:-$W/src/crates/akio-crypto/tests/data/rsa2048_test_key.pem}
export KEY4096=${KEY4096:-$W/src/crates/akio-crypto/tests/data/rsa4096_test_key.pem}
case $tool in
    akio)    BIN=${BIN_AKIO:-$W/bin/rsa-oaep-bench};;
    openssl) BIN=${BIN_OPENSSL:-$W/bin/openssl-oaep-bench};;
    go)      BIN=${BIN_GO:-$W/bin/go-oaep-bench};;
    *) echo "row.sh: unknown tool '$tool'" >&2; exit 2;;
esac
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
taskset -c 2-9 "$BIN" "$case_name" "$MS" > "$O/load.txt" 2>&1 &
pid=$!; wait "$pid" 2>/dev/null || true
t1=$(date +%s.%N); eng1=$(engine_jiffies)
all_pid_cpu > "$O/pids.after"
q_after=$(qpres); fit_after=$(fitact)
wall=$(awk -v a="$t0" -v b="$t1" 'BEGIN{w=b-a; if (w<=0) w=0.001; printf "%.3f", w}')

parse_kv() {
    awk -v k="$1=" '/^rsa-oaep-bench / {
        for (i=1; i<=NF; i++) if (index($i, k) == 1) { print substr($i, length(k)+1); exit }
    }' "$O/load.txt" 2>/dev/null || true
}
ops_per_s=$(parse_kv ops_per_s)
us_per_op=$(parse_kv us_per_op)
ops=$(parse_kv ops)
elapsed_s=$(parse_kv elapsed_s)

case "$ops_per_s" in ''|0|0.0)
    echo "[$(date +%T)] row r=$r $tool $case_name: no rate ($(tr '\n' ' ' < "$O/load.txt" | cut -c1-160))" >> "$O/row.log"
    exit 0
    ;;
esac

other=$(other_ms "$O/pids.before" "$O/pids.after" "$pid")
other_s=$(awk -v m="$other" -v w="$wall" 'BEGIN{printf "%.1f", m/w}')
eng_s=$(awk -v a="$eng0" -v b="$eng1" -v w="$wall" 'BEGIN{printf "%.1f", (b-a)*10/w}')
contended=no; awk -v m="$other_s" 'BEGIN{exit !(m+0 > 50)}' && contended=yes
lost=no
[ "$q_before" = present ] && [ "$q_after" = missing ] && lost=yes
if [ "$fit_before" = active ] || [ "$fit_after" = active ]; then lost=yes; fi

echo "[$(date +%T)] r=$r $tool $case_name ops_per_s=$ops_per_s us=$us_per_op other=$other_s eng=$eng_s contended=$contended lost=$lost" >> "$O/row.log"
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$r" "$la" "$tool" "$case_name" "$ops_per_s" "$us_per_op" "$ops" "$elapsed_s" \
    "$other_s" "$eng_s" "$contended" "$q_before" "$q_after" "$fit_before" "$fit_after" "$lost"
