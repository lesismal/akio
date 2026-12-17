#!/usr/bin/env bash
# Resumable driver: 5 rounds x 12 scenarios x 2 trees (base, opt) = 120 rows, rotating order.
set -uo pipefail
O=$1
HERE=$(cd "$(dirname "$0")" && pwd)
ROUNDS=${ROUNDS:-5}
HEADER="round\thost\tcommit\ttree\tscenario\trate\tsrv_cpu_us\trss_anon_kib\tvm_hwm_kib\tunits\terrors\tload1\tq_before\tq_after\tfit_before\tfit_after\tqwen_before\tqwen_after\tstrata_ms_s\tother_ms_s\tcontended\tcontended_lost\textras"
mkdir -p "$O"
if [ ! -f "$O/rows.tsv" ]; then printf "$HEADER\n" >"$O/rows.tsv"; fi

SCENARIOS=(
  uring-idle-16k epoll-idle-16k
  uring-async-8k epoll-async-8k
  uring-baseline epoll-baseline
  uring-pipelined epoll-pipelined
  uring-params epoll-params
  uring-bulk-64k epoll-bulk-64k
)

have() {
  awk -F'\t' -v r="$1" -v t="$2" -v s="$3" 'NR>1 && $1==r && $4==t && $5==s { found=1; exit } END { exit !found }' "$O/rows.tsv"
}
fails=0
for r in $(seq 1 "$ROUNDS"); do
  n=${#SCENARIOS[@]}
  off=$(( (r - 1) % n ))
  for i in $(seq 0 $((n - 1))); do
    sc=${SCENARIOS[$(( (i + off) % n ))]}
    if [ $(( (r + i) % 2 )) -eq 0 ]; then
      trees=(base opt)
    else
      trees=(opt base)
    fi
    for t in "${trees[@]}"; do
      if have "$r" "$t" "$sc"; then continue; fi
      ok=0
      for try in 1 2 3; do
        echo "[$(date +%T)] r=$r $t $sc attempt $try" >>"$O/driver.log"
        line=$(bash "$HERE/row.sh" "$O" "$r" "$t" "$sc")
        if [ -n "$line" ]; then
          printf '%s\n' "$line" >>"$O/rows.tsv"
          ok=1
          break
        fi
        sleep 1
      done
      if [ "$ok" = 0 ]; then
        echo "r=$r $t $sc" >>"$O/failed.txt"
        fails=$((fails + 1))
        if [ "$fails" -ge 4 ]; then
          echo "stopped after $fails failures" >"$O/STOP"
          exit 0
        fi
      fi
    done
  done
done
echo "driver done ($(($(wc -l < "$O/rows.tsv") - 1)) rows)" >>"$O/driver.log"
touch "$O/ALLDONE"
