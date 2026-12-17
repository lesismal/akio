#!/usr/bin/env bash
# M15-T47 resumable driver: walks ROUNDS (default 5) x 24 scenarios x tree set (base/feat/cur for
# bulk, echo, mem; feat/cur for halfclose) in rotating order, skipping rows already in
# <out>/rows.tsv.
set -u
O=$1
mkdir -p "$O"
HERE=$(cd "$(dirname "$0")" && pwd)
DIR=${DIR:-/root/t47}
ROUNDS=${ROUNDS:-5}
scenarios=(
  socks-bulk-ws socks-bulk-el socks-bulk-uring
  socks-echo-ws socks-echo-el socks-echo-uring
  connect-bulk-ws connect-bulk-el connect-bulk-uring
  connect-echo-ws connect-echo-el connect-echo-uring
  socks-mem-ws socks-mem-el socks-mem-uring
  connect-mem-ws connect-mem-el connect-mem-uring
  socks-halfclose-ws socks-halfclose-el socks-halfclose-uring
  connect-halfclose-ws connect-halfclose-el connect-halfclose-uring
)
n_sc=${#scenarios[@]}
if [ ! -f "$O/rows.tsv" ]; then
  printf 'round\thost\tcommit\ttree\tscenario\trate\tcpu_us\tserver_cpu_us\tload_cpu_us\tunits\terrors\tload1\tquiet_before\tquiet_after\tfit_before\tfit_after\tqwen_before\tqwen_after\tstrata_ms_s\tother_ms_s\tcontended\tcontended_lost\textras\n' >"$O/rows.tsv"
fi
have() {
  awk -F'\t' -v r="$1" -v t="$2" -v s="$3" 'NR > 1 && $1 == r && $4 == t && $5 == s { f = 1 } END { exit !f }' \
    "$O/rows.tsv" 2>/dev/null
}
fail=0
for r in $(seq 1 "$ROUNDS"); do
  for j in $(seq 0 $((n_sc - 1))); do
    sc_idx=$(((j + r - 1) % n_sc))
    sc=${scenarios[$sc_idx]}
    if [ "$sc_idx" -lt 18 ]; then
      trees=(base feat cur)
    else
      trees=(feat cur)
    fi
    n=${#trees[@]}
    for k in $(seq 0 $((n - 1))); do
      tree=${trees[$(((k + r - 1) % n))]}
      if have "$r" "$tree" "$sc"; then
        continue
      fi
      ok=0
      for attempt in 1 2 3; do
        [ -f "$O/STOP" ] && exit 1
        echo "[$(date +%T)] r=$r $tree $sc attempt $attempt" >>"$O/driver.log"
        out=$(bash "$HERE/row.sh" "$O" "$r" "$tree" "$sc" 2>>"$O/row.log" || true)
        units=$(printf '%s' "$out" | cut -f10)
        if [ -n "$out" ] && [ -n "$units" ] && [ "$units" != "0" ]; then
          printf '%s\n' "$out" >>"$O/rows.tsv"
          ok=1
          break
        fi
        echo "[$(date +%T)] r=$r $tree $sc no result (attempt $attempt)" >>"$O/driver.log"
        [ "$attempt" -lt 3 ] && sleep 1
      done
      if [ "$ok" = 0 ]; then
        fail=$((fail + 1))
        echo "[$(date +%T)] r=$r $tree $sc FAILED after 3 attempts" >>"$O/driver.log"
        echo "$r $tree $sc" >>"$O/failed.txt"
        if [ "$fail" -ge 4 ]; then
          echo "too many failed rows" >>"$O/driver.log"
          echo stop >"$O/STOP"
          exit 1
        fi
      fi
    done
  done
done
echo "[$(date +%T)] driver done ($(($(wc -l < "$O/rows.tsv") - 1)) rows)" >>"$O/driver.log"
: >"$O/ALLDONE"
