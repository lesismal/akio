#!/usr/bin/env bash
# M15-T42 resumable driver: walks 7 rounds x 6 scenarios x 3 trees in the rotating order, skips
# rows already in <out>/rows.tsv, runs each remaining row as its own short process (row.sh) and
# appends the row at once; a row that returns no rate is retried up to twice (3 attempts);
# four failed rows in one invocation stop the driver (STOP); ALLDONE when every row is in.
set -u
O=$1
HERE=$(cd "$(dirname "$0")" && pwd)
DIR=${DIR:-/root/t42}
ROUNDS=${ROUNDS:-7}
PORT_BASE=${PORT_BASE:-200}
scenarios=(h1-keepalive h1-pipelined h2c h3 h1-absolute h1-origin-control)
trees=(base feat cur)
if [ ! -f "$O/rows.tsv" ]; then
  printf 'round\thost\tcommit\ttree\tscenario\trps\tcpu_us\tdg_out\tdg_in\tload1\tquiet_before\tquiet_after\tfit_before\tfit_after\tqwen_before\tqwen_after\tstrata_ms_s\tother_ms_s\tcontended\tcontended_lost\n' >"$O/rows.tsv"
fi
have() {
  awk -F'\t' -v r="$1" -v t="$2" -v s="$3" 'NR > 1 && $1 == r && $4 == t && $5 == s { f = 1 } END { exit !f }' \
    "$O/rows.tsv" 2>/dev/null
}
fail=0
for r in $(seq 1 "$ROUNDS"); do
  for j in 0 1 2 3 4 5; do
    sc_idx=$(((j + r - 1) % 6))
    sc=${scenarios[$sc_idx]}
    for k in 0 1 2; do
      tree_idx=$(((k + r - 1) % 3))
      tree=${trees[$tree_idx]}
      if have "$r" "$tree" "$sc"; then
        continue
      fi
      port=$((PORT_BASE + (r - 1) * 60 + sc_idx * 10 + tree_idx))
      ok=0
      for attempt in 1 2 3; do
        [ -f "$O/STOP" ] && exit 1
        echo "[$(date +%T)] r=$r $tree $sc attempt $attempt port $((port + (attempt - 1) * 7))" >>"$O/driver.log"
        out=$(bash "$HERE/row.sh" "$O" "$r" "$tree" "$sc" "$((port + (attempt - 1) * 7))" 2>>"$O/row.log" || true)
        rps=$(printf '%s' "$out" | cut -f6)
        if [ -n "$out" ] && [ -n "$rps" ] && [ "$rps" != "0" ]; then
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
touch "$O/ALLDONE"
