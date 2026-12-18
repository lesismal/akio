#!/usr/bin/env bash
# M15-T54 resumable driver: walks 7 rounds x 7 workloads x 2 modes (off/on) x 2 trees (base/cur)
# in rotating order, skipping rows already in <out>/rows.tsv.
set -u
O=$1
HERE=$(cd "$(dirname "$0")" && pwd)
DIR=${DIR:-/root/m15-t54}
ROUNDS=${ROUNDS:-7}
PORT_BASE=${PORT_BASE:-18200}

pairs=(inproc-plain inproc-hdr epoll-ka epoll-pipe ws-pipe uring-pipe epoll-hdr)
toggles=(off on)
trees=(base cur)

if [ ! -f "$O/rows.tsv" ]; then
  printf 'round\thost\tcommit\ttree\tscenario\trps\tns\tcpu_us\tload1\tquiet_before\tquiet_after\tfit_before\tfit_after\tqwen_before\tqwen_after\tstrata_ms_s\tother_ms_s\tcontended\tcontended_lost\n' >"$O/rows.tsv"
fi

have() {
  awk -F'\t' -v r="$1" -v t="$2" -v s="$3" 'NR > 1 && $1 == r && $4 == t && $5 == s { f = 1 } END { exit !f }' \
    "$O/rows.tsv" 2>/dev/null
}

fail=0
for r in $(seq 1 "$ROUNDS"); do
  for pi in 0 1 2 3 4 5 6; do
    p_idx=$(((pi + r - 1) % 7))
    pair=${pairs[$p_idx]}
    for mi in 0 1; do
      m_idx=$(((mi + r - 1) % 2))
      toggle=${toggles[$m_idx]}
      sc="${pair}-${toggle}"
      for ti in 0 1; do
        t_idx=$(((ti + r - 1) % 2))
        tree=${trees[$t_idx]}
        if have "$r" "$tree" "$sc"; then
          continue
        fi
        port=$((PORT_BASE + (r - 1) * 100 + p_idx * 10 + m_idx * 4 + t_idx))
        ok=0
        for attempt in 1 2 3; do
          [ -f "$O/STOP" ] && exit 1
          try_port=$((port + (attempt - 1) * 1000))
          echo "[$(date +%T)] r=$r $tree $sc attempt $attempt port $try_port" >>"$O/driver.log"
          out=$(bash "$HERE/row.sh" "$O" "$r" "$tree" "$sc" "$try_port" 2>>"$O/row.log" || true)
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
done
echo "[$(date +%T)] driver done ($(($(wc -l < "$O/rows.tsv") - 1)) rows)" >>"$O/driver.log"
touch "$O/ALLDONE"
