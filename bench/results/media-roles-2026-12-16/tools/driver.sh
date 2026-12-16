#!/usr/bin/env bash
# M15-T44 resumable driver: walks 7 rounds x 12 scenarios x the trees a scenario runs on
# (base/feat/cur for the base-API rows, feat/cur for the new-API rows) in the rotating order,
# skips rows already in <out>/rows.tsv, runs each remaining row as its own short process
# (row.sh) and appends it at once; a no-result row is retried up to twice; four failed rows in
# one invocation stop the driver (STOP); ALLDONE when every row is in.
set -u
O=$1
mkdir -p "$O"
HERE=$(cd "$(dirname "$0")" && pwd)
DIR=${DIR:-/root/t44}
ROUNDS=${ROUNDS:-7}
PORT_BASE=${PORT_BASE:-100}
scenarios=(rtmp-fanout rtmp-push srt-push hls-root rtsp-request rtmp-start whep-offer hls-prefix whep-wait rtsp-hook rtmps-push mp4-probe)
if [ ! -f "$O/rows.tsv" ]; then
  printf 'round\thost\tcommit\ttree\tscenario\trate\tcpu_us\tserver_cpu_us\tload_cpu_us\tunits\terrors\tload1\tquiet_before\tquiet_after\tfit_before\tfit_after\tqwen_before\tqwen_after\tstrata_ms_s\tother_ms_s\tcontended\tcontended_lost\textras\n' >"$O/rows.tsv"
fi
have() {
  awk -F'\t' -v r="$1" -v t="$2" -v s="$3" 'NR > 1 && $1 == r && $4 == t && $5 == s { f = 1 } END { exit !f }' \
    "$O/rows.tsv" 2>/dev/null
}
fail=0
for r in $(seq 1 "$ROUNDS"); do
  for j in 0 1 2 3 4 5 6 7 8 9 10 11; do
    sc_idx=$(((j + r - 1) % 12))
    sc=${scenarios[$sc_idx]}
    if [ "$sc_idx" -le 6 ]; then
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
      case $tree in
        base) ti=0 ;;
        feat) ti=1 ;;
        *) ti=2 ;;
      esac
      port=$((PORT_BASE + ((r - 1) * 36 + sc_idx * 3 + ti) * 2))
      ok=0
      for attempt in 1 2 3; do
        [ -f "$O/STOP" ] && exit 1
        echo "[$(date +%T)] r=$r $tree $sc attempt $attempt port $port" >>"$O/driver.log"
        out=$(bash "$HERE/row.sh" "$O" "$r" "$tree" "$sc" "$port" 2>>"$O/row.log" || true)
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
