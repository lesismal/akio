#!/usr/bin/env bash
# M15-T48 resumable driver: walks ROUNDS x 4 files (kafka-16k, kafka-64k, kafka-1m, silesia.tar)
# x 4 codecs (lz4-frame, lz4-block, snappy-raw, snappy-xerial) x tools/ops in rotating order.
# Skips rows already in <out>/rows.tsv, runs each remaining row as its own short process
# (row.sh) and appends it immediately; up to 2 retries on no-result; 4 failures write STOP.
set -u
O=$1
mkdir -p "$O"
HERE=$(cd "$(dirname "$0")" && pwd)
DIR=${DIR:-/root/t48}
ROUNDS=${ROUNDS:-7}

files=(kafka-16k.json kafka-64k.json kafka-1m.json silesia.tar)
codecs=(lz4-frame lz4-block snappy-raw snappy-xerial)
lz4_entries=(
  "enc:base" "enc:akio" "enc:liblz4" "enc:lz4_flex"
  "dec-ref:base" "dec-ref:akio" "dec-ref:liblz4" "dec-ref:lz4_flex"
  "dec-own:akio"
)
snappy_entries=(
  "enc:base" "enc:akio" "enc:snap"
  "dec-ref:base" "dec-ref:akio" "dec-ref:snap"
  "dec-own:akio"
)

if [ ! -f "$O/rows.tsv" ]; then
  printf 'round\thost\tcommit\tfile\tcodec\top\ttool\trate_mbps\tcpu_us_mb\tunits\traw_bytes\tcomp_bytes\tratio\terrors\tload1\tquiet_before\tquiet_after\tfit_before\tfit_after\tqwen_before\tqwen_after\tstrata_ms_s\tother_ms_s\tcontended\tcontended_lost\n' >"$O/rows.tsv"
fi

have() {
  awk -F'\t' -v r="$1" -v f="$2" -v c="$3" -v op="$4" -v t="$5" \
    'NR > 1 && $1 == r && $4 == f && $5 == c && $6 == op && $7 == t { found = 1 } END { exit !found }' \
    "$O/rows.tsv" 2>/dev/null
}

fail=0
for r in $(seq 1 "$ROUNDS"); do
  for fi in 0 1 2 3; do
    file=${files[$(((fi + r - 1) % 4))]}
    for ci in 0 1 2 3; do
      codec=${codecs[$(((ci + r - 1) % 4))]}
      if [[ "$codec" == lz4-* ]]; then
        entries=("${lz4_entries[@]}")
      else
        entries=("${snappy_entries[@]}")
      fi
      n=${#entries[@]}
      for ei in $(seq 0 $((n - 1))); do
        entry=${entries[$(((ei + r - 1) % n))]}
        op=${entry%%:*}
        tool=${entry#*:}
        if have "$r" "$file" "$codec" "$op" "$tool"; then
          continue
        fi
        ok=0
        for attempt in 1 2 3; do
          [ -f "$O/STOP" ] && exit 1
          echo "[$(date +%T)] r=$r $file $codec $op $tool attempt $attempt" >>"$O/driver.log"
          out=$(bash "$HERE/row.sh" "$O" "$r" "$file" "$codec" "$op" "$tool" 2>>"$O/row.log" || true)
          units=$(printf '%s' "$out" | cut -f10)
          if [ -n "$out" ] && [ -n "$units" ] && [ "$units" != "0" ]; then
            printf '%s\n' "$out" >>"$O/rows.tsv"
            ok=1
            break
          fi
          echo "[$(date +%T)] r=$r $file $codec $op $tool no result (attempt $attempt)" >>"$O/driver.log"
          [ "$attempt" -lt 3 ] && sleep 1
        done
        if [ "$ok" = 0 ]; then
          fail=$((fail + 1))
          echo "[$(date +%T)] r=$r $file $codec $op $tool FAILED after 3 attempts" >>"$O/driver.log"
          echo "$r $file $codec $op $tool" >>"$O/failed.txt"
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
: >"$O/ALLDONE"
