#!/bin/bash
# M15-T45 resumable driver: 4 rounds x {cycles base, cycles feat, hook feat}; skips rows
# already in <out>/rows.tsv, each row its own short process, appends at once, retries twice.
set -u
O=$1; W=${W:-/root/m15t45}; ROUNDS=${ROUNDS:-4}
rows="base:cycles feat:cycles feat:hook"
have() { awk -F'\t' -v r="$1" -v v="$2" -v m="$3" 'NR>1 && $1==r && $3==v && $4==m {f=1} END{exit !f}' "$O/rows.tsv" 2>/dev/null; }
fail=0
for r in $(seq 1 "$ROUNDS"); do
    if [ $((r % 2)) = 1 ]; then list="base:cycles feat:cycles feat:hook"; else list="feat:hook feat:cycles base:cycles"; fi
    for item in $list; do
        variant=${item%%:*}; mode=${item#*:}
        have "$r" "$variant" "$mode" && continue
        ok=0
        for attempt in 1 2 3; do
            [ -f "$O/STOP" ] && exit 1
            echo "[$(date +%T)] r=$r $variant $mode attempt $attempt" >> "$O/driver.log"
            out=$(bash "$W/tools/row.sh" "$O" "$r" "$variant" "$mode" 2>>"$O/row.log" || true)
            per=$(printf '%s' "$out" | cut -f5)
            if [ -n "$per" ] && [ "$per" != "0" ]; then printf '%s\n' "$out" >> "$O/rows.tsv"; ok=1; break; fi
            echo "[$(date +%T)] r=$r $variant $mode failed/killed (attempt $attempt)" >> "$O/driver.log"
            [ "$attempt" -lt 3 ] && sleep 1
        done
        if [ "$ok" = 0 ]; then
            fail=$((fail + 1)); echo "[$(date +%T)] r=$r $variant $mode FAILED" >> "$O/driver.log"
            echo "$r $variant $mode" >> "$O/failed.txt"
            if [ "$fail" -ge 4 ]; then echo stop > "$O/STOP"; exit 1; fi
        fi
    done
done
echo "[$(date +%T)] driver done ($(($(wc -l < "$O/rows.tsv") - 1)) rows)" >> "$O/driver.log"
touch "$O/ALLDONE"
