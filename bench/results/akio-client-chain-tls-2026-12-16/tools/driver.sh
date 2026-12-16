#!/bin/bash
# M15-T43 resumable driver: 4 rounds x 2 trees x 8 combinations (h1/h2 x epoll/uring x pt/tls); skips rows already in
# <out>/rows.tsv, runs each remaining row as its own short process, appends at once, retries a
# no-rate row up to twice, stops after 4 failed rows.
set -u
O=$1; W=${W:-/root/m15t43}; ROUNDS=${ROUNDS:-4}
combos=(h1-epoll-pt h1-uring-pt h2-epoll-pt h2-uring-pt h1-epoll-tls h1-uring-tls h2-epoll-tls h2-uring-tls)
have() { awk -F'\t' -v r="$1" -v v="$2" -v s="$3" -v b="$4" -v t="$5" 'NR>1 && $1==r && $3==v && $4==s && $5==b && $6==t {f=1} END{exit !f}' "$O/rows.tsv" 2>/dev/null; }
fail=0
for r in $(seq 1 "$ROUNDS"); do
    if [ $((r % 2)) = 1 ]; then order="base feat"; else order="feat base"; fi
    for variant in $order; do
        for k in 0 1 2 3 4 5 6 7; do
            c=${combos[$(( (r - 1 + k) % 8 ))]}
            tls=${c##*-}; rest=${c%-*}
            be=${rest#*-}; h=${rest%%-*}
            if have "$r" "$variant" "$h" "$be" "$tls"; then continue; fi
            ok=0
            for attempt in 1 2 3; do
                [ -f "$O/STOP" ] && exit 1
                echo "[$(date +%T)] r=$r $variant $h/$be/$tls attempt $attempt" >> "$O/driver.log"
                out=$(bash "$W/tools/row.sh" "$O" "$r" "$variant" "$h" "$be" "$tls" 2>>"$O/row.log" || true)
                rps=$(printf '%s' "$out" | cut -f7)
                if [ -n "$rps" ] && [ "$rps" != "0" ]; then printf '%s\n' "$out" >> "$O/rows.tsv"; ok=1; break; fi
                echo "[$(date +%T)] r=$r $variant $h/$be/$tls failed/killed (attempt $attempt)" >> "$O/driver.log"
                [ "$attempt" -lt 3 ] && sleep 1
            done
            if [ "$ok" = 0 ]; then
                fail=$((fail + 1)); echo "[$(date +%T)] r=$r $variant $h/$be/$tls FAILED" >> "$O/driver.log"
                echo "$r $variant $h $be $tls" >> "$O/failed.txt"
                if [ "$fail" -ge 4 ]; then echo "too many failed rows" >> "$O/driver.log"; echo stop > "$O/STOP"; exit 1; fi
            fi
        done
    done
done
echo "[$(date +%T)] driver done ($(($(wc -l < "$O/rows.tsv") - 1)) rows)" >> "$O/driver.log"
touch "$O/ALLDONE"
