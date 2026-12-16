#!/bin/bash
# M15-T41 resumable driver: walks the 4 rounds x 2 trees x 10 combinations in the alternating
# order, skips rows already in <out>/rows.tsv, runs each remaining row as its own short process
# (tools/row.sh) and appends the row at once; a row that returns no rate is retried up to twice;
# four failed rows in one invocation stop the driver (STOP). Exits when everything is done
# (ALLDONE).
set -u
O=$1
W=${W:-/root/m15t41}
ROUNDS=${ROUNDS:-4}
combos=(h1ka-epoll h1ka-uring h1pi-epoll h1pi-uring echo-epoll echo-uring echo-ws udp-epoll udp-uring h3)
have() { awk -F'\t' -v r="$1" -v v="$2" -v s="$3" -v b="$4" 'NR>1 && $1==r && $3==v && $4==s && $5==b {f=1} END{exit !f}' "$O/rows.tsv" 2>/dev/null; }
fail=0
for r in $(seq 1 "$ROUNDS"); do
    if [ $((r % 2)) = 1 ]; then order="base feat"; else order="feat base"; fi
    for variant in $order; do
        for k in 0 1 2 3 4 5 6 7 8 9; do
            c=${combos[$(( (r - 1 + k) % 10 ))]}
            sc=${c%-*}; be=${c#*-}
            if have "$r" "$variant" "$sc" "$be"; then continue; fi
            port=$(( 8300 + r * 100 + k ))
            [ "$variant" = feat ] && port=$(( port + 50 ))
            ok=0
            for attempt in 1 2 3; do
                [ -f "$O/STOP" ] && exit 1
                echo "[$(date +%T)] r=$r $variant $sc/$be attempt $attempt" >> "$O/driver.log"
                out=$(bash "$W/tools/row.sh" "$O" "$r" "$variant" "$sc" "$be" "$port" 2>>"$O/row.log" || true)
                rps=$(printf '%s' "$out" | cut -f6)
                if [ -n "$rps" ] && [ "$rps" != "0" ]; then
                    printf '%s\n' "$out" >> "$O/rows.tsv"
                    ok=1; break
                fi
                if [ -z "$out" ]; then
                    echo "[$(date +%T)] r=$r $variant $sc/$be killed/failed (attempt $attempt)" >> "$O/driver.log"
                fi
                [ "$attempt" -lt 3 ] && sleep 1
            done
            if [ "$ok" = 0 ]; then
                fail=$((fail + 1))
                echo "[$(date +%T)] r=$r $variant $sc/$be FAILED after 3 attempts" >> "$O/driver.log"
                echo "$r $variant $sc $be" >> "$O/failed.txt"
                if [ "$fail" -ge 4 ]; then echo "too many failed rows" >> "$O/driver.log"; echo stop > "$O/STOP"; exit 1; fi
            fi
        done
    done
done
echo "[$(date +%T)] driver done ($(($(wc -l < "$O/rows.tsv") - 1)) rows)" >> "$O/driver.log"
touch "$O/ALLDONE"
