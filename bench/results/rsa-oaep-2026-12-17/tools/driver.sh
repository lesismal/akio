#!/bin/bash
# M15-T46 resumable driver: ROUNDS (default 5) x (9 shared OAEP cases x 3 tools + 4 akio
# sign/verify baseline cases = 31 rows/round, 155 rows total). Alternates tool order per round,
# skips rows already in <out>/rows.tsv, appends immediately, retries twice.
set -u
O=$1; W=${W:-/root/m15t46}; ROUNDS=${ROUNDS:-5}

mkdir -p "$O"
if [ ! -f "$O/rows.tsv" ] || [ ! -s "$O/rows.tsv" ]; then
    printf 'round\tload\ttool\tcase\tops_per_s\tus_per_op\tops\telapsed_s\tother_ms_s\tengine_ms_s\tcontended\tquiet_before\tquiet_after\tfit_before\tfit_after\tlost\n' > "$O/rows.tsv"
fi

shared_cases="rsa2048_enc_sha1 rsa2048_enc_sha256 rsa2048_dec_sha1 rsa2048_dec_sha256 rsa4096_enc_sha1 rsa4096_enc_sha256 rsa4096_dec_sha1 rsa4096_dec_sha256 rsa2048_pem_enc_sha1"
akio_baselines="rsa2048_verify_sha256 rsa2048_sign_sha256 rsa4096_verify_sha256 rsa4096_sign_sha256"

have() {
    awk -F'\t' -v r="$1" -v t="$2" -v c="$3" 'NR>1 && $1==r && $3==t && $4==c {f=1} END{exit !f}' "$O/rows.tsv" 2>/dev/null
}

fail=0
run_one() {
    local r=$1 tool=$2 c=$3
    have "$r" "$tool" "$c" && return 0
    local ok=0
    for attempt in 1 2 3; do
        [ -f "$O/STOP" ] && exit 1
        echo "[$(date +%T)] r=$r $tool $c attempt $attempt" >> "$O/driver.log"
        out=$(bash "$W/tools/row.sh" "$O" "$r" "$tool" "$c" 2>>"$O/row.log" || true)
        rate=$(printf '%s' "$out" | cut -f5)
        if [ -n "$rate" ] && [ "$rate" != "0" ] && [ "$rate" != "0.0" ]; then
            printf '%s\n' "$out" >> "$O/rows.tsv"
            ok=1
            fail=0
            break
        fi
        echo "[$(date +%T)] r=$r $tool $c failed/killed (attempt $attempt)" >> "$O/driver.log"
        [ "$attempt" -lt 3 ] && sleep 1
    done
    if [ "$ok" = 0 ]; then
        fail=$((fail + 1))
        echo "[$(date +%T)] r=$r $tool $c FAILED" >> "$O/driver.log"
        echo "$r $tool $c" >> "$O/failed.txt"
        if [ "$fail" -ge 4 ]; then
            echo stop > "$O/STOP"
            exit 1
        fi
    fi
}

for r in $(seq 1 "$ROUNDS"); do
    if [ $((r % 2)) = 1 ]; then
        tools="akio openssl go"
    else
        tools="go openssl akio"
    fi
    for c in $shared_cases; do
        for tool in $tools; do
            run_one "$r" "$tool" "$c"
        done
    done
    for c in $akio_baselines; do
        run_one "$r" akio "$c"
    done
done

echo "[$(date +%T)] driver done ($(($(wc -l < "$O/rows.tsv") - 1)) rows)" >> "$O/driver.log"
touch "$O/ALLDONE"
