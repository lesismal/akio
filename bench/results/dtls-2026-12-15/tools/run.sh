#!/bin/bash
# M15-T21: same-run reference comparison for akio-dtls's records and handshakes.
#
#   quiet.sh run tools/run.sh            # rounds: ROUNDS, records: RECS, handshakes: HS
#
# Every job is one invocation that prints one or more measurements; the jobs are rotated every
# round so no tool always runs first. Rows: round, tool, op, version, suite, payload, rate,
# MB/s (rate is records/s for `records`, handshakes/s for `handshakes`).
set -euo pipefail
W=${W:-/root/m15t21}
ROUNDS=${ROUNDS:-7}
RECS=${RECS:-200000}
HS=${HS:-300}
O=$W/run-$(date +%Y%m%d-%H%M%S)
mkdir -p "$O"
cd "$W"
export CERT="$W/cert.pem" KEY="$W/cert.key"
export LD_LIBRARY_PATH="$W/opt/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

# By process name, not by command line: a shell that merely names a tool in its own arguments
# (a build line, a wrapper) is not a bench running.
if pgrep -x 'dtls-bench|dtls-hs-bench|openssl-bench|pion-bench' > /dev/null; then
    echo "run.sh: a DTLS bench is running already; not starting over it" >&2
    exit 1
fi
{
    date -Is
    uname -a
    nproc
    uptime
    df -h / | tail -1
    ps -eo pcpu,args --sort=-pcpu | head -6
    "$W/opt/bin/openssl" version
    go version
    cd "$W/src" && git rev-parse HEAD 2>/dev/null || cat "$W/src/COMMIT" 2>/dev/null || echo unknown
} > "$O/env.txt"

# akio's examples print their own lines; normalise them to tool/op/version/suite/payload/rate/MBs.
akio_norm() {
    awk -v OFS='\t' '
        /payload=/ {
            suite = $1; p = $2; sub("payload=", "", p); sub(":", "", p);
            print "akio", "records", "dtls1.2", suite, p, $3, $5; next
        }
        /handshakes\/s/ {
            op = ($2 == "resumed") ? "handshakes-resumed" : "handshakes";
            print "akio", op, $1, $2, 0, $4, 0; next
        }
        /records\/s/ {
            print "akio", "records", "dtls1.3", $1, $2, $5, $7; next
        }
    '
}

job_akio_records() { "$W/t/release/examples/dtls-bench" 1024 "$RECS" 1 | akio_norm; }
job_akio_hs()      { "$W/t/release/examples/dtls-hs-bench" "$HS" "$RECS" 1 | akio_norm; }
job_openssl()      { "$W/bin/openssl-bench" "$@"; }
job_pion()         { "$W/bin/pion-bench" "$@"; }

# The list of jobs, in the order they alternate through.
jobs=(
    "job_akio_records"
    "job_akio_hs"
    "job_openssl records 1024 $RECS aes128 dtls12"
    "job_openssl records 1024 $RECS chacha dtls12"
    "job_openssl records 1024 $RECS aes128 dtls13"
    "job_openssl records 1024 $RECS chacha dtls13"
    "job_openssl records 64 $RECS aes128 dtls13"
    "job_openssl handshakes $HS dtls12"
    "job_openssl handshakes $HS dtls13"
    "job_pion records 1024 $RECS aes128"
    "job_pion records 1024 $RECS chacha"
    "job_pion handshakes $HS"
)
n=${#jobs[@]}
loadavg() { cut -d' ' -f1 /proc/loadavg; }
first=0
for r in $(seq 1 "$ROUNDS"); do
    for i in $(seq 0 $((n - 1))); do
        j=${jobs[$(( (i + first) % n ))]}
        la=$(loadavg)
        # The tools' lines are space- or tab-separated; rebuild every field with OFS so the
        # row is tabs throughout. (`$i=$i` reassigns each field, which makes awk rebuild $0.)
        $j | awk -F'[ \t]+' -v OFS='\t' -v rnd="$r" -v la="$la" '
            { for (i = 1; i <= NF; i++) $i = $i }
            # One name per suite across the three tools: akio prints its IANA enum names, OpenSSL
            # and pion their OpenSSL-style ones, and DTLS 1.3 has its own.
            $4 == "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" || $4 == "ECDHE-ECDSA-AES128-GCM-SHA256" || $4 == "Tls13Aes128GcmSha256" || $4 == "AES-128-GCM" { $4 = "AES-128-GCM" }
            $4 == "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" || $4 == "ECDHE-ECDSA-CHACHA20-POLY1305" || $4 == "Tls13Chacha20Poly1305Sha256" || $4 == "CHACHA20-POLY1305" { $4 = "CHACHA20-POLY1305" }
            { print rnd, la, $0 }' | tee -a "$O/rows.tsv"
    done
    first=$(( (first + 1) % n ))
done
echo done > "$O/done"
echo "rows in $O/rows.tsv" >&2
