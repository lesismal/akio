#!/bin/bash
# M15-T23: akio-sctp data-channel throughput against usrsctp, in memory, same-run.
#
#   quiet.sh run tools/run.sh          # rounds: ROUNDS, MB per scenario: MB
#
# Each invocation prints the four scenarios of akio's sctp_bench; the driver alternates the two
# tools each round and writes rows: round, load average, tool, scenario, MB/s, packets, seconds.
set -euo pipefail
W=${W:-/root/m15t23}
ROUNDS=${ROUNDS:-7}
MB=${MB:-200}
O=$W/run-$(date +%Y%m%d-%H%M%S)
mkdir -p "$O"

if pgrep -x 'sctp_bench|usrsctp-bench' > /dev/null; then
    echo "run.sh: an sctp bench is running already; not starting over it" >&2
    exit 1
fi
{
    date -Is
    uname -a
    nproc
    uptime
    df -h / | tail -1
    ps -eo pcpu,args --sort=-pcpu | head -6
    git -C "$W/usrsctp" log --oneline -1
    git -C "$W/src" rev-parse HEAD 2>/dev/null || cat "$W/src/COMMIT" 2>/dev/null || echo unknown
    gcc --version | head -1
} > "$O/env.txt"

loadavg() { cut -d' ' -f1 /proc/loadavg; }
norm() { # tool round
    awk -v tool="$1" -v rnd="$2" -v la="$(loadavg)" '
        /MB\/s/ {
            k++;
            name = $0; sub(/[ ]+[0-9]+\.[0-9]+ MB\/s.*/, "", name);
            for (i = 1; i <= NF; i++) if ($i == "MB/s") rate = $(i - 1);
            packets = $0; sub(/.*\(/, "", packets); sub(/ packets.*/, "", packets);
            secs = $0; sub(/.*packets, /, "", secs); sub(/ s\).*/, "", secs);
            sc = (k == 1) ? "1ch-64K-ordered" : (k == 2) ? "1ch-1K-ordered" : (k == 3) ? "1ch-16K-unordered" : "4ch-64K-ordered";
            print rnd, la, tool, sc, rate, packets, secs;
        }' | awk -v OFS='\t' '{ for (i = 1; i <= NF; i++) $i = $i; print }'
}
akio() { "$W/t/release/examples/sctp_bench" "$MB" data | norm akio "$1"; }
usrsctp() { "$W/bin/usrsctp-bench" "$MB" | norm usrsctp "$1"; }

for r in $(seq 1 "$ROUNDS"); do
    if [ $((r % 2)) = 1 ]; then
        akio "$r" | tee -a "$O/rows.tsv"
        usrsctp "$r" | tee -a "$O/rows.tsv"
    else
        usrsctp "$r" | tee -a "$O/rows.tsv"
        akio "$r" | tee -a "$O/rows.tsv"
    fi
done
echo done > "$O/done"
echo "rows in $O/rows.tsv" >&2
