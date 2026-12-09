#!/bin/bash
# M15-T04: rows of the hand-off bench, one variant per build, alternating the order every round,
# alone on the host under quiet.sh.
#
#   quiet.sh run bench/results/pool-2026-12-10/tools/run.sh <rounds> <tag>[,<tag>...] [options]
#
#   run.sh 7 b                       # main's pool alone: what it costs now
#   run.sh 7 b,n --iters 200000      # same-run A/B of main against a candidate
#
# quiet.sh (the host's harness) takes /root/bench.lock exclusively, stops the model service and
# the kind cluster and sets the performance power profile for the duration; this script runs the
# bench binaries directly inside that window and takes no lock of its own (a second, nested
# exclusive flock on the same file would wait for the outer one for ever).
#
# Output under $W/run-<stamp>/:
#   rows.tsv   one row per run: the driver's tag, the driver's round, the load average when the
#              row was taken, then the bench's own nine columns (scenario, variant, round,
#              threads, producers, jobs, wall_ns, ns_per_job, jobs_per_s; the bench runs one
#              round per call, so its round column is always 1)
#   env.txt    host, kernel, CPUs, load average, free space, the commit of every build
#   <tag>-<r>.out  the bench's stdout for that run
#   done       written once every round finished
#
# The pre-flight refuses to start beside another bench or a cargo build: this bench saturates
# the CPUs it is given by itself, so a second job makes every row unusable (rule 17).
set -euo pipefail
W=${W:-/root/m15t04}
ROUNDS=$1
TAGS=$2
shift 2
IFS=',' read -r -a tags <<< "$TAGS"
O=$W/run-$(date +%Y%m%d-%H%M%S)
mkdir -p "$O"

if pgrep -f 'handoff-[0-9a-f]' > /dev/null; then
    echo "run.sh: a hand-off bench is running already; not starting over it" >&2
    exit 1
fi
if pgrep -f 'cargo (build|bench|test)' > /dev/null; then
    echo "run.sh: a cargo build is running; wait for it, then run again" >&2
    exit 1
fi

{
    date -Is
    uname -a
    nproc
    uptime
    df -h / | tail -1
    ps -eo pcpu,args --sort=-pcpu | head -6
    for t in "${tags[@]}"; do
        printf 'build\t%s\t%s\n' "$t" "$(cat "$W/commit-$t" 2>/dev/null || echo unknown)"
    done
} > "$O/env.txt"

loadavg() { cut -d' ' -f1 /proc/loadavg; }
first=0
for r in $(seq 1 "$ROUNDS"); do
    n=${#tags[@]}
    for i in $(seq 0 $((n - 1))); do
        tag=${tags[$(( (i + first) % n ))]}
        bin=$(cat "$W/bin-$tag")
        echo "== round $r: $tag, load $(loadavg)" >&2
        "$bin" --rounds 1 "$@" > "$O/$tag-$r.out" 2>&1
        # The driver's round goes next to the tag (the bench's own round column is always 1
        # here: one call is one round), with the load average the row was taken at; the bench's
        # columns follow unchanged. The order the rounds alternate in is what pairs b with n.
        awk -v OFS='\t' -v tag="$tag" -v la="$(loadavg)" -v rnd="$r" \
            '!/^#/ && NF { print tag, rnd, la, $0 }' \
            "$O/$tag-$r.out" >> "$O/rows.tsv"
    done
    first=$(( (first + 1) % n ))
done
echo done > "$O/done"
echo "rows in $O/rows.tsv" >&2
