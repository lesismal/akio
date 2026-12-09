#!/usr/bin/env bash
# The measurement, inside one `quiet.sh run` window: both concurrency levels of the HTTP/1 client
# comparison (akio `Client`, hyper's pooled client, reqwest's default client) against one
# `http-bench` server per run, rounds alternated by client order. Called by tools/run.sh through
# /root/akio-bench/quiet.sh run; writes $DIR/raw-<CONC>.tsv and $DIR/run-<CONC>.log.
set -eu
DIR=${DIR:-/root/t12}
ROUNDS=${ROUNDS:-5}
SECS=${SECS:-5}
CTHREADS=${CTHREADS:-2}
CONCS=${CONCS:-"64 8"}
COMMIT=${COMMIT:-unknown}
cd "$DIR/src"
export CARGO_TARGET_DIR=$DIR/target
export CLIENT_BENCH=$DIR/target/release/examples/client-bench
export HTTP_CLIENT_REF=$DIR/target/release/http-client-ref
cpu=$(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//')
echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $cpu, load $(cut -d' ' -f1-3 /proc/loadavg), commit $COMMIT"
for conc in $CONCS; do
  echo "# case CONC=$conc, $ROUNDS rounds x ${SECS}s"
  OUT=$DIR/raw-$conc.tsv CONC=$conc CTHREADS=$CTHREADS COMMIT=$COMMIT \
    tools/bench/client-ref.sh "$SECS" "$conc" "$CTHREADS" >"$DIR/run-$conc.log" 2>&1
  cat "$DIR/run-$conc.log"
  echo "# after CONC=$conc: load $(cut -d' ' -f1-3 /proc/loadavg)"
done
echo "# window done $(date -u +%FT%TZ): load $(cut -d' ' -f1-3 /proc/loadavg)"
