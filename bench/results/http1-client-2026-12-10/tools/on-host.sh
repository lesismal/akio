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
# The campaign pinning: server on CPUs 0-3, client on 4-7 and 12-15 (8-11 are the SMT
# siblings of the server cores and stay idle).
export SRV_CPUS=${SRV_CPUS:-0-3}
export CLI_CPUS=${CLI_CPUS:-4-7,12-15}
# quiet.sh stops only services `systemctl is-active` names. fit-llm crash-loops on a stale bind
# address (the host moved to 192.168.1.3), so its auto-restart state escapes that check and it
# restarts every few seconds during a window; stop it here. quiet.sh's restore starts it again
# from the baseline when the window closes.
systemctl stop fit-llm.service 2>/dev/null || true
cd "$DIR/src"
export CARGO_TARGET_DIR=$DIR/target
export CLIENT_BENCH=$DIR/target/release/examples/client-bench
export HTTP_CLIENT_REF=$DIR/target/release/http-client-ref
cpu=$(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//')
echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $cpu, load $(cut -d' ' -f1-3 /proc/loadavg), commit $COMMIT, server on $SRV_CPUS, client on $CLI_CPUS; fit-llm $(systemctl is-active fit-llm.service 2>/dev/null || true)"
for conc in $CONCS; do
  echo "# case CONC=$conc, $ROUNDS rounds x ${SECS}s"
  OUT=$DIR/raw-$conc.tsv CONC=$conc CTHREADS=$CTHREADS RUNS=$ROUNDS COMMIT=$COMMIT \
    tools/bench/client-ref.sh "$SECS" "$conc" "$CTHREADS" >"$DIR/run-$conc.log" 2>&1
  cat "$DIR/run-$conc.log"
  echo "# after CONC=$conc: load $(cut -d' ' -f1-3 /proc/loadavg)"
done
echo "# window done $(date -u +%FT%TZ): load $(cut -d' ' -f1-3 /proc/loadavg)"
