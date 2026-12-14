#!/usr/bin/env bash
# Runs the M15-T17 arpc reference comparison inside one `quiet.sh run` window: akio-epoll,
# akio-uring, arpc-go (inline + pooled + AsyncWritev + TCP_NODELAY) and arpc-go-default (stock
# `arpc.NewServer()`) on `/echo` (`64B d=64`, `4096B d=64`, `64B d=1`), with fresh server per run
# and rotating server order per round.
# Called by `tools/run.sh` through `/root/akio-bench/quiet.sh run`; writes `$DIR/rows.tsv`.
set -euo pipefail
DIR=${DIR:-/root/t17}
ROUNDS=${ROUNDS:-5}
SECS=${SECS:-4}
THREADS=${THREADS:-4}
CLI_THREADS=${CLI_THREADS:-8}
CONNS=${CONNS:-16}
KINDS=${KINDS:-"akio-epoll akio-uring arpc-go arpc-go-default"}
CASES=${CASES:-"64:64 4096:64 64:1"}
COMMIT=${COMMIT:-unknown}

# SMT-safe campaign pinning: server on CPUs 0-3 (8-11 stay idle), client on 4-7,12-15.
export SRV_CPUS=${SRV_CPUS:-0-3}
export CLI_CPUS=${CLI_CPUS:-4-7,12-15}

# Stop fit-llm if it is crash-looping (same precaution as grpc-2026-12-14/tools/on-host.sh).
systemctl stop fit-llm.service 2>/dev/null || true

cd "$DIR/src"
export CARGO_TARGET_DIR=$DIR/target
export ARPC_BENCH=$DIR/target/release/examples/arpc-bench
export ARPC_GO_REF=$DIR/target/arpc-go-ref
export OUT=$DIR/rows.tsv
export RUNS=$ROUNDS
export THREADS CLI_THREADS KINDS CASES COMMIT

cpu=$(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//')
echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $cpu, load $(cut -d' ' -f1-3 /proc/loadavg), commit $COMMIT, server on $SRV_CPUS ($THREADS threads), client on $CLI_CPUS ($CLI_THREADS threads), conns=$CONNS, cases=$CASES, rounds=$ROUNDS secs=$SECS; fit-llm $(systemctl is-active fit-llm.service 2>/dev/null || true)"

tools/bench/arpc-ref.sh "$SECS" "$CONNS"

echo "# window done $(date -u +%FT%TZ): load $(cut -d' ' -f1-3 /proc/loadavg)"
