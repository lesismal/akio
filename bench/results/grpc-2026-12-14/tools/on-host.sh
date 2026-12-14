#!/usr/bin/env bash
# Runs the M15-T15 gRPC reference comparison inside one `quiet.sh run` window: akio-epoll,
# akio-uring, tonic (prost), and grpc-go (google.golang.org/protobuf) on `bench.Echo` (pb and
# raw at 64 B and 4096 B), with fresh server per run and rotating server order per round.
# Called by `tools/run.sh` through `/root/akio-bench/quiet.sh run`; writes `$DIR/rows.tsv`.
set -euo pipefail
DIR=${DIR:-/root/t15}
ROUNDS=${ROUNDS:-5}
SECS=${SECS:-4}
THREADS=${THREADS:-4}
CLI_THREADS=${CLI_THREADS:-8}
CONNS=${CONNS:-16}
DEPTH=${DEPTH:-64}
KINDS=${KINDS:-"akio-epoll akio-uring tonic grpc-go"}
CASES=${CASES:-"pb:64 raw:64 pb:4096 raw:4096"}
COMMIT=${COMMIT:-unknown}

# SMT-safe campaign pinning: server on CPUs 0-3 (8-11 stay idle), client on 4-7,12-15.
export SRV_CPUS=${SRV_CPUS:-0-3}
export CLI_CPUS=${CLI_CPUS:-4-7,12-15}

# Stop fit-llm if it is crash-looping (same precaution as http1-client-2026-12-10/tools/on-host.sh).
systemctl stop fit-llm.service 2>/dev/null || true

cd "$DIR/src"
export CARGO_TARGET_DIR=$DIR/target
export GRPC_BENCH=$DIR/target/release/examples/grpc-bench
export GRPC_TONIC_REF=$DIR/target/ref/release/grpc-tonic-ref
export GRPC_GO_REF=$DIR/target/grpc-go-ref
export OUT=$DIR/rows.tsv
export RUNS=$ROUNDS
export THREADS CLI_THREADS KINDS CASES COMMIT

cpu=$(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//')
echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $cpu, load $(cut -d' ' -f1-3 /proc/loadavg), commit $COMMIT, server on $SRV_CPUS ($THREADS threads), client on $CLI_CPUS ($CLI_THREADS threads), conns=$CONNS depth=$DEPTH, rounds=$ROUNDS secs=$SECS; fit-llm $(systemctl is-active fit-llm.service 2>/dev/null || true)"

tools/bench/grpc-ref.sh "$SECS" "$CONNS" "$DEPTH"

echo "# window done $(date -u +%FT%TZ): load $(cut -d' ' -f1-3 /proc/loadavg)"
