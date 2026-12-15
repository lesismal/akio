#!/usr/bin/env bash
# libsrtp side of the SRTP microbenchmark (M15-T22): builds it (build.sh) and runs it:
#
#   tools/bench-ref/libsrtp-ref/run.sh [packets per case, default 100000] [filter]
#
# Same loop, cases and output as crates/akio-srtp/examples/srtp_into_bench.rs; the two lines per
# case side by side are the comparison. On a quiet host pin one CPU: `taskset -c 2 ...`.
set -eu
DIR=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/libsrtp-ref}
WORK=$WORK "$DIR/build.sh" >/dev/null
exec "$WORK/bench" "$@"
