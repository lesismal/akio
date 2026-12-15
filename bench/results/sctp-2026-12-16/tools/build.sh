#!/bin/bash
# M15-T23: build the SCTP reference bench on the benchmark host.
#
#   build.sh
#
# Builds akio's own example (`crates/akio-sctp/examples/sctp_bench.rs`, unchanged) into $W/t and
# `usrsctp-bench.c` against the usrsctp build at $W/usrsctp (commit c8aebc9, cmake Release,
# -Dsctp_build_programs=ON; libusrsctp.a at $W/usrsctp/build/usrsctplib/). $W/src is the tree.
set -euo pipefail
W=${W:-/root/m15t23}
mkdir -p "$W/bin"
cd "$W/src"
CARGO_TARGET_DIR="$W/t" ~/.cargo/bin/cargo build -q --release -p akio-sctp --example sctp_bench
gcc -O2 -o "$W/bin/usrsctp-bench" "$W/tools/usrsctp-bench.c" \
    -I"$W/usrsctp/usrsctplib" -I"$W/usrsctp/usrsctplib/netinet" \
    "$W/usrsctp/build/usrsctplib/libusrsctp.a" -lpthread -lm
echo "built: $(ls "$W/bin") and $W/t/release/examples/sctp_bench"
