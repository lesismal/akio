#!/bin/bash
# M15-T03: build on the benchmark host, under /root/bench.lock: udp-filter-bench (this
# directory's program, copied into crates/akio/examples), echo-bench, and akio-h3's quic-bench
# with `QB_FILTER=allow` installing an allow-all filter on its QUIC server's UDP listener.
# Usage: build.sh <src.tar> <udp-filter-bench.rs>
set -e
W=/root/m15t03; T=$1; P=$2
exec 9>/root/bench.lock; flock 9
rm -rf $W/src; mkdir -p $W/src; tar -xf $T -C $W/src
cp $P $W/src/crates/akio/examples/udp-filter-bench.rs
perl -0pi -e 's#Listener::udp\("127\.0\.0\.1:0"\.parse\(\)\.expect\("addr"\)\)\n\s*\.threads\(threads\)\n\s*\.serve\(server\)#{ let l = Listener::udp("127.0.0.1:0".parse().expect("addr")).threads(threads); if std::env::var("QB_FILTER").as_deref() == Ok("allow") { l.filter(|_| true) } else { l } }.serve(server)#' $W/src/crates/akio-h3/examples/quic-bench.rs
grep -q QB_FILTER $W/src/crates/akio-h3/examples/quic-bench.rs
cd $W/src
export CARGO_TARGET_DIR=$W/t RUSTUP_TOOLCHAIN=1.95.0
~/.cargo/bin/cargo build -q --release -p akio --example udp-filter-bench
~/.cargo/bin/cargo build -q --release -p echo-bench
~/.cargo/bin/cargo build -q --release -p akio-h3 --example quic-bench
ls -la $W/t/release/examples/udp-filter-bench $W/t/release/echo-bench $W/t/release/examples/quic-bench
echo built > $W/built
