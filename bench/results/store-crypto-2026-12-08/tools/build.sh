#!/bin/sh
. /root/.cargo/env
cd /root/m15t06/new && cargo build --release -q -p akio-crypto --example store_bench || exit 1
cp target/release/examples/store_bench /root/m15t06/store_bench_new
cargo test --release -q -p akio-crypto 2>&1 | grep -E "test result|FAILED|panicked" || exit 1
AKIO_CRYPTO_PORTABLE=1 cargo test --release -q -p akio-crypto --lib 2>&1 | grep -E "test result|FAILED|panicked"
