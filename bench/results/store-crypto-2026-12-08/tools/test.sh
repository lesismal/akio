#!/bin/sh
. /root/.cargo/env
cd /root/m15t06/new && cargo test --release -q -p akio-crypto 2>&1 | grep -E "test result|FAILED|panicked|error"
AKIO_CRYPTO_PORTABLE=1 cargo test --release -q -p akio-crypto --lib 2>&1 | grep -E "test result|FAILED|panicked"
