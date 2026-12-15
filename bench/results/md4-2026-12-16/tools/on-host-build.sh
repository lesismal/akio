#!/usr/bin/env bash
# Builds both sides of the M15-T30 MD4 comparison into $DIR/bin: akio's md4-bench example
# (akio-crypto's Md4) and the OpenSSL reference (tools/openssl-md4-bench.c) against the host's
# OpenSSL 3 libcrypto — libssl-dev's headers are apt-get downloaded and unpacked under
# $DIR/dev, nothing installed system-wide. Prints both sides' RFC 1320 "abc" check. Holds the
# bench lock shared around the cargo build and the apt download so a queued quiet.sh run goes
# first. Called by tools/run.sh.
set -eu
DIR=${DIR:-/root/m30}
source /root/.cargo/env
cd "$DIR/src"
CARGO_TARGET_DIR="$DIR/target" flock -s /root/bench.lock \
  cargo build --release -p akio-crypto --example md4-bench
mkdir -p "$DIR/bin"
cp "$DIR/target/release/examples/md4-bench" "$DIR/bin/md4-bench"
if [ ! -f "$DIR/dev/usr/include/openssl/evp.h" ]; then
  mkdir -p "$DIR/dev/debs"
  (cd "$DIR/dev/debs" && flock -s /root/bench.lock apt-get download libssl-dev >/dev/null 2>&1)
  for d in "$DIR"/dev/debs/*.deb; do dpkg-deb -x "$d" "$DIR/dev"; done
fi
# libssl-dev's headers come in two places: /usr/include/openssl and the multiarch
# /usr/include/x86_64-linux-gnu/openssl (opensslconf.h, configuration.h).
gcc -O2 -o "$DIR/bin/openssl-md4-bench" \
  "$DIR/src/bench/results/md4-2026-12-16/tools/openssl-md4-bench.c" \
  -I"$DIR/dev/usr/include" -I"$DIR/dev/usr/include/x86_64-linux-gnu" \
  /usr/lib/x86_64-linux-gnu/libcrypto.so.3
"$DIR/bin/md4-bench" 50 >"$DIR/akio-check.txt"
"$DIR/bin/openssl-md4-bench" 50 >"$DIR/openssl-check.txt"
cat "$DIR/akio-check.txt" "$DIR/openssl-check.txt"
ls -l "$DIR/bin/md4-bench" "$DIR/bin/openssl-md4-bench"
