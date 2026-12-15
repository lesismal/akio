#!/usr/bin/env bash
# Builds both sides of the SRTP comparison on the benchmark host under $DIR (default /root/t22):
# the akio example ($DIR/target/release/examples/srtp_into_bench) and libsrtp's bench
# ($DIR/libsrtp-ref/bench, through tools/bench-ref/libsrtp-ref/build.sh, OpenSSL crypto backend).
# Holds the bench lock shared, so a queued quiet.sh run goes first. Called by tools/run.sh.
set -eu
DIR=${DIR:-/root/t22}
source /root/.cargo/env
# OpenSSL 3 headers for libsrtp: the host has the runtime but no libssl-dev. Extract the dev
# package under $DIR (removed with it); nothing is installed system-wide.
if [ ! -f /usr/include/openssl/evp.h ]; then
  if [ ! -d "$DIR/openssl/usr/include/openssl" ]; then
    mkdir -p "$DIR/deb"
    (cd "$DIR/deb" && apt-get download libssl-dev && dpkg-deb -x libssl-dev_*.deb "$DIR/openssl")
  fi
  # A prefix with include/ and lib/: the package has usr/include and usr/lib/<triple>.
  mkdir -p "$DIR/openssl-prefix"
  ln -sfn "$DIR/openssl/usr/include" "$DIR/openssl-prefix/include"
  ln -sfn "$DIR/openssl/usr/lib/$(gcc -dumpmachine)" "$DIR/openssl-prefix/lib"
  export OPENSSL_DIR="$DIR/openssl-prefix"
fi
cd "$DIR/src"
export CARGO_TARGET_DIR="$DIR/target"
flock -s /root/bench.lock bash -c '
  set -eu
  cargo build --release -p akio-srtp --example srtp_into_bench
  WORK="$1/libsrtp-ref" bash "$1/src/tools/bench-ref/libsrtp-ref/build.sh"
' _ "$DIR"
ls -l "$DIR/target/release/examples/srtp_into_bench" "$DIR/libsrtp-ref/bench"
