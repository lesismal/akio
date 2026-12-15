#!/usr/bin/env bash
# Builds libsrtp (main at $LIBSRTP_REV, OpenSSL crypto backend) and its SRTP microbenchmark
# (bench.c, M15-T22) into $WORK (default /tmp/libsrtp-ref): $WORK/bench. Used by run.sh and by
# bench/results/srtp-2026-12-15/tools/on-host-build.sh. Needs git, a C compiler, make and OpenSSL
# 3 headers: system-wide, or OPENSSL_DIR=<prefix> with include/ and lib/x86_64-linux-gnu/libcrypto.a
# (an extracted libssl-dev package).
set -eu
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
LIBSRTP_REV=${LIBSRTP_REV:-052aa2965e2c26f737087492d37a31c3ee09ddba}
WORK=${WORK:-/tmp/libsrtp-ref}
mkdir -p "$WORK"
if [ ! -d "$WORK/libsrtp/.git" ]; then
  git clone -q https://github.com/cisco/libsrtp.git "$WORK/libsrtp"
fi
cd "$WORK/libsrtp"
git checkout -q "$LIBSRTP_REV"
FLAGS=""
LIBS="-lcrypto"
if [ -n "${OPENSSL_DIR:-}" ]; then
  FLAGS="-I$OPENSSL_DIR/include -I$OPENSSL_DIR/include/$(gcc -dumpmachine)"
  LIBS="$(ls "$OPENSSL_DIR"/lib/*/libcrypto.a "$OPENSSL_DIR"/lib/libcrypto.a 2>/dev/null | head -1)"
fi
if [ ! -f libsrtp3.a ] || [ "${REBUILD:-0}" = 1 ]; then
  crypto_CFLAGS="$FLAGS" crypto_LIBS="$LIBS" CPPFLAGS="$FLAGS" \
    ./configure -q --with-crypto-library=openssl ${OPENSSL_DIR:+--with-openssl-dir="$OPENSSL_DIR"}
  make -s -j"$(nproc 2>/dev/null || echo 4)" libsrtp3.a
fi
cc -O2 -o "$WORK/bench" "$ROOT/tools/bench-ref/libsrtp-ref/bench.c" -Iinclude -Icrypto/include -I. \
  libsrtp3.a $LIBS -lpthread -ldl
ls -l "$WORK/bench"
