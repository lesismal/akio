#!/usr/bin/env bash
# Builds both `before` (main's akio-socks + akio-core) and `after` (HEAD's akio-socks + akio-core)
# `socks-bench` release binaries on the benchmark host in isolated target dirs
# ($DIR/target-before and $DIR/target-after) under `/root/bench.lock` shared so a queued
# `quiet.sh run` goes first.
set -eu
DIR=${DIR:-/root/t18}
source /root/.cargo/env
mkdir -p "$DIR/bin"
flock -s /root/bench.lock bash -c '
  set -eu
  cd "$1/src-before"
  CARGO_TARGET_DIR="$1/target-before" cargo build --release -p akio-socks --example socks-bench
  cp "$1/target-before/release/examples/socks-bench" "$1/bin/socks-bench-before"
  cd "$1/src-after"
  CARGO_TARGET_DIR="$1/target-after" cargo build --release -p akio-socks --example socks-bench
  cp "$1/target-after/release/examples/socks-bench" "$1/bin/socks-bench-after"
' _ "$DIR"
ls -l "$DIR/bin/socks-bench-before" "$DIR/bin/socks-bench-after"
sha256sum "$DIR/bin/socks-bench-before" "$DIR/bin/socks-bench-after"
if cmp -s "$DIR/bin/socks-bench-before" "$DIR/bin/socks-bench-after"; then
  echo "ERROR: socks-bench-before and socks-bench-after are byte-identical!" >&2
  exit 1
fi
