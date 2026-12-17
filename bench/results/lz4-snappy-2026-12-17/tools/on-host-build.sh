#!/usr/bin/env bash
# Builds codec-bench for `base` (c2e27e561, main with the branch's tools/codec-bench copied in) and
# `cur` (the branch tree), and builds the Kafka-sized JSON batches + Silesia corpus in $DIR/corpus.
set -eu
DIR=${DIR:-/root/t48}
source /root/.cargo/env

mkdir -p "$DIR/src-base/tools/codec-bench/src"
cp "$DIR/src-cur/tools/codec-bench/Cargo.toml" "$DIR/src-base/tools/codec-bench/Cargo.toml"
cp "$DIR/src-cur/tools/codec-bench/Cargo.lock" "$DIR/src-base/tools/codec-bench/Cargo.lock"
cp "$DIR/src-cur/tools/codec-bench/corpus.sh" "$DIR/src-base/tools/codec-bench/corpus.sh"
cp -r "$DIR/src-cur/tools/codec-bench/src/." "$DIR/src-base/tools/codec-bench/src/"

mkdir -p "$DIR/bin"
for t in base cur; do
  (cd "$DIR/src-$t" && CARGO_TARGET_DIR="$DIR/target-$t" flock -s /root/bench.lock \
    cargo build --release --manifest-path tools/codec-bench/Cargo.toml)
  cp "$DIR/target-$t/release/codec-bench" "$DIR/bin/codec-bench-$t"
done

HTTP=0 KAFKA=1 SILESIA=1 flock -s /root/bench.lock \
  bash "$DIR/src-cur/tools/codec-bench/corpus.sh" "$DIR/corpus"

ls -l "$DIR/bin" "$DIR/corpus"
