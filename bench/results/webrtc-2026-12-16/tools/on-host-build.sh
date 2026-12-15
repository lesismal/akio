#!/usr/bin/env bash
# Builds the two sides of the M15-T24 WebRTC media A/B on the benchmark host under $DIR (default
# /root/t24): base at $DIR/src-base into $DIR/target-base, the branch at $DIR/src-new into
# $DIR/target-new. Each side is its own target directory, as the earlier webrtc-bench A/Bs were.
# Holds the bench lock shared, so a queued quiet.sh run goes first. Called by tools/run.sh.
set -eu
DIR=${DIR:-/root/t24}
source /root/.cargo/env
for v in base new; do
  cd "$DIR/src-$v"
  CARGO_TARGET_DIR="$DIR/target-$v" flock -s /root/bench.lock \
    cargo build --release -p akio-webrtc --example webrtc-bench
done
ls -l "$DIR/target-base/release/examples/webrtc-bench" "$DIR/target-new/release/examples/webrtc-bench"
