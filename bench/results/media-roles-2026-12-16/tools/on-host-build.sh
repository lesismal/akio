#!/usr/bin/env bash
# Builds the M15-T44 harnesses for the three trees in $DIR: base = 90815d1e (the tree before the
# batch), feat = d92490d83 (the batch tip), cur = the branch tree (main + this harness).
# The base-compatible harness (media_roles_common, media-roles-server, media-roles-bench) is
# the branch's source copied into base and feat; the new-API harness (media-roles-feat-server,
# media-roles-feat-bench) is copied into feat (cur has it); base does not get it, because the
# fields it sets do not exist there. Also writes $DIR/mp4/large.mp4 with ffmpeg when available
# (the MP4 probe fixture with many samples), else the row falls back to h264_aac.mp4.
set -eu
DIR=${DIR:-/root/t44}
source /root/.cargo/env
EX=$DIR/src-cur/crates/akio-media/examples
for t in base feat; do
  mkdir -p "$DIR/src-$t/crates/akio-media/examples/media_roles_common"
  cp "$EX/media_roles_common/mod.rs" "$DIR/src-$t/crates/akio-media/examples/media_roles_common/mod.rs"
  cp "$EX/media-roles-server.rs" "$EX/media-roles-bench.rs" "$DIR/src-$t/crates/akio-media/examples/"
done
cp "$EX/media-roles-feat-server.rs" "$EX/media-roles-feat-bench.rs" "$DIR/src-feat/crates/akio-media/examples/"
mkdir -p "$DIR/bin"
for t in base feat cur; do
  (cd "$DIR/src-$t" && CARGO_TARGET_DIR="$DIR/target-$t" flock -s /root/bench.lock \
    cargo build --release -p akio-media --example media-roles-server --example media-roles-bench)
  if [ "$t" != base ]; then
    (cd "$DIR/src-$t" && CARGO_TARGET_DIR="$DIR/target-$t" flock -s /root/bench.lock \
      cargo build --release -p akio-media --example media-roles-feat-server --example media-roles-feat-bench)
  fi
  cp "$DIR/target-$t/release/examples/media-roles-server" "$DIR/bin/media-roles-server-$t"
  cp "$DIR/target-$t/release/examples/media-roles-bench" "$DIR/bin/media-roles-bench-$t"
  if [ "$t" != base ]; then
    cp "$DIR/target-$t/release/examples/media-roles-feat-server" "$DIR/bin/media-roles-feat-server-$t"
    cp "$DIR/target-$t/release/examples/media-roles-feat-bench" "$DIR/bin/media-roles-feat-bench-$t"
  fi
done
mkdir -p "$DIR/mp4"
if [ ! -f "$DIR/mp4/large.mp4" ] && command -v ffmpeg >/dev/null 2>&1; then
  ffmpeg -hide_banner -loglevel error -y \
    -f lavfi -i testsrc2=size=64x48:rate=25 -f lavfi -i sine=frequency=440:sample_rate=48000 \
    -t 5 -c:v libx264 -preset ultrafast -b:v 50k -g 125 -c:a aac -b:a 16k -ac 1 \
    -movflags +faststart "$DIR/mp4/short.mp4" || true
  if [ -f "$DIR/mp4/short.mp4" ]; then
    ffmpeg -hide_banner -loglevel error -y -stream_loop 239 -i "$DIR/mp4/short.mp4" -c copy \
      -movflags +faststart "$DIR/mp4/large.mp4" || true
  fi
fi
ls -l "$DIR/bin"
ls -l "$DIR/mp4" 2>/dev/null || true
