#!/usr/bin/env bash
# Builds the akio side of the M15-T26 BitTorrent comparison and puts python3-libtorrent under
# $DIR/lt (no system packages), then creates the torrent and the seeder data under /dev/shm.
# Called by tools/run.sh; holds the bench lock shared around the cargo build and the apt
# downloads so a queued quiet.sh run goes first.
set -eu
DIR=${DIR:-/root/t26}
MIB=${MIB:-1024}
SHM=${SHM:-/dev/shm/t26}
source /root/.cargo/env
cd "$DIR/src"
CARGO_TARGET_DIR="$DIR/target" flock -s /root/bench.lock \
  cargo build --release -p akio-bittorrent --example bt-interop
mkdir -p "$DIR/bin"
cp "$DIR/target/release/examples/bt-interop" "$DIR/bin/bt-interop"
if [ ! -s "$DIR/lt.env" ]; then
  mkdir -p "$DIR/lt"
  flock -s /root/bench.lock bash "$DIR/src/tools/bench-ref/libtorrent-ref/install.sh" "$DIR/lt" \
    >"$DIR/lt.env" 2>"$DIR/lt-install.log"
fi
# 1 GiB of /dev/urandom in tmpfs; the two seeder directories share it by hard link.
mkdir -p "$SHM/seed-akio" "$SHM/seed-lt"
want=$((MIB * 1048576))
have=$(stat -c %s "$SHM/seed-akio/bench.bin" 2>/dev/null || echo 0)
if [ "$have" != "$want" ]; then
  rm -f "$SHM/seed-akio/bench.bin" "$SHM/seed-lt/bench.bin"
  dd if=/dev/urandom of="$SHM/seed-akio/bench.bin" bs=1M count="$MIB" status=none
  ln "$SHM/seed-akio/bench.bin" "$SHM/seed-lt/bench.bin"
fi
"$DIR/bin/bt-interop" make "$SHM/seed-akio/bench.bin" "$DIR/bench.torrent" - 262144 v1 \
  >"$DIR/torrent.hash"
set -a
. "$DIR/lt.env"
set +a
python3 -c 'import libtorrent as lt; print("libtorrent", lt.__version__)' >"$DIR/lt-version.txt"
cat "$DIR/lt.env" "$DIR/lt-version.txt" "$DIR/torrent.hash"
ls -l "$DIR/bin/bt-interop" "$DIR/bench.torrent" "$SHM/seed-akio/bench.bin"
