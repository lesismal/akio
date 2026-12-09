#!/bin/bash
# M15-T04: build the hand-off bench for one source tree on the benchmark host.
#
#   tools/build.sh <tag> <tree|tarball>
#
# <tag> names the pool version under test (`b` for main, `n` for a candidate), <tree> is a
# checkout of the repository under test (or a tarball of one, `cd <tree> && tar -cf - .`, which
# is unpacked into $W/src-<tag>). The build stays out of the tree: each tag gets its own
# CARGO_TARGET_DIR under $W/t/<tag>, so two versions never mix; the bench binary's path is
# written to $W/bin-<tag> and its commit to $W/commit-<tag> for the driver.
#
# Run it with the bench lock held: `quiet.sh run tools/build.sh ...` (quiet.sh takes
# /root/bench.lock exclusively), or under `flock -s /root/bench.lock` when only a build runs.
set -euo pipefail
W=${W:-/root/m15t04}
TAG=$1
SRC=$2
if [ ! -d "$SRC" ]; then
    rm -rf "$W/src-$TAG"
    mkdir -p "$W/src-$TAG"
    tar -xf "$SRC" -C "$W/src-$TAG"
    SRC=$W/src-$TAG
fi
cd "$SRC"
export CARGO_TARGET_DIR="$W/t/$TAG"
~/.cargo/bin/cargo bench -q -p akio-pool --bench handoff --no-run
# Cargo 1.100 puts a `harness = false` bench under build/<pkg>/<hash>/out/, not deps/.
BIN=$(find "$CARGO_TARGET_DIR" -type f -name 'handoff-*' -executable ! -name '*.d' | head -1)
[ -n "$BIN" ]
echo "$BIN" > "$W/bin-$TAG"
{ git -C "$SRC" rev-parse HEAD 2>/dev/null || cat "$SRC/COMMIT" 2>/dev/null || echo unknown; } > "$W/commit-$TAG"
echo "built $TAG at $(cat "$W/commit-$TAG"): $BIN"
