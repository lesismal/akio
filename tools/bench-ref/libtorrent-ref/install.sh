#!/usr/bin/env bash
# Puts Ubuntu 24.04's python3-libtorrent (libtorrent 2.0.x) and its runtime libraries under
# $1 (default /tmp/libtorrent-ref) without installing anything system-wide: the .debs are
# fetched with `apt-get download` and unpacked with dpkg-deb. Prints the two environment
# variables lt-bench.py needs (PYTHONPATH, LD_LIBRARY_PATH). Used by
# bench/results/bittorrent-2026-12-16/tools/on-host-build.sh.
set -eu
PREFIX=${1:-/tmp/libtorrent-ref}
# python3-libtorrent 2.0.10-1.1build2 (noble): the Python module, libtorrent-rasterbar, and the
# Boost.Python / Boost.System shared libraries it links (not installed on the benchmark host).
PKGS="python3-libtorrent libtorrent-rasterbar2.0t64 libboost-python1.83.0 libboost-system1.83.0"
mkdir -p "$PREFIX/debs"
for p in $PKGS; do
  (cd "$PREFIX/debs" && apt-get download "$p" >/dev/null 2>&1)
done
for d in "$PREFIX"/debs/*.deb; do
  dpkg-deb -x "$d" "$PREFIX"
done
echo "PYTHONPATH=$PREFIX/usr/lib/python3/dist-packages"
echo "LD_LIBRARY_PATH=$PREFIX/usr/lib/x86_64-linux-gnu"
