#!/usr/bin/env bash
set -uo pipefail
O=$1
HERE=$(cd "$(dirname "$0")" && pwd)
QUIET=/root/akio-bench/quiet.sh
mkdir -p "$O"
"$QUIET" run bash "$HERE/driver.sh" "$O"
