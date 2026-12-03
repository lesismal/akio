#!/bin/bash
set -e
source /root/.cargo/env
cd /root/fsbench
(cd /root/fsbench && mkdir -p genmod && cp gen.go genmod/ && cd genmod && [ -f go.mod ] || go mod init gen >/dev/null 2>&1; go build -o /root/fsbench/bin/gen .)
for t in old new; do
  (cd /root/fsbench/$t && CARGO_TARGET_DIR=/root/fsbench/target-$t flock -s /root/bench.lock cargo build --release -p akio-http --example files-bench 2>&1 | tail -3)
  cp /root/fsbench/target-$t/release/examples/files-bench /root/fsbench/bin/akio-$t
done
ls -la /root/fsbench/bin
echo BUILDDONE
