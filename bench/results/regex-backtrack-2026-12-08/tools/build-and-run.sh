#!/bin/sh
. /root/.cargo/env
for v in base new; do
  (cd /root/m15t10/$v/tools/codec-bench && cargo build --release -q) || exit 1
  cp /root/m15t10/$v/tools/codec-bench/target/release/codec-bench /root/m15t10/cb-$v
done
#!/bin/sh
cd /root/m15t10
flock -s /root/bench.lock ./build.sh > build.log 2>&1 || { echo BUILD FAILED >> build.log; exit 1; }
/root/akio-bench/quiet.sh run ./ab.sh > ab.log 2>&1
echo DONE >> ab.log
