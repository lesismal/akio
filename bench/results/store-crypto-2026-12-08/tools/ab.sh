#!/bin/sh
# Five alternating rounds, base (6080101e + the example) and new. Argon2 on CPUs 2-5; the rest on CPU 2.
cd /root/m15t06
for r in 1 2 3 4 5; do
  echo "=== round $r"
  for v in base new; do
    echo "--- $v"
    taskset -c 2-5 ./store_bench_$v argon2
    taskset -c 2 ./store_bench_$v blake2b
    echo "--- $v portable"
    AKIO_CRYPTO_PORTABLE=1 taskset -c 2 ./store_bench_$v blake2b
  done
  echo "--- new portable argon2"
  AKIO_CRYPTO_PORTABLE=1 taskset -c 2-5 ./store_bench_new argon2
  echo "--- go"
  GOMAXPROCS=4 taskset -c 2-5 ./gostore argon2
  taskset -c 2 ./gostore blake2b
done
echo "=== alloc"
taskset -c 2 ./store_bench_new alloc
taskset -c 2 ./store_bench_new alloc
echo "=== xchacha"
taskset -c 2 ./store_bench_new xchacha
taskset -c 2 ./gostore xchacha
