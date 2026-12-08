#!/bin/bash
# train.sh NAME DURATION PROFILE...: a PGO training run of the instrumented entry (akio-t23-gen)
# under HttpArena's own benchmark.sh, one profile after another; the profiles go to
# /root/arena/t23/prof/NAME/<profile>/. Under quiet.sh run.
N=$1; D=$2; shift 2
T=/root/arena/t23
cd /root/arena/lesismal
exec 8>/root/fitbench.lock 7>/root/wsfn/bench.lock; flock -x 8; flock -x 7
bash /root/arena/tune.sh
export SKIP_TUNE=true LOADGEN_DOCKER=true GCANNON_CPUS=4-7,12-15 THREADS=8 RUNS=1 DURATION=$D
export PATH=$T/shim:$PATH
for p in "$@"; do
  export T23_PROFDIR=$T/prof/$N/$p; mkdir -p $T23_PROFDIR
  echo "$(date +%T) train $N $p" >> $T/log/progress
  timeout 900 ./scripts/benchmark.sh akio-t23-gen $p > $T/log/train-$N-$p.log 2>&1
  sleep 2
done
