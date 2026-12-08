#!/bin/sh
cd /root/m15t13
flock -s /root/bench.lock ./build.sh > build.log 2>&1 || { echo BUILD FAILED >> build.log; exit 1; }
/root/akio-bench/quiet.sh run ./ab.sh > ab.log 2>&1
echo DONE >> ab.log
