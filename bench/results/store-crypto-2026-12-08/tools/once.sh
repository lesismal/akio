#!/bin/sh
cd /root/m15t06
for i in 1 2 3 4 5; do GOMAXPROCS=4 taskset -c 2-5 ./gostore once; done
