#!/bin/bash
# train.sh BIN [ENV=VAL...]: a PGO training run (as M13-T19's): /root/arena/t20/bin/BIN on the
# server's CPUs under HttpArena `baseline` load (gcannon, 4096 connections, the three request
# shapes) for 20 s. Under quiet.sh run.
B=$1; shift
cd /root/arena/lesismal
exec 8>/root/fitbench.lock 7>/root/wsfn/bench.lock; flock -x 8; flock -x 7
bash /root/arena/tune.sh
E=(); for e in "$@"; do E+=(-e "$e"); done
docker rm -f t20train >/dev/null 2>&1
docker run -d --name t20train --network host --cpuset-cpus=0-3,8-11 --ulimit nofile=1048576:1048576 \
  -v /root/arena/t20:/t20 -v /root/arena/lesismal/data:/data:ro \
  -e AKIO_DEFAULT_SCHEDULING=event-loops -e MIMALLOC_ALLOW_THP=0 "${E[@]}" \
  debian:bookworm-slim /t20/bin/$B >/dev/null
for i in $(seq 1 100); do curl -s -o /dev/null "http://localhost:8080/baseline11?a=1&b=2" && break; sleep 0.2; done
R=/root/arena/lesismal/requests
timeout 60 docker run --rm --init --network host --cpuset-cpus=4-7,12-15 --security-opt seccomp=unconfined \
  --ulimit memlock=-1:-1 --ulimit nofile=1048576:1048576 -v $R:$R:ro gcannon:latest \
  http://localhost:8080 --raw $R/get.raw,$R/post_cl.raw,$R/post_chunked.raw -c 4096 -t 8 -d 20s -p 1 \
  > /root/arena/t20/log/train-$B.log 2>&1
sleep 12
docker logs t20train > /root/arena/t20/log/train-$B.server.log 2>&1
docker stop -t 5 t20train >/dev/null; docker rm -f t20train >/dev/null 2>&1
