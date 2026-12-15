#!/usr/bin/env bash
# The SRTP measurement, inside one quiet.sh window: akio's srtp_into_bench and libsrtp's bench
# alternate on one CPU (CPU 2), ROUNDS rounds each, the order reversed every other round.
# Writes $DIR/raw/{akio,libsrtp}.log (case lines under `# round N` markers) and $DIR/raw/run.log
# (window, host, load, commit). Called by tools/run.sh through quiet.sh run.
set -eu
DIR=${DIR:-/root/t22}
ROUNDS=${ROUNDS:-5}
N=${N:-100000}
CPU=${CPU:-2}
COMMIT=${COMMIT:-unknown}
AKIO=$DIR/target/release/examples/srtp_into_bench
REF=$DIR/libsrtp-ref/bench
cpu=$(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//')
# fit-llm escapes quiet.sh's `systemctl is-active` check while it auto-restarts (found on T12);
# stop it for the window. quiet.sh's baseline restore starts it again afterwards.
systemctl stop fit-llm.service 2>/dev/null || true
mkdir -p "$DIR/raw"
: >"$DIR/raw/akio.log"
: >"$DIR/raw/libsrtp.log"
{
  echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $cpu, load $(cut -d' ' -f1-3 /proc/loadavg), commit $COMMIT, pinned to CPU $CPU, fit-llm $(systemctl is-active fit-llm.service 2>/dev/null || true), df $(df -h / | tail -1 | awk '{print $4}') free"
  echo "# akio: akio-srtp example srtp_into_bench; libsrtp: main at 052aa2965e2c26f737087492d37a31c3ee09ddba, OpenSSL crypto backend, tools/bench-ref/libsrtp-ref"
  echo "# $ROUNDS rounds, $N packets per case, best of 5 runs per process run, protect/unprotect into reused buffers"
} >"$DIR/raw/run.log"
for r in $(seq "$ROUNDS"); do
  fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
  [ "$fit" = active ] && fit="active CONTENDED"
  echo "# round $r load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit" >>"$DIR/raw/run.log"
  if [ $((r % 2)) = 1 ]; then order="akio libsrtp"; else order="libsrtp akio"; fi
  for who in $order; do
    echo "# round $r $who" >>"$DIR/raw/$who.log"
    if [ "$who" = akio ]; then
      taskset -c "$CPU" "$AKIO" "$N" >>"$DIR/raw/akio.log" 2>&1
    else
      taskset -c "$CPU" "$REF" "$N" >>"$DIR/raw/libsrtp.log" 2>&1
    fi
    fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
    [ "$fit" = active ] && fit="active CONTENDED"
    echo "# round $r $who done, load $(cut -d' ' -f1-3 /proc/loadavg), fit-llm $fit" >>"$DIR/raw/run.log"
  done
done
echo "# window done $(date -u +%FT%TZ): load $(cut -d' ' -f1-3 /proc/loadavg)" >>"$DIR/raw/run.log"
