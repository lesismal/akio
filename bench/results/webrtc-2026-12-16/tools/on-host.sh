#!/usr/bin/env bash
# The M15-T24 WebRTC benchmark, inside one quiet.sh window: the base build and the branch's
# webrtc-bench alternate, mode by mode, ROUNDS rounds of SECS seconds each, pinned to $CPUS.
# Order alternates by round (base first on odd rounds, branch first on even). Writes
# $DIR/raw/runs.log (a `# round N <mode> <base|new>` marker before each BENCH line) and
# $DIR/raw/run.log (window, host, load, fit-llm state, commit). Called by tools/run.sh.
set -eu
DIR=${DIR:-/root/t24}
ROUNDS=${ROUNDS:-7}
SECS=${SECS:-5}
CPUS=${CPUS:-2-9}
MODES=${MODES:-"media dc audio video"}
COMMIT=${COMMIT:-unknown}
BASE=${BASE:-unknown}
cpu=$(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//')
# fit-llm escapes quiet.sh's `systemctl is-active` check while it auto-restarts; stop it for
# the window (quiet.sh's baseline restore starts it again afterwards).
systemctl stop fit-llm.service 2>/dev/null || true
mkdir -p "$DIR/raw"
: >"$DIR/raw/runs.log"
{
  echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $cpu, load $(cut -d' ' -f1-3 /proc/loadavg), new commit $COMMIT, base $BASE, pinned to CPUs $CPUS, fit-llm $(systemctl is-active fit-llm.service 2>/dev/null || true), df $(df -h / | tail -1 | awk '{print $4}') free"
  echo "# modes: $MODES; $ROUNDS rounds of ${SECS}s per side; webrtc-bench, default configuration (no estimator, no pacing)"
} >"$DIR/raw/run.log"
for r in $(seq "$ROUNDS"); do
  fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
  [ "$fit" = active ] && fit="active CONTENDED"
  echo "# round $r load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit" >>"$DIR/raw/run.log"
  for m in $MODES; do
    if [ $((r % 2)) = 1 ]; then order="base new"; else order="new base"; fi
    for v in $order; do
      echo "# round $r $m $v" >>"$DIR/raw/runs.log"
      taskset -c "$CPUS" "$DIR/target-$v/release/examples/webrtc-bench" "$m" "$SECS" >>"$DIR/raw/runs.log" 2>&1
      fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
      [ "$fit" = active ] && fit="active CONTENDED"
      echo "# round $r $m $v done, load $(cut -d' ' -f1-3 /proc/loadavg), fit-llm $fit" >>"$DIR/raw/run.log"
    done
  done
done
echo "# window done $(date -u +%FT%TZ): load $(cut -d' ' -f1-3 /proc/loadavg)" >>"$DIR/raw/run.log"
