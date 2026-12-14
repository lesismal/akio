#!/usr/bin/env bash
# Runs the M15-T11 `wasm-bench` A/B suite inside one `quiet.sh run` window on CPUs 2-3 (matching
# W5's 2026-11-26 pinning), alternating `before` and `after` each round. Writes TSV rows to
# `$DIR/rows.tsv` in `tools/bench/summarize.py` format (`suite<TAB>case<TAB>variant<TAB>round<TAB>value`).
set -euo pipefail
DIR=${DIR:-/root/t11}
ROUNDS=${ROUNDS:-5}
SECS=${SECS:-2}
BASE_COMMIT=${BASE_COMMIT:-unknown}
HEAD_COMMIT=${HEAD_COMMIT:-unknown}
CPUS=${CPUS:-2-3}

# Stop fit-llm if it is crash-looping.
systemctl stop fit-llm.service 2>/dev/null || true

BIN_BEFORE=$DIR/bin/wasm-bench-before
BIN_AFTER=$DIR/bin/wasm-bench-after
OUT=$DIR/rows.tsv
: >"$OUT"

loadavg() { cut -d' ' -f1-3 /proc/loadavg; }

cpu=$(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//')
echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $cpu, cpus=$CPUS, load $(loadavg), base=$BASE_COMMIT head=$HEAD_COMMIT, rounds=$ROUNDS secs=$SECS"
sha256sum "$BIN_BEFORE" "$BIN_AFTER"

# Parse one `wasm-bench` run's output lines into TSV rows.
record_group() {
  local suite="$1" variant="$2" round="$3" out="$4"
  shift 4
  local cases=("$@")
  for c in "${cases[@]}"; do
    local line ns host_ns
    line=$(printf '%s\n' "$out" | awk -v k="$c" '$1 == k { print; exit }')
    ns=$(printf '%s\n' "$line" | sed -nE 's/^[^ ]+[[:space:]]+([0-9.]+) ns a call.*/\1/p')
    if [ -z "$ns" ]; then
      printf '%s\t%s\t%s\t%s\tFAILED\n' "$suite" "$c" "$variant" "$round" >>"$OUT"
    else
      printf '%s\t%s\t%s\t%s\t%s\n' "$suite" "$c" "$variant" "$round" "$ns" >>"$OUT"
    fi
    if [ "$c" = "host" ]; then
      host_ns=$(printf '%s\n' "$line" | sed -nE 's/.*,[[:space:]]+([0-9.]+) ns a host call.*/\1/p')
      if [ -z "$host_ns" ]; then
        printf '%s\t%s\t%s\t%s\tFAILED\n' "$suite" "host-per-call" "$variant" "$round" >>"$OUT"
      else
        printf '%s\t%s\t%s\t%s\t%s\n' "$suite" "host-per-call" "$variant" "$round" "$host_ns" >>"$OUT"
      fi
    fi
  done
}

run_variant() {
  local variant="$1" round="$2"
  local bin=$BIN_BEFORE
  [ "$variant" = "after" ] && bin=$BIN_AFTER

  echo "--- round $round $variant (load $(loadavg)) ---"
  local out_call out_load
  out_call=$(taskset -c "$CPUS" "$bin" --secs "$SECS" headers http_routing entry loop host pool pool-busy)
  printf '%s\n' "$out_call"
  record_group "akio-wasm calls (ns)" "$variant" "$round" "$out_call" \
    headers pw-route pw-pass entry loop host pool pool-busy

  out_load=$(taskset -c "$CPUS" "$bin" --secs "$SECS" load)
  printf '%s\n' "$out_load"
  record_group "akio-wasm load (ns)" "$variant" "$round" "$out_load" \
    load-mod-headers load-inst-headers load-mod-routing load-inst-routing load-mod-sync load-inst-sync
}

for r in $(seq 1 "$ROUNDS"); do
  echo "=== round $r / $ROUNDS (load $(loadavg)) ==="
  if (( r % 2 == 1 )); then
    order=(before after)
  else
    order=(after before)
  fi
  for v in "${order[@]}"; do
    run_variant "$v" "$r"
  done
done

echo "# window done $(date -u +%FT%TZ): load $(loadavg)"
