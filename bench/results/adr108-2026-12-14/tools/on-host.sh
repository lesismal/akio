#!/usr/bin/env bash
# Runs every M15-T09 (ADR-108) A/B case inside one `quiet.sh run` window, rotating variant order
# each round so transient noise does not bias one variant. Writes TSV rows to $DIR/rows.tsv in
# `tools/bench/summarize.py` format (`suite<TAB>case<TAB>variant<TAB>round<TAB>value`).
set -euo pipefail
DIR=${DIR:-/root/t09}
ROUNDS=${ROUNDS:-5}
SECS=${SECS:-3}
COMMIT=${COMMIT:-unknown}

# Stop fit-llm if it is crash-looping (same precaution as http1-client-2026-12-10/tools/on-host.sh).
systemctl stop fit-llm.service 2>/dev/null || true

BIN_CLIENT=$DIR/target/release/examples/client-bench
BIN_ADR108=$DIR/target/release/examples/adr108-bench
BIN_QUIC=$DIR/target/release/examples/quic-bench
OUT=$DIR/rows.tsv
: >"$OUT"

loadavg() { cut -d' ' -f1-3 /proc/loadavg; }

cpu=$(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//')
echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $cpu, load $(loadavg), commit $COMMIT, rounds=$ROUNDS secs=$SECS"

# Parse `... <rps> req/s (... <ns> ns/req, <fails> failed)` from client-bench / adr108-bench.
record_std() {
  local suite="$1" case_name="$2" variant="$3" round="$4" line="$5"
  local rps ns fails
  rps=$(echo "$line" | sed -nE 's/.*: ([0-9.]+) req\/s.*/\1/p')
  ns=$(echo "$line" | sed -nE 's/.*, ([0-9.]+) ns\/req.*/\1/p')
  fails=$(echo "$line" | sed -nE 's/.*, ([0-9]+) failed\).*/\1/p')
  if [ -z "$rps" ] || [ "${fails:-1}" != "0" ]; then
    printf '%s\t%s\t%s\t%s\tFAILED\n' "$suite" "$case_name" "$variant" "$round" >>"$OUT"
    printf '%s CPU\t%s\t%s\t%s\tFAILED\n' "$suite" "$case_name" "$variant" "$round" >>"$OUT"
  else
    printf '%s\t%s\t%s\t%s\t%s\n' "$suite" "$case_name" "$variant" "$round" "$rps" >>"$OUT"
    if [ -n "$ns" ]; then
      printf '%s CPU\t%s\t%s\t%s\t%s\n' "$suite" "$case_name" "$variant" "$round" "$ns" >>"$OUT"
    fi
  fi
}

# Parse `h3: <n> requests in <el>s = <rps> req/s (<err> errors, ...)` from quic-bench.
record_h3() {
  local suite="$1" case_name="$2" variant="$3" round="$4" line="$5"
  local rps errs
  rps=$(echo "$line" | sed -nE 's/.*= ([0-9.]+) req\/s.*/\1/p')
  errs=$(echo "$line" | sed -nE 's/.*\(([0-9]+) errors,.*/\1/p')
  if [ -z "$rps" ] || [ "${errs:-1}" != "0" ]; then
    printf '%s\t%s\t%s\t%s\tFAILED\n' "$suite" "$case_name" "$variant" "$round" >>"$OUT"
  else
    printf '%s\t%s\t%s\t%s\t%s\n' "$suite" "$case_name" "$variant" "$round" "$rps" >>"$OUT"
  fi
}

run_client_variant() {
  local be="$1" body="$2" conc="$3" variant="$4" round="$5"
  local line
  case "$variant" in
    none)
      line=$(AKIO_CLIENT_BODY_BYTES="$body" "$BIN_CLIENT" "$SECS" "$conc" 2 "$be" h1 0)
      ;;
    hdr+idle)
      line=$(AKIO_CLIENT_BODY_BYTES="$body" AKIO_CLIENT_HEADER_TIMEOUT_MS=10000 \
        AKIO_CLIENT_IDLE_TIMEOUT_MS=10000 "$BIN_CLIENT" "$SECS" "$conc" 2 "$be" h1 0)
      ;;
    hdr+idle+cancel)
      line=$(AKIO_CLIENT_BODY_BYTES="$body" AKIO_CLIENT_HEADER_TIMEOUT_MS=10000 \
        AKIO_CLIENT_IDLE_TIMEOUT_MS=10000 AKIO_CLIENT_CANCEL=1 \
        "$BIN_CLIENT" "$SECS" "$conc" 2 "$be" h1 0)
      ;;
  esac
  local label="13B"
  [ "$body" != "0" ] && label="${body}B"
  echo "[r$round client-$be-$label $variant] $line (load $(loadavg))"
  record_std "HTTP/1 client (ADR-108)" "$be $label c=$conc" "$variant" "$round" "$line"
}

for r in $(seq 1 "$ROUNDS"); do
  echo "=== round $r / $ROUNDS (load $(loadavg)) ==="

  # 1a. Client HTTP/1 13B (epoll & uring): none vs hdr+idle vs hdr+idle+cancel
  vars=(none hdr+idle hdr+idle+cancel)
  for be in epoll uring; do
    for i in 0 1 2; do
      v=${vars[$(( (i + r - 1) % 3 ))]}
      run_client_variant "$be" 0 64 "$v" "$r"
    done
  done

  # 1b. Client HTTP/1 64 KiB body (epoll): none vs hdr+idle (multiple reads per response)
  vars2=(none hdr+idle)
  for i in 0 1; do
    v=${vars2[$(( (i + r - 1) % 2 ))]}
    run_client_variant epoll 65536 32 "$v" "$r"
  done

  # 2a. HTTP/1 pipelined server (epoll & uring): plain vs on-gone vs write-timeout
  pvars=(plain on-gone write-timeout)
  for be in epoll uring; do
    for i in 0 1 2; do
      v=${pvars[$(( (i + r - 1) % 3 ))]}
      line=$("$BIN_ADR108" h1-pipeline "$SECS" 16 16 "$be" 2 "$v")
      echo "[r$r h1-pipeline-$be $v] $line (load $(loadavg))"
      record_std "HTTP/1 pipelined (ADR-108)" "$be 16x16" "$v" "$r" "$line"
    done
  done

  # 2b. HTTP/1 streamed-body serving (epoll): buffered vs streamed vs streamed-on-gone
  svars=(buffered streamed streamed-on-gone)
  for pair in "64 64" "65536 16384"; do
    read -r bsz csz <<<"$pair"
    for i in 0 1 2; do
      v=${svars[$(( (i + r - 1) % 3 ))]}
      line=$("$BIN_ADR108" h1-stream "$SECS" 16 "$bsz" "$csz" epoll 2 "$v")
      echo "[r$r h1-stream-${bsz}B $v] $line (load $(loadavg))"
      record_std "HTTP/1 streamed upload (ADR-108)" "epoll ${bsz}B" "$v" "$r" "$line"
    done
  done

  # 3. HTTP/2 (h2c, epoll): plain vs on-gone
  h2vars=(plain on-gone)
  for i in 0 1; do
    v=${h2vars[$(( (i + r - 1) % 2 ))]}
    line=$("$BIN_ADR108" h2c "$SECS" 64 epoll 2 "$v")
    echo "[r$r h2c $v] $line (load $(loadavg))"
    record_std "HTTP/2 h2c (ADR-108)" "epoll c=64" "$v" "$r" "$line"
  done

  # 4. HTTP/3 (quic-bench h3): plain (atomic load) vs on-gone
  h3vars=(plain on-gone)
  for i in 0 1; do
    v=${h3vars[$(( (i + r - 1) % 2 ))]}
    if [ "$v" = "on-gone" ]; then
      line=$(QB_H3_ON_GONE=1 "$BIN_QUIC" h3 "$SECS" 64)
    else
      line=$("$BIN_QUIC" h3 "$SECS" 64)
    fi
    echo "[r$r h3 $v] $line (load $(loadavg))"
    record_h3 "HTTP/3 (ADR-108)" "c=64" "$v" "$r" "$line"
  done
done

echo "# window done $(date -u +%FT%TZ): load $(loadavg)"
