#!/usr/bin/env bash
# The M15-T30 MD4 comparison, inside one quiet.sh window: akio-crypto's Md4 (md4-bench)
# against OpenSSL 3's MD4 through the legacy provider (openssl-md4-bench), one process each
# per measurement, the order alternating by round. Each tool prints the 16 KiB MB/s and the
# 32-byte (NTLM password) nanoseconds per digest. Writes $DIR/raw/runs.tsv (tool, op, round,
# value), the tools' logs, and run.log (window, host, commit, and per measurement the load,
# fit-llm and qwen4 states, the strata processes' CPU ticks over it and a CONTENDED mark when
# they compete). Called by tools/run.sh through quiet.sh run.
set -eu
DIR=${DIR:-/root/m30}
ROUNDS=${ROUNDS:-7}
MS=${MS:-300}
CPUS=${CPUS:-2-9}
COMMIT=${COMMIT:-unknown}
AKIO=$DIR/bin/md4-bench
REF=$DIR/bin/openssl-md4-bench
systemctl stop fit-llm.service >/dev/null 2>&1 || true
mkdir -p "$DIR/raw"
: >"$DIR/raw/runs.tsv"
printf 'tool\top\tround\tvalue\n' >>"$DIR/raw/runs.tsv"
HZ=$(getconf CLK_TCK 2>/dev/null || echo 100)
# CPU ticks spent by the strata* processes (the qwen4 LLM campaign; quiet.sh stops
# fit-llm.service only, not qwen4.service).
strata_ticks() {
  local sum=0 p comm t
  for p in /proc/[0-9]*; do
    [ -r "$p/comm" ] || continue
    comm=$(cat "$p/comm" 2>/dev/null || true)
    case $comm in
      strata*)
        t=$(sed 's/.*) //' "$p/stat" 2>/dev/null | awk '{print $12 + $13}' || true)
        sum=$((sum + ${t:-0}))
        ;;
    esac
  done
  echo "$sum"
}
{
  echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//'), load $(cut -d' ' -f1-3 /proc/loadavg), commit $COMMIT, pinned to CPUs $CPUS, fit-llm $(systemctl is-active fit-llm.service 2>/dev/null || true), qwen4 $(systemctl is-active qwen4.service 2>/dev/null || true), df $(df -h / | tail -1 | awk '{print $4}') free"
  echo "# md4-bench / openssl-md4-bench [$MS ms]: 16384-MB/s = MD4 of a 16 KiB buffer in MB/s, 32-ns = one MD4 of 32 bytes (16 UTF-16LE characters, one NTLM NT hash) in ns per digest; one process per measurement, tool order alternating by round; $ROUNDS rounds, CPUs $CPUS"
} >"$DIR/raw/run.log"
for r in $(seq "$ROUNDS"); do
  if [ $((r % 2)) -eq 1 ]; then order="akio openssl"; else order="openssl akio"; fi
  for tool in $order; do
    fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
    qwen=$(systemctl is-active qwen4.service 2>/dev/null || true)
    echo "# round $r $tool start load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit qwen4 $qwen" >>"$DIR/raw/run.log"
    s0=$(strata_ticks)
    t0=$(date +%s%N)
    if [ "$tool" = akio ]; then bin=$AKIO; else bin=$REF; fi
    taskset -c "$CPUS" "$bin" "$MS" >"$DIR/raw/$tool-$r.log" 2>&1 || {
      echo "$tool round $r failed" >&2
      tail -5 "$DIR/raw/$tool-$r.log" >&2
      exit 1
    }
    t1=$(date +%s%N)
    s1=$(strata_ticks)
    fit=$(systemctl is-active fit-llm.service 2>/dev/null || true)
    qwen=$(systemctl is-active qwen4.service 2>/dev/null || true)
    wall_ms=$(( (t1 - t0) / 1000000 ))
    pct=$(awk -v d="$((s1 - s0))" -v hz="$HZ" -v w="$wall_ms" 'BEGIN { if (w > 0) printf "%.2f", d * 1000.0 / hz * 100.0 / w; else print "0.00" }')
    mark=""
    # fit-llm active OR (qwen4 active AND strata over 2% of a core); if/elif so the
    # precedence is explicit (bash would read `A || B && C` as `(A || B) && C`).
    if [ "$fit" = active ]; then
      mark=" CONTENDED"
    elif [ "$qwen" = active ] && awk -v p="$pct" 'BEGIN { exit !(p > 2.0) }'; then
      mark=" CONTENDED"
    fi
    echo "# round $r $tool done load $(cut -d' ' -f1-3 /proc/loadavg) fit-llm $fit qwen4 $qwen strata-cpu-pct $pct wall-ms $wall_ms$mark" >>"$DIR/raw/run.log"
    awk -v tool="$tool" -v r="$r" '/^BENCH /{print tool"\t"$2"\t"r"\t"$3}' "$DIR/raw/$tool-$r.log" >>"$DIR/raw/runs.tsv"
    grep -c '^BENCH ' "$DIR/raw/$tool-$r.log" | grep -qx 2 || {
      echo "$tool round $r: expected 2 BENCH lines" >&2
      exit 1
    }
  done
done
echo "# window done $(date -u +%FT%TZ): load $(cut -d' ' -f1-3 /proc/loadavg)" >>"$DIR/raw/run.log"
