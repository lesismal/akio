#!/usr/bin/env bash
# Runs inside one quiet.sh window. Every bulk/echo cell runs on base (main), cur (M15-T56)
# and kcp-go v5, in rotating order; raw stdout and the host's RcvbufErrors delta are kept.
set -eu
DIR=${DIR:-/root/m15-t56}
ROUNDS=${ROUNDS:-5}
ECHO_SECS=${ECHO_SECS:-5}
MB=${MB:-512}
COMMIT=${COMMIT:-unknown}
RAWDIR=$DIR/raw
mkdir -p "$RAWDIR"
rm -f "$RAWDIR"/bulk-*.log "$RAWDIR"/echo-*.log "$RAWDIR/meta.tsv"
printf 'kind\tcrypt\tdata\tparity\tround\tvariant\trcvbuf_errors\n' >"$RAWDIR/meta.tsv"

udp_rcv() {
  awk '/^Udp:/ { n++; if (n == 1) { for (i = 1; i <= NF; i++) if ($i == "RcvbufErrors") col = i } else if (n == 2) print $col }' /proc/net/snmp
}

run_one() {
  kind=$1 crypt=$2 data=$3 parity=$4 round=$5 variant=$6
  log="$RAWDIR/$kind-$crypt-d$data-p$parity-$variant-r$round.log"
  before=$(udp_rcv)
  case $variant in
    main) bin=$DIR/bin/kcp-bench-base ;;
    opt) bin=$DIR/bin/kcp-bench-cur ;;
    go) bin=$DIR/bin/kcp-go-bench ;;
    *) echo "bad variant $variant" >&2; exit 1 ;;
  esac
  if [ "$kind" = bulk ]; then
    if [ "$variant" = go ]; then
      "$bin" bench bulk "$MB" 16384 "$crypt" "$data" "$parity" >"$log" 2>&1
    else
      "$bin" bulk "$MB" 16384 "$crypt" "$data" "$parity" >"$log" 2>&1
    fi
  else
    if [ "$variant" = go ]; then
      "$bin" bench echo "$ECHO_SECS" 64 "$crypt" "$data" "$parity" >"$log" 2>&1
    else
      "$bin" echo "$ECHO_SECS" 64 "$crypt" "$data" "$parity" >"$log" 2>&1
    fi
  fi || {
    echo "FAILED $kind $crypt $data $parity $variant round $round" >&2
    tail -5 "$log" >&2
    exit 1
  }
  after=$(udp_rcv)
  delta=$((after - before))
  echo "# rcvbuf_errors $delta" >>"$log"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$kind" "$crypt" "$data" "$parity" "$round" "$variant" "$delta" >>"$RAWDIR/meta.tsv"
  echo "# $kind $crypt $data/$parity $variant r$round rcvbuf+=$delta load=$(cut -d' ' -f1-3 /proc/loadavg)"
}

{
  echo "# window $(date -u +%FT%TZ): $(hostname), $(uname -sr), $(nproc) CPUs, $(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ *//'), load $(cut -d' ' -f1-3 /proc/loadavg), commit $COMMIT"
  echo "# kcp-bench bulk $MB MB / 16384 B; echo $ECHO_SECS s / 64 B / 64 in flight; $ROUNDS rounds; main and cur built with the same example source"
} >"$RAWDIR/run.log"

bulk_cells=("plain 0 0" "none 0 0" "aes 0 0" "none 10 3" "aes 10 3")
echo_cells=("plain 0 0" "none 0 0" "aes 0 0" "none 10 3" "aes 10 3")

for r in $(seq "$ROUNDS"); do
  case $(( (r - 1) % 3 )) in
    0) order="main opt go" ;;
    1) order="opt go main" ;;
    2) order="go main opt" ;;
  esac
  echo "# round $r order $order load $(cut -d' ' -f1-3 /proc/loadavg)" >>"$RAWDIR/run.log"
  for cell in "${bulk_cells[@]}"; do
    set -- $cell
    for variant in $order; do run_one bulk "$1" "$2" "$3" "$r" "$variant"; done
  done
  for cell in "${echo_cells[@]}"; do
    set -- $cell
    for variant in $order; do run_one echo "$1" "$2" "$3" "$r" "$variant"; done
  done
  echo "# round $r done $(date -u +%FT%TZ) load $(cut -d' ' -f1-3 /proc/loadavg)" >>"$RAWDIR/run.log"
done
echo "# window done $(date -u +%FT%TZ): load $(cut -d' ' -f1-3 /proc/loadavg)" >>"$RAWDIR/run.log"
