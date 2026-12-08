#!/bin/bash
# merge.sh: in the builder. For every training profile, the newest whole file of each process (two per
# process, written in turn), merged into prof/<run>/<profile>.profdata; then
#   base.profdata  = the `baseline` run alone;
#   mix.profdata   = every profile of the mix run, counts as they are (busy profiles weigh most);
#   mixeq.profdata = the same, each profile weighted so its hottest function counts about as much as
#                    the busiest profile's (integer weights, 1..1000).
set -eu
P=$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata
R=/t23/prof
one() { # dir -> dir.profdata
  local d=$1 fs=()
  for s in $(ls $d/*.profraw 2>/dev/null | sed -E 's/.*akio-([0-9]+)-[01]\.profraw/\1/' | sort -u); do
    for f in $(ls -t $d/akio-$s-*.profraw); do
      if $P show $f >/dev/null 2>&1; then fs+=($f); break; fi
    done
  done
  [ ${#fs[@]} -gt 0 ] || { echo "no profile in $d"; return 1; }
  $P merge -o $d.profdata "${fs[@]}"
  echo "$d: ${#fs[@]} processes, max $($P show $d.profdata | awk -F': ' '/Maximum function count/{print $2}')"
}
one $R/base/baseline
cp $R/base/baseline.profdata $R/base.profdata
ps=(); for d in $R/mix/*/; do d=${d%/}; one $d && ps+=($d.profdata); done
$P merge -o $R/mix.profdata "${ps[@]}"
top=0; declare -A mx
for f in "${ps[@]}"; do m=$($P show $f | awk -F': ' '/Maximum function count/{print $2}'); mx[$f]=$m; [ $m -gt $top ] && top=$m; done
w=(); for f in "${ps[@]}"; do x=$(( (top + mx[$f] / 2) / mx[$f] )); [ $x -lt 1 ] && x=1; [ $x -gt 1000 ] && x=1000; echo "weight $x $f"; w+=(--weighted-input=$x,$f); done
$P merge -o $R/mixeq.profdata "${w[@]}"
ls -la $R/*.profdata
