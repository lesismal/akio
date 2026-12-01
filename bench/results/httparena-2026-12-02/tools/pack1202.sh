#!/bin/bash
# pack1202.sh ROUNDS...  (e.g. "1 2" or "1 2 3"): parse the rerun's logs and score them.
D=/root/arena/ha1202
rm -rf $D/pack; mkdir -p $D/pack
L=""; T=""
for r in "$@"; do L="$L /root/arena/logs/ha1202-r$r"; T="$T r$r"; done
python3 $D/tools/parse.py $D/pack $L || { echo PARSEFAIL; exit 1; }
cd /root/arena/lesismal/scripts || exit 1
for t in $T median; do
  python3 $D/tools/composite.py $D/pack/results-$t akio-steal akio-evloop aegon viltrum ntex dusty actix fib > $D/pack/composite-$t.json || echo FAIL $t
done
cp $D/pack/results-median/points.json $D/pack/points-median.json 2>/dev/null || echo NOPOINTS
ls $D/pack
