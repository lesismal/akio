#!/bin/sh
cd /root/m15t10
for r in 1 2 3; do
  for v in base new; do echo "== round $r $v"; taskset -c 2 ./cb-$v captures; done
done
