#!/bin/sh
cd /root/m15t13
for r in 1 2 3 4 5; do
  for v in base new; do
    for b in logregex regex captures; do echo "== round $r $v $b"; taskset -c 2 ./cb-$v $b; done
  done
done
