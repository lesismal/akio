#!/bin/bash
# Shares of the server CPUs' cycles by part, from the perf profiles of prof.sh.
cd /root/m15t01/prof
for n in echo64 plain pipe; do
  perf report -i $n.data --no-children --percent-limit 0 --stdio -g none --sort dso,sym 2>/dev/null | grep -v '^#' | grep -v '^$' |
  awk -v n=$n '
    { p=$1; sub("%","",p); line=$0 }
    line ~ /\[vdso\]/ { vdso+=p; next }
    line ~ /\[k\] (__)?io_|\[k\] [a-z_]*io_uring|\[k\] __io/ { kio+=p; next }
    line ~ /\[k\] (nft_|nf_|__nf_|expr_call|resolve_normal_ct|ipt_|nf_conntrack)/ { nf+=p; next }
    line ~ /\[k\] srso_/ { srso+=p; next }
    line ~ /\[k\]/ { kother+=p; next }
    line ~ /akio_uring::/ { uloop+=p; next }
    line ~ /akio_core::(conn|handler)|akio_buf::/ { uconn+=p; next }
    { uother+=p }
    END { printf "%s\tio_uring(k) %.2f\tnetfilter(k) %.2f\tsrso(k) %.2f\tother kernel %.2f\tloop(u) %.2f\tconn+buf(u) %.2f\tvdso %.2f\tother user %.2f\n", n, kio, nf, srso, kother, uloop, uconn, vdso, uother }'
done
