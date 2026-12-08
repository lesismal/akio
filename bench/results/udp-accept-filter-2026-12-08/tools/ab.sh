#!/bin/bash
# M15-T03 same-run A/B of the UDP accept filter (ADR-178), main as it is, alternating order each
# round, a fresh server per run. Server: 4 I/O threads on CPUs 0-3 (bound sockets: one). Load on
# CPUs 4-11. Sets (SETS="echo peer fresh flood quic" by default):
#   echo   datagram listener 64 B echo, epoll and io_uring x filter none/allow/lookup;
#          echo-bench 64 sockets x 64 B, 8 threads
#   peer   per-peer listener that closes each peer after its echo (every exchange a new peer),
#          filter none/allow/lookup, and a bound socket (bind_udp / bind_udp_filtered allow);
#          echo-bench as above
#   fresh  per-peer, new-peer rate from short-lived client ports (a fresh socket per exchange),
#          8 threads, filter none/lookup
#   flood  refused peers: a flood of 64 B from 64 sockets, 12 threads on CPUs 4-15, against a
#          server of 2 I/O threads on CPUs 0-1 (so it saturates); per-peer listener with a
#          refusing lookup filter (deny) against main's per-peer open-and-close (refuse, none)
#   sink   a datagram listener that only counts (kind sink), 1 I/O thread on CPU 0, under
#          the flood (12 threads); epoll and io_uring x filter none/allow/lookup/deny: the
#          receive path's capacity and the filter's cost per datagram, refusals included
#   quic   quic-bench handshakes (8 in flight, in-process client on CPUs 4-11, server on 0-3 is
#          not separable: the whole process runs on 0-11), QB_FILTER none / allow
# Output (ab.tsv): set variant round rate server-CPU-us-per-unit extra loadavg; flood's rate is
# datagrams received/s (sent - kernel drops) and its CPU is per datagram received
W=/root/m15t03; O=$W/ab${TAG}; rm -rf $O; mkdir -p $O
ROUNDS=${ROUNDS:-5} SECS=${SECS:-10} SETS=${SETS:-"echo peer fresh flood quic"}
B=$W/t/release
exec 9>/root/bench.lock; flock 9
ulimit -n 200000
{ date -Is; uname -a; uptime; ps -eo pcpu,args --sort=-pcpu | head -6; } > $O/env.txt
HZ=$(getconf CLK_TCK)
cpu() { awk '{print $14+$15}' /proc/$1/stat; }
drops() { awk '/^Udp:/{n++; if(n==2) print $6}' /proc/net/snmp; } # RcvbufErrors
PORT=7700
start() { # kind threads backend filter
  PORT=$((PORT+1)); A=127.0.0.1:$PORT
  taskset -c ${SCPU:-0-3} $B/examples/udp-filter-bench serve $1 $A $2 $3 $4 > $O/srv.out 2>&1 & P=$!
  sleep 1; }
stopsrv() { kill $P; wait $P 2>/dev/null; }
last() { tail -1 $O/srv.out; }
row() { printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@" "$(cut -d' ' -f1 /proc/loadavg)" | tee -a $O/ab.tsv; }
echo_run() { # set variant round kind threads backend filter
  start $4 $5 $6 $7
  taskset -c 4-11 $B/echo-bench $A 8 64 1 4 udp > /dev/null 2>&1
  local c0=$(cpu $P) s0=($(last))
  local out=$(taskset -c 4-11 $B/echo-bench $A 64 64 $SECS 8 udp 2>&1)
  local c1=$(cpu $P) s1=($(last)); stopsrv
  local v=$(echo "$out" | awk '{for(i=2;i<=NF;i++) if($i=="req/s") print int($(i-1))}' | head -1)
  local lost=$(echo "$out" | grep -o 'lost=[0-9]*')
  local us=$(awk -v a=$c0 -v b=$c1 -v v=${v:-0} -v s=$SECS -v hz=$HZ 'BEGIN{ if (v>0) printf "%.4f", (b-a)*1e6/hz/(v*s); else print "NA"}')
  row $1 $2 $3 ${v:-FAILED} $us "$lost opened=$((s1[1]-s0[1]))"
}
fresh_run() { # variant round filter
  start peer 4 epoll $3
  local c0=$(cpu $P) s0=($(last))
  local out=$(taskset -c 4-11 $B/examples/udp-filter-bench newpeer $A 8 $SECS 2>&1)
  local c1=$(cpu $P) s1=($(last)); stopsrv
  local v=$(echo "$out" | awk '{print int($2)}')
  local us=$(awk -v a=$c0 -v b=$c1 -v v=${v:-0} -v s=$SECS -v hz=$HZ 'BEGIN{ if (v>0) printf "%.4f", (b-a)*1e6/hz/(v*s); else print "NA"}')
  row fresh $1 $2 ${v:-FAILED} $us "$(echo "$out" | grep -o 'lost=[0-9]*') opened=$((s1[1]-s0[1]))"
}
flood_run() { # variant round kind filter [backend [set]]
  SCPU=${FCPU:-0-1} start $3 ${FT:-2} ${5:-epoll} $4
  taskset -c 4-15 $B/examples/udp-filter-bench flood $A 12 64 1 > /dev/null 2>&1
  sleep 1
  local c0=$(cpu $P) s0=($(last)) d0=$(drops)
  local out=$(taskset -c 4-15 $B/examples/udp-filter-bench flood $A 12 64 $SECS 2>&1)
  local c1=$(cpu $P) s1=($(last)) d1=$(drops); stopsrv
  # handled: peers opened (refuse) + datagrams filtered (deny), per second of the server's clock;
  # received: what the server took off its sockets = sent - kernel receive-buffer drops
  local n=$(( s1[1]+s1[2]-s0[1]-s0[2] ))
  local hand=$(awk -v t0=${s0[0]} -v t1=${s1[0]} -v n=$n 'BEGIN{printf "%d", n/(t1-t0)}')
  local sent=$(echo "$out" | awk '{print int($2)}')
  local recv=$(awk -v s=$sent -v d=$((d1-d0)) -v t=$SECS 'BEGIN{printf "%d", (s*t-d)/t}')
  local us=$(awk -v a=$c0 -v b=$c1 -v r=$recv -v t=$SECS -v hz=$HZ 'BEGIN{ if (r>0) printf "%.4f", (b-a)*1e6/hz/(r*t); else print "NA"}')
  row ${6:-flood} $1 $2 $recv $us "handled/s=$hand sent/s=$sent kdrops=$((d1-d0)) cpu=$(awk -v a=$c0 -v b=$c1 -v hz=$HZ -v s=$SECS 'BEGIN{printf "%.2f", (b-a)/hz/s}')"
}
quic_run() { # variant round
  local f=none; [ $1 = allow ] && f=allow
  local out=$(QB_FILTER=$f taskset -c 0-11 $B/examples/quic-bench handshakes $SECS 8 2>&1)
  local v=$(echo "$out" | awk '/^handshakes/{for(i=1;i<=NF;i++) if($i ~ /\/s$/) {sub("/s","",$i); print int($i)}}' | head -1)
  row quic $1 $2 ${v:-FAILED} NA "$(echo "$out" | grep -o '([0-9]* failed')"
}
rot() { # round n -> rotation offset
  echo $(( ($1 - 1) % $2 )); }
for r in $(seq $ROUNDS); do
  for set in $SETS; do
    case $set in
      echo) V=("epoll-none dgram 4 epoll none" "epoll-allow dgram 4 epoll allow" "epoll-lookup dgram 4 epoll lookup" "uring-none dgram 4 uring none" "uring-allow dgram 4 uring allow" "uring-lookup dgram 4 uring lookup");;
      peer) V=("peer-none peer 4 epoll none" "peer-allow peer 4 epoll allow" "peer-lookup peer 4 epoll lookup" "bound-none bound 1 epoll none" "bound-allow bound 1 epoll allow");;
      fresh) V=("none none" "lookup lookup");;
      flood) V=("refuse refuse none" "deny peer deny");;
      quic) V=("none" "allow");;
      sink) V=("epoll-none none epoll" "epoll-allow allow epoll" "epoll-lookup lookup epoll" "epoll-deny deny epoll" "uring-none none uring" "uring-allow allow uring" "uring-lookup lookup uring" "uring-deny deny uring");;
    esac
    n=${#V[@]}; k0=$(rot $r $n)
    for i in $(seq 0 $((n-1))); do
      v=(${V[$(( (i + k0) % n ))]})
      case $set in
        echo|peer) echo_run $set ${v[0]} $r ${v[1]} ${v[2]} ${v[3]} ${v[4]};;
        fresh) fresh_run ${v[0]} $r ${v[1]};;
        flood) flood_run ${v[0]} $r ${v[1]} ${v[2]};;
        quic) quic_run ${v[0]} $r;;
        sink) FT=1 FCPU=0 flood_run ${v[0]} $r sink ${v[1]} ${v[2]} sink;;
      esac
    done
  done
done
echo done > $O/done
