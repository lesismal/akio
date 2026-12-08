#!/bin/bash
# t23.sh: M13-T23, PGO trained on a mix of HttpArena profiles. The HttpArena akio entry (event loops,
# epoll, fat LTO, target-cpu=native) at akio $REV, built plain, with PGO trained on `baseline` alone
# (as M13-T19), and with PGO trained on 17 profiles (counts as they are, and each profile weighted
# about equally), measured on 13 profiles in a same-run A/B. Builds take the shared lock; trainings
# and the A/B run under quiet.sh run, the A/B only once no workspace test run is left on the host.
set -u
T=/root/arena/t23; L=$T/log; mkdir -p $T/bin $T/prof $L
F=/root/arena/lesismal/frameworks
Q=/root/akio-bench/quiet.sh
TRAIN="baseline pipelined limited-conn async json-comp json-tls static-tls baseline-h2 static-h2 baseline-h2c json-h2c baseline-h3 static-h3 unary-grpc unary-grpc-tls echo-ws echo-ws-pipeline"
step() { echo "$(date +%T) $*" >> $L/progress; }
bx() { docker exec t23b bash -c "$*"; }
build() { # name, entry dir, extra RUSTFLAGS
  step "build $1"
  flock -s /root/bench.lock docker exec -w /t23/$2 -e CARGO_TARGET_DIR=/t23/target-$1 -e RUSTFLAGS="-C target-cpu=native $3" t23b cargo build --release > $L/build-$1.log 2>&1 \
    && cp $T/target-$1/release/httparena-akio $T/bin/$1 || { step "FAIL build $1"; exit 1; }
}
entry() { # name, tests (space-separated), description
  local n=akio-t23-$1 D=$F/akio-t23-$1
  rm -rf $D; mkdir -p $D; cp $T/bin/$1 $D/httparena-akio
  printf 'FROM debian:bookworm-slim\nCOPY httparena-akio /usr/local/bin/httparena-akio\nENV AKIO_DEFAULT_SCHEDULING=event-loops\nENV MIMALLOC_ALLOW_THP=0\nEXPOSE 8080 8081 8082 8443 8443/udp\nENTRYPOINT ["/usr/local/bin/httparena-akio"]\n' > $D/Dockerfile
  python3 -c "import json,sys;m=json.load(open('$F/akio-evloop/meta.json'));m['display_name']='$n';m['tests']=sys.argv[1].split();m['description']='M13-T23 $3';json.dump(m,open('$D/meta.json','w'),indent=2)" "$2"
  docker build -q -t httparena-$n $D >> $L/images.log 2>&1 || { step "FAIL image $n"; exit 1; }
}

step "entries"
rm -rf $T/src $T/entry $T/entry-gen; mkdir -p $T/src; tar xzf $T/akio.tgz -C $T/src
for e in entry entry-gen; do
  mkdir -p $T/$e; cp -r $F/akio-evloop/src $F/akio-evloop/Cargo.toml $T/$e/; cp -r $T/src $T/$e/akio-src
done
python3 - $T/entry-gen/src/main.rs $T/writer.rs <<'EOF' || { step "FAIL patch"; exit 1; }
import sys
p, w = sys.argv[1], sys.argv[2]
s = open(p).read(); k = "fn main() -> std::io::Result<()> {\n"
assert s.count(k) == 1
open(p, "w").write(s.replace(k, k + "    t23_profile_writer();\n") + open(w).read())
EOF

step builder
docker rm -f t23b >/dev/null 2>&1
docker run -d --name t23b -v $T:/t23 rust:1.99-bookworm sleep infinity >/dev/null
bx "rustup component add llvm-tools >/dev/null 2>&1; ls \$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata" > $L/builder.log 2>&1 || { step FAIL builder; exit 1; }
build plain entry ""
build gen entry-gen "-Cprofile-generate=/t23/prof/unused"
entry gen "$TRAIN" "instrumented"

step "train base"
$Q run $T/train.sh base 20s baseline >> $L/quiet.log 2>&1
step "train mix"
$Q run $T/train.sh mix 10s $TRAIN >> $L/quiet.log 2>&1
step "merge"
bx "bash /t23/merge.sh" > $L/merge.log 2>&1 || { step "FAIL merge"; exit 1; }
for v in base mix mixeq; do build pgo-$v entry "-Cprofile-use=/t23/prof/$v.profdata"; done

M=$(cat $T/measure)
for v in plain pgo-base pgo-mix pgo-mixeq; do entry $v "$M" "$v"; done

# The A/B waits for a quiet host: no workspace test run, load below 1.5, for two minutes running.
step "waiting for a quiet host"
q=0
for i in $(seq 1 720); do
  if ! pgrep -f "cargo test" >/dev/null && awk '{exit !($1 < 1.5)}' /proc/loadavg; then q=$((q+1)); else q=0; fi
  [ $q -ge 4 ] && break
  sleep 30
done
[ $q -ge 4 ] || { step "FAIL host never quiet (6 h)"; exit 1; }
step "ab"
$Q run $T/ab.sh >> $L/quiet.log 2>&1
step done
