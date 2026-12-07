#!/bin/bash
# t20.sh: M13-T16 + M13-T17 measured: the HttpArena akio entry (event loops, epoll) on `baseline`,
# akio 547a80a8 (before T16/T17) against d1565ea0 (after), each plain and with PGO trained on
# `baseline` as in M13-T19, and viltrum. Builds take the shared lock; trainings and the A/B run under
# quiet.sh run, the A/B only once no workspace test run is left on the host.
set -u
T=/root/arena/t20; L=$T/log; mkdir -p $T/bin $T/prof $L
Q=/root/akio-bench/quiet.sh
step() { echo "$(date +%T) $*" >> $L/progress; }
bx() { docker exec t20b bash -c "$*"; }
build() { # rev, name, entry dir, extra RUSTFLAGS
  step "build $2"
  flock -s /root/bench.lock docker exec -w /t20/$3 -e CARGO_TARGET_DIR=/t20/target-$2 -e RUSTFLAGS="-C target-cpu=native $4" t20b cargo build --release > $L/build-$2.log 2>&1 \
    && cp $T/target-$2/release/httparena-akio $T/bin/$2 || { step "FAIL build $2"; exit 1; }
}

step builder
docker rm -f t20b >/dev/null 2>&1
docker run -d --name t20b -v $T:/t20 rust:1.99-bookworm sleep infinity >/dev/null
bx "rustup component add llvm-tools >/dev/null 2>&1; ls \$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata" > $L/builder.log 2>&1 || { step FAIL builder; exit 1; }

for r in old new; do
  build $r $r-plain entry-$r ""
  build $r $r-gen entry-$r-gen "-Cprofile-generate=/t20/prof/$r"
  rm -rf $T/prof/$r; mkdir -p $T/prof/$r
  step "train $r-gen"
  $Q run $T/train.sh $r-gen "LLVM_PROFILE_FILE=/t20/prof/$r/akio-%p.profraw" T19_EXIT_AFTER=30 >> $L/quiet.log 2>&1
  bx "ls -la /t20/prof/$r; \$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata merge -o /t20/prof/$r.profdata /t20/prof/$r/*.profraw" > $L/merge-$r.log 2>&1 || { step "FAIL merge $r"; exit 1; }
  build $r $r-pgo entry-$r "-Cprofile-use=/t20/prof/$r.profdata"
done

F=/root/arena/lesismal/frameworks
for v in old-plain old-pgo new-plain new-pgo; do
  n=akio-t20-$v; D=$F/$n; rm -rf $D; mkdir -p $D
  cp $T/bin/$v $D/httparena-akio
  printf 'FROM debian:bookworm-slim\nCOPY httparena-akio /usr/local/bin/httparena-akio\nENV AKIO_DEFAULT_SCHEDULING=event-loops\nENV MIMALLOC_ALLOW_THP=0\nEXPOSE 8080\nENTRYPOINT ["/usr/local/bin/httparena-akio"]\n' > $D/Dockerfile
  python3 -c "import json;m=json.load(open('$F/akio-evloop/meta.json'));m['display_name']='$n';m['tests']=['baseline'];m['description']='M13-T16/T17 measurement $v';json.dump(m,open('$D/meta.json','w'),indent=2)"
  docker build -q -t httparena-$n $D >> $L/images.log 2>&1 || { step "FAIL image $n"; exit 1; }
done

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
