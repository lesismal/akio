#!/bin/bash
# t19.sh: M13-T19, PGO and BOLT on the HttpArena akio entry (event loops, epoll), measured against
# the plain build and viltrum on `baseline`. Phases: builds (shared lock), trainings and the A/B
# (under quiet.sh run, exclusive). Everything lives in /root/arena/t19; the builder is a
# rust:1.99-bookworm container with bolt-16 (same glibc as the runtime image).
set -u
T=/root/arena/t19; L=$T/log; mkdir -p $T/bin $T/prof $L
Q=/root/akio-bench/quiet.sh
step() { echo "$(date +%T) $*" >> $L/progress; }
bx() { docker exec -w /t19/entry t19b bash -c "$*"; }

# --- 1. builder and the plain / instrumented builds -------------------------------------------
build() { # name, extra RUSTFLAGS
  step "build $1"
  flock -s /root/bench.lock docker exec -w /t19/entry -e CARGO_TARGET_DIR=/t19/target-$1 -e RUSTFLAGS="-C target-cpu=native -C link-arg=-Wl,--emit-relocs $2" t19b cargo build --release > $L/build-$1.log 2>&1 \
    && cp $T/target-$1/release/httparena-akio $T/bin/$1 || { step "FAIL build $1"; exit 1; }
}
if [ -z "${RESUME:-}" ]; then
step builder
docker rm -f t19b >/dev/null 2>&1
docker run -d --name t19b -v $T:/t19 rust:1.99-bookworm sleep infinity >/dev/null
bx "apt-get -qq update >/dev/null && apt-get -qq install -y bolt-16 >/dev/null && rustup component add llvm-tools >/dev/null 2>&1; ls /usr/bin/llvm-bolt-16" > $L/builder.log 2>&1 || { step FAIL builder; exit 1; }
build plain ""
build gen "-Cprofile-generate=/t19/prof/pgo -Cllvm-args=-runtime-counter-relocation"

fi
# --- 2. PGO training and the PGO build -------------------------------------------------------------
if [ -z "${RESUME:-}" ]; then
step "train gen"
$Q run $T/train.sh gen "LLVM_PROFILE_FILE=/t19/prof/pgo/akio-%m_%c.profraw" >> $L/quiet.log 2>&1
fi
if [ ! -f $T/bin/pgo ]; then
bx "ls -la /t19/prof/pgo; \$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata merge -o /t19/prof/merged.profdata /t19/prof/pgo/*.profraw" > $L/merge.log 2>&1 || { step "FAIL merge"; exit 1; }
build pgo "-Cprofile-use=/t19/prof/merged.profdata"

fi
# --- 3. BOLT: instrument, train, optimize ------------------------------------------------------------
for b in plain pgo; do
  step "bolt instrument $b"
  bx "llvm-bolt-16 /t19/bin/$b -instrument -instrumentation-file=/t19/prof/bolt-$b.fdata -instrumentation-sleep-time=5 -o /t19/bin/$b.inst" > $L/bolt-inst-$b.log 2>&1 || { step "FAIL bolt instrument $b"; exit 1; }
  step "train $b.inst"
  $Q run $T/train.sh $b.inst >> $L/quiet.log 2>&1
  step "bolt optimize $b"
  bx "llvm-bolt-16 /t19/bin/$b -data=/t19/prof/bolt-$b.fdata -reorder-blocks=ext-tsp -reorder-functions=hfsort+ -split-functions -split-all-cold -icf=1 -use-gnu-stack -dyno-stats -o /t19/bin/$b.bolt" > $L/bolt-opt-$b.log 2>&1 || { step "FAIL bolt optimize $b"; exit 1; }
done

# --- 4. entries and the A/B ------------------------------------------------------------------------
F=/root/arena/lesismal/frameworks
for v in plain pgo plain.bolt pgo.bolt; do
  n=akio-t19-${v/./-}; D=$F/$n; rm -rf $D; mkdir -p $D
  cp $T/bin/$v $D/httparena-akio
  printf 'FROM debian:bookworm-slim\nCOPY httparena-akio /usr/local/bin/httparena-akio\nENV AKIO_DEFAULT_SCHEDULING=event-loops\nENV MIMALLOC_ALLOW_THP=0\nEXPOSE 8080\nENTRYPOINT ["/usr/local/bin/httparena-akio"]\n' > $D/Dockerfile
  python3 -c "import json;m=json.load(open('$F/akio-evloop/meta.json'));m['display_name']='$n';m['tests']=['baseline'];m['description']='M13-T19 $v';json.dump(m,open('$D/meta.json','w'),indent=2)"
  docker build -q -t httparena-$n $D >> $L/images.log 2>&1 || { step "FAIL image $n"; exit 1; }
done
step "ab"
$Q run $T/ab.sh >> $L/quiet.log 2>&1
step done
