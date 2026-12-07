#!/bin/bash
# t19c.sh: M13-T19, the PGO training again with a build that exits normally, then t19.sh from the merge.
T=/root/arena/t19; L=$T/log
step() { echo "$(date +%T) $*" >> $L/progress; }
step "build gen (exits after T19_EXIT_AFTER)"
flock -s /root/bench.lock docker exec -w /t19/entry-gen -e CARGO_TARGET_DIR=/t19/target-gen -e RUSTFLAGS="-C target-cpu=native -C link-arg=-Wl,--emit-relocs -Cprofile-generate=/t19/prof/pgo" t19b cargo build --release > $L/build-gen.log 2>&1 \
  && cp $T/target-gen/release/httparena-akio $T/bin/gen || { step "FAIL build gen"; exit 1; }
rm -f $T/prof/pgo/*
step "train gen"
/root/akio-bench/quiet.sh run $T/train.sh gen "LLVM_PROFILE_FILE=/t19/prof/pgo/akio-%p.profraw" T19_EXIT_AFTER=30 >> $L/quiet.log 2>&1
RESUME=1 bash $T/t19.sh
