#!/bin/bash
# M15-T45: the two trees and the harness, from the repository to gpu51 and built there. Run it
# on the machine that has the git checkout (the repo root, branch team/TM1/M15-T45):
#
#   tools/on-host-build.sh
#
# base = 59b5b1ef2^ (the tree the hook was written against; not main), feat = 59b5b1ef2 (A312,
# on main). The same hub-bench.rs goes into both trees; the base copy's `hook` mode is replaced
# with a refusal, because the base tree has no HubConfig::on_stream_removed (the one harness
# difference). Builds `hub-bench` in release for both trees at $W/tb and $W/tf.
set -euo pipefail
REPO=$(git rev-parse --show-toplevel)
HOST=${HOST:-root@192.168.1.3}
W=${W:-/root/m15t45}
SSH=(ssh -i "$HOME/.ssh/id_ed25519_llm51" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null)
RS=(-a -e "ssh -i $HOME/.ssh/id_ed25519_llm51 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null")
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/base" "$T/feat"
git -C "$REPO" archive '59b5b1ef2^' | tar -x -C "$T/base"
git -C "$REPO" archive 59b5b1ef2 | tar -x -C "$T/feat"
for t in base feat; do
    cp "$REPO/crates/akio-media/examples/hub-bench.rs" "$T/$t/crates/akio-media/examples/hub-bench.rs"
done
python3 - "$T/base/crates/akio-media/examples/hub-bench.rs" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
old = '''    if mode == "hook" {
        let c = calls.clone();
        cfg.on_stream_removed = Some(Arc::new(move |_p: &str| {
            c.fetch_add(1, Ordering::Relaxed);
        }));
    }'''
new = '''    if mode == "hook" {
        // The base tree has no `on_stream_removed` (ADR-198, A312); the hook mode is feat-only.
        eprintln!("hub-bench: this tree has no on_stream_removed (the hook needs 59b5b1ef2)");
        std::process::exit(2);
    }'''
assert s.count(old) == 1
s = s.replace(old, new)
s = s.replace("    let calls = Arc::new(AtomicU64::new(0));\n",
              "    let calls = Arc::new(AtomicU64::new(0));\n    #[allow(unused_mut)]\n", 1)
open(p, 'w').write(s)
PY
"${SSH[@]}" "$HOST" "mkdir -p $W/base $W/feat $W/src $W/tools"
for t in base feat; do
    rsync "${RS[@]}" "$T/$t/" "$HOST:$W/$t/"
done
rsync "${RS[@]}" --exclude target --exclude .git --exclude .wd2law --exclude .cargo-home \
    "$REPO/" "$HOST:$W/src/"
rsync "${RS[@]}" "$REPO/bench/results/akio-hub-slot-2026-12-17/tools/" "$HOST:$W/tools/"
"${SSH[@]}" "$HOST" "git -C $W/src rev-parse HEAD 2>/dev/null > $W/src/COMMIT || true
cd $W/base && CARGO_TARGET_DIR=$W/tb /root/.cargo/bin/cargo build -q --release -p akio-media --example hub-bench
cd $W/feat && CARGO_TARGET_DIR=$W/tf /root/.cargo/bin/cargo build -q --release -p akio-media --example hub-bench
echo BUILD-OK"
