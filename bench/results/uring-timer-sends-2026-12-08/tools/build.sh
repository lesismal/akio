#!/bin/bash
# M15-T52: build the two servers of the A/B on the benchmark host, under /root/bench.lock.
#   b = main as it is; n = main with the patch (sends from loop timers on io_uring loops left
#   to the ring). Both get a `/delay/:ms` route in examples/http-bench.rs (HttpArena's `async`:
#   the reply waits on a loop timer, `Context::after`). Usage: build.sh <src.tar> <patch.diff>
set -e
W=/root/m15t52; T=$1; D=$2
exec 9>/root/bench.lock; flock 9
rm -rf $W/src-b $W/src-n; mkdir -p $W/src-b $W/src-n
tar -xf $T -C $W/src-b; tar -xf $T -C $W/src-n
(cd $W/src-n && patch -p1 < $D)
for s in b n; do
  perl -0pi -e 's#(\n\s*\.get\("/json")#\n            .get("/delay/:ms", |ctx: &mut Context| {\n                let ms: u64 = ctx.param("ms").and_then(|m| m.parse().ok()).unwrap_or(0);\n                ctx.after(std::time::Duration::from_millis(ms), move |d| {\n                    d.respond(akio_http::Response::text(200, "ok"))\n                });\n            })$1#' $W/src-$s/crates/akio-http/examples/http-bench.rs
  grep -q '/delay/:ms' $W/src-$s/crates/akio-http/examples/http-bench.rs
done
for s in b n; do
  (cd $W/src-$s && CARGO_TARGET_DIR=$W/t$s ~/.cargo/bin/cargo build -q --release -p akio-http --example http-bench)
done
ls -la $W/tb/release/examples/http-bench $W/tn/release/examples/http-bench
echo built > $W/built
