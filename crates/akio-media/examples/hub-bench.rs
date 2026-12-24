//! The hub's stream slots: publish + remove cycles, with and without `on_stream_removed`
//! (M15-T45; ADR-198, akit A312). One path per cycle, a publisher taken and dropped: the stream
//! leaves the hub's table once its publisher is gone, and with a hook set the hub calls it with
//! the path, once, outside its locks.
//!
//! ```text
//! hub-bench [cycles|hook] [seconds=1] [paths=1024]
//! ```
//!
//! `cycles`: no hook (the hook's `None` check only); `hook`: `HubConfig::on_stream_removed` set to
//! a counting hook. Prints the cycles per second (a publish and a removal each) and the hook's
//! calls. (The `hook` mode needs the tree with A312: `59b5b1ef2` and later.)

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use akio_media::av::{Codec, Track, Tracks};
use akio_media::hub::{Hub, HubConfig, PeerInfo};

fn tracks() -> Tracks {
    Arc::from(vec![
        Track::new(Codec::H264, vec![]),
        Track::new(Codec::Aac, vec![]),
    ])
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map_or("cycles", String::as_str);
    let secs: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
    let paths: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1024);
    let calls = Arc::new(AtomicU64::new(0));
    let mut cfg = HubConfig::default();
    if mode == "hook" {
        let c = calls.clone();
        cfg.on_stream_removed = Some(Arc::new(move |_p: &str| {
            c.fetch_add(1, Ordering::Relaxed);
        }));
    }
    let hub = Hub::new(cfg);
    let tr = tracks();
    let start = Instant::now();
    let mut n: u64 = 0;
    let mut i: usize = 0;
    while start.elapsed() < Duration::from_secs(secs) {
        let path = format!("s{}", i % paths);
        i = i.wrapping_add(1);
        let p = hub
            .publish(&path, tr.clone(), PeerInfo::default())
            .expect("publish");
        drop(p);
        n += 1;
    }
    let el = start.elapsed().as_secs_f64();
    println!(
        "hub-bench mode={mode} cycles={n} per_s={:.0} hook_calls={}",
        n as f64 / el,
        calls.load(Ordering::Relaxed)
    );
    hub.close();
}
