//! Loads for the M15-T44 benchmark, using only API that predates the batch, so the same file
//! builds in base, feat and cur.
//!
//! `media-roles-bench <mode> <args>`:
//! - `rtmp-fanout <rtmp_port> <players> <secs> <server_pid> [rate]` — an RTMP push of a synthetic
//!   stream and `players` RTMP pulls (delivered packets/s and the server's CPU per delivered
//!   packet);
//! - `rtmp-push <rtmp_port> <stats_port> <secs> <server_pid> [rate]` — an RTMP push's send rate
//!   (messages/s the server's hub received; the load's CPU per message);
//! - `srt-push <srt_port> <stats_port> <secs> <server_pid> [rate]` — an SRT push (SRT packets
//!   sent/s and the load's CPU per packet);
//! - `hls <http_port> <secs> <server_pid> <prefix> <formats> [threads]` — HLS playlist and
//!   segment requests (`formats` is `ts`, `fmp4` or `ts,fmp4`);
//! - `rtsp <rtsp_port> <secs> <server_pid> [threads]` — RTSP DESCRIBE requests (with a query);
//! - `rtmp-start <rtmp_port> <secs> <server_pid> [workers]` — RTMP publish starts (each arms the
//!   server's start deadline, never fired);
//! - `whep <http_port> <secs> <server_pid> [threads]` — WHEP offers (201s; the wait time when
//!   the server holds them for a publisher).
//!
//! Each mode prints one line:
//! `media-roles-bench mode=<m> units=<n> seconds=<s> rate=<n/s> server-cpu-us=<x>
//! load-cpu-us=<y> errors=<e> [extras]`. `cpu-us` is CPU per unit (server process or this
//! process's threads); `rate` is units per second. Warm-up is done before the CPU snapshots.

#[path = "media_roles_common/mod.rs"]
mod common;

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use akio::Engine;
use akio_media::{
    Hub,
    rtmp::client::{self, ClientState, RtmpClientConfig},
    srt::{self, Config as SrtPushConfig},
};

use common::{
    HttpClient, OFFER, Pace, Producer, RtspClient, playlist_uris, proc_ticks, resolve_uri,
    self_ticks, sum_packets, wait_for,
};

fn addr(port: u16) -> SocketAddr {
    format!("127.0.0.1:{port}").parse().unwrap()
}

fn arg(i: usize, default: &str) -> String {
    std::env::args()
        .nth(i)
        .unwrap_or_else(|| default.to_owned())
}

fn arg_u<T: std::str::FromStr>(i: usize, default: T) -> T {
    std::env::args()
        .nth(i)
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

fn pace(rate: u32) -> Pace {
    if rate == 0 {
        Pace::Unpaced
    } else {
        Pace::PerSecond(rate)
    }
}

fn client_engine(tcp: usize, udp: bool) -> Engine {
    let mut b = Engine::builder().client_threads(tcp);
    if udp {
        b = b.udp_client_threads(1);
    }
    let e = b.build().unwrap();
    e.start().unwrap();
    e
}

fn main() {
    let mode = arg(1, "rtmp-fanout");
    let r = match mode.as_str() {
        "rtmp-fanout" => rtmp_fanout(),
        "rtmp-push" => rtmp_push(),
        "srt-push" => srt_push(),
        "hls" => hls(),
        "rtsp" => rtsp(),
        "rtmp-start" => rtmp_start(),
        "whep" => whep(),
        _ => {
            eprintln!("unknown mode {mode}");
            std::process::exit(2);
        }
    };
    println!("{r}");
}

struct Stat {
    mode: &'static str,
    units: u64,
    seconds: f64,
    server_cpu_us: f64,
    load_cpu_us: f64,
    errors: u64,
    extras: String,
}

impl std::fmt::Display for Stat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "media-roles-bench mode={} units={} seconds={:.3} rate={:.1} server-cpu-us={:.3} load-cpu-us={:.3} errors={}",
            self.mode,
            self.units,
            self.seconds,
            if self.seconds > 0.0 {
                self.units as f64 / self.seconds
            } else {
                0.0
            },
            self.server_cpu_us,
            self.load_cpu_us,
            self.errors
        )?;
        if !self.extras.is_empty() {
            write!(f, " {}", self.extras)?;
        }
        Ok(())
    }
}

/// (units, seconds, server ticks, load ticks, errors)
fn measure(
    secs: u64,
    server_pid: u32,
    f: impl FnOnce() -> (u64, u64),
) -> (u64, f64, u64, u64, u64) {
    let t0 = Instant::now();
    let (s0, l0) = (proc_ticks(server_pid), self_ticks());
    let (units, errors) = f();
    let el = t0.elapsed().as_secs_f64();
    let (s1, l1) = (proc_ticks(server_pid), self_ticks());
    (
        units,
        if el > 0.0 { el } else { secs as f64 },
        s1.saturating_sub(s0),
        l1.saturating_sub(l0),
        errors,
    )
}

fn rtmp_fanout() -> Stat {
    let port = arg_u(2, 1935u16);
    let players = arg_u(3, 100usize);
    let secs = arg_u(4, 2u64);
    let server_pid = arg_u(5, 0u32);
    let rate = arg_u(6, 0u32);
    let engine = client_engine(8, false);
    let source_hub = Hub::default();
    let players_hub = Hub::default();
    let url = format!("rtmp://127.0.0.1:{port}/live/cam");
    let mut errors = 0u64;
    let mut clients = Vec::new();
    for i in 0..players {
        match client::pull(
            &engine,
            &url,
            &players_hub,
            &format!("p{i}"),
            RtmpClientConfig::default(),
        ) {
            Ok(c) => clients.push(c),
            Err(_) => errors += 1,
        }
    }
    let producer = Producer::spawn(source_hub.clone(), "src", pace(rate));
    let pusher = match client::push(
        &engine,
        &url,
        &source_hub,
        "src",
        RtmpClientConfig::default(),
    ) {
        Ok(c) => Some(c),
        Err(_) => {
            errors += 1;
            None
        }
    };
    if !wait_for("players receiving", 10, || {
        sum_packets(&players_hub, "p") > 0
    }) {
        errors += 1;
    }
    thread::sleep(Duration::from_millis(500));
    let (units, seconds, s, l, e) = measure(secs, server_pid, || {
        let before = sum_packets(&players_hub, "p");
        thread::sleep(Duration::from_secs(secs));
        let after = sum_packets(&players_hub, "p");
        let mut errors = 0u64;
        if pusher.as_ref().is_some_and(|p| p.is_closed()) {
            errors += 1;
        }
        (after.saturating_sub(before), errors)
    });
    if let Some(p) = &pusher {
        p.close();
    }
    for c in &clients {
        c.close();
    }
    drop(producer);
    Stat {
        mode: "rtmp-fanout",
        units,
        seconds,
        server_cpu_us: common::us_per(units, s),
        load_cpu_us: common::us_per(units, l),
        errors: errors + e,
        extras: format!("players={players} source-rate={rate}"),
    }
}

fn rtmp_push() -> Stat {
    let port = arg_u(2, 1935u16);
    let stats_port = arg_u(3, 8081u16);
    let secs = arg_u(4, 2u64);
    let server_pid = arg_u(5, 0u32);
    let rate = arg_u(6, 0u32);
    let engine = client_engine(1, false);
    let source_hub = Hub::default();
    let url = format!("rtmp://127.0.0.1:{port}/live/cam");
    let mut errors = 0u64;
    let pusher = match client::push(
        &engine,
        &url,
        &source_hub,
        "src",
        RtmpClientConfig::default(),
    ) {
        Ok(c) => Some(c),
        Err(_) => {
            errors += 1;
            None
        }
    };
    let producer = Producer::spawn(source_hub, "src", pace(rate));
    let stats_addr = addr(stats_port);
    if !wait_for("server stream", 10, || {
        common::stats(stats_addr)
            .ok()
            .and_then(|m| m.get("live/cam").copied())
            .is_some_and(|(packets, publishing, _)| publishing && packets > 0)
    }) {
        errors += 1;
    }
    thread::sleep(Duration::from_millis(300));
    let (units, seconds, s, l, e) = measure(secs, server_pid, || {
        let before = common::stats(stats_addr)
            .ok()
            .and_then(|m| m.get("live/cam").map(|x| x.0))
            .unwrap_or(0);
        thread::sleep(Duration::from_secs(secs));
        let after = common::stats(stats_addr)
            .ok()
            .and_then(|m| m.get("live/cam").map(|x| x.0))
            .unwrap_or(0);
        (after.saturating_sub(before), 0)
    });
    if let Some(p) = &pusher {
        p.close();
    }
    drop(producer);
    Stat {
        mode: "rtmp-push",
        units,
        seconds,
        server_cpu_us: common::us_per(units, s),
        load_cpu_us: common::us_per(units, l),
        errors: errors + e,
        extras: format!("source-rate={rate}"),
    }
}

fn srt_push() -> Stat {
    let port = arg_u(2, 9000u16);
    let stats_port = arg_u(3, 8081u16);
    let secs = arg_u(4, 2u64);
    let server_pid = arg_u(5, 0u32);
    let rate = arg_u(6, 0u32);
    let engine = client_engine(1, true);
    let source_hub = Hub::default();
    let mut errors = 0u64;
    let push = match srt::push(
        &engine,
        addr(port),
        SrtPushConfig::default().stream_id("#!::r=live/cam,m=publish"),
        &source_hub,
        "src",
    ) {
        Ok(p) => Some(p),
        Err(_) => {
            errors += 1;
            None
        }
    };
    if let Some(p) = &push {
        if !wait_for("srt connected", 10, || p.is_connected()) {
            errors += 1;
        }
    }
    let producer = Producer::spawn(source_hub, "src", pace(rate));
    let stats_addr = addr(stats_port);
    if !wait_for("srt stream", 10, || {
        push.as_ref().is_some_and(|p| p.stats().packets_sent > 0)
            && common::stats(stats_addr)
                .ok()
                .and_then(|m| m.get("live/cam").copied())
                .is_some_and(|(packets, publishing, _)| publishing && packets > 0)
    }) {
        errors += 1;
    }
    thread::sleep(Duration::from_millis(300));
    let (units, seconds, s, l, e) = measure(secs, server_pid, || {
        let p = push.as_ref().unwrap();
        let before = p.stats();
        thread::sleep(Duration::from_secs(secs));
        let after = p.stats();
        (
            after.packets_sent.saturating_sub(before.packets_sent),
            after
                .packets_send_drop
                .saturating_sub(before.packets_send_drop),
        )
    });
    let drops = e;
    let drops_total = {
        let p = push.as_ref().unwrap();
        p.stats().packets_send_drop
    };
    if let Some(p) = &push {
        p.close();
    }
    drop(producer);
    Stat {
        mode: "srt-push",
        units,
        seconds,
        server_cpu_us: common::us_per(units, s),
        load_cpu_us: common::us_per(units, l),
        errors,
        extras: format!("source-rate={rate} send-drop={drops} send-drop-total={drops_total}"),
    }
}

fn hls() -> Stat {
    let port = arg_u(2, 8080u16);
    let secs = arg_u(3, 2u64);
    let server_pid = arg_u(4, 0u32);
    let prefix = arg(5, "");
    let formats_s = arg(6, "ts");
    let threads = arg_u(7, 4usize);
    let formats: Arc<Vec<String>> = Arc::new(
        formats_s
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect(),
    );
    let base = format!("{prefix}/live/cam/index.m3u8");
    let addr = addr(port);
    let stop = Arc::new(AtomicBool::new(false));
    let go = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicUsize::new(0));
    let reqs = Arc::new(AtomicU64::new(0));
    let playlists = Arc::new(AtomicU64::new(0));
    let segments = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::new();
    for _ in 0..threads {
        let (base, formats, stop, go, ready, reqs, playlists, segments, errors) = (
            base.clone(),
            formats.clone(),
            stop.clone(),
            go.clone(),
            ready.clone(),
            reqs.clone(),
            playlists.clone(),
            segments.clone(),
            errors.clone(),
        );
        handles.push(thread::spawn(move || {
            let mut http = HttpClient::new(addr);
            let mut ok = true;
            for f in formats.iter() {
                let pl = if f == "fmp4" {
                    format!("{base}?format=fmp4")
                } else {
                    base.clone()
                };
                let mut found = false;
                let end = Instant::now() + Duration::from_secs(8);
                while Instant::now() < end {
                    match http.request("GET", &pl, None, &[]) {
                        Ok((200, body))
                            if !playlist_uris(&String::from_utf8_lossy(&body)).is_empty() =>
                        {
                            found = true;
                            break;
                        }
                        _ => thread::sleep(Duration::from_millis(50)),
                    }
                }
                if !found {
                    ok = false;
                }
            }
            if !ok {
                errors.fetch_add(1, Ordering::Relaxed);
            }
            ready.fetch_add(1, Ordering::Relaxed);
            while !go.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(5));
            }
            while !stop.load(Ordering::Acquire) {
                for f in formats.iter() {
                    let pl = if f == "fmp4" {
                        format!("{base}?format=fmp4")
                    } else {
                        base.clone()
                    };
                    match http.request("GET", &pl, None, &[]) {
                        Ok((200, body)) => {
                            reqs.fetch_add(1, Ordering::Relaxed);
                            playlists.fetch_add(1, Ordering::Relaxed);
                            let uris = playlist_uris(&String::from_utf8_lossy(&body));
                            if let Some(uri) = uris.last() {
                                let seg = resolve_uri(&pl, uri);
                                match http.request("GET", &seg, None, &[]) {
                                    Ok((200, _)) => {
                                        reqs.fetch_add(1, Ordering::Relaxed);
                                        segments.fetch_add(1, Ordering::Relaxed);
                                    }
                                    _ => {
                                        reqs.fetch_add(1, Ordering::Relaxed);
                                        errors.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                        }
                        _ => {
                            reqs.fetch_add(1, Ordering::Relaxed);
                            playlists.fetch_add(1, Ordering::Relaxed);
                            errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }));
    }
    wait_for("hls playlists", 10, || {
        ready.load(Ordering::Relaxed) == threads || stop.load(Ordering::Relaxed)
    });
    go.store(true, Ordering::Release);
    let (units, seconds, s, l, e) = measure(secs, server_pid, || {
        thread::sleep(Duration::from_secs(secs));
        stop.store(true, Ordering::Release);
        (reqs.load(Ordering::Relaxed), 0)
    });
    for h in handles {
        let _ = h.join();
    }
    Stat {
        mode: "hls",
        units,
        seconds,
        server_cpu_us: common::us_per(units, s),
        load_cpu_us: common::us_per(units, l),
        errors: errors.load(Ordering::Relaxed) + e,
        extras: format!(
            "prefix={prefix} formats={formats_s} threads={threads} playlists={} segments={}",
            playlists.load(Ordering::Relaxed),
            segments.load(Ordering::Relaxed)
        ),
    }
}

fn rtsp() -> Stat {
    let port = arg_u(2, 8554u16);
    let secs = arg_u(3, 2u64);
    let server_pid = arg_u(4, 0u32);
    let threads = arg_u(5, 4usize);
    let addr = addr(port);
    let uri = format!("rtsp://127.0.0.1:{port}/live/cam?token=T");
    let mut warm = RtspClient::new(addr);
    let mut errors = 0u64;
    if !wait_for("rtsp describe", 10, || {
        matches!(warm.describe(&uri), Ok(200))
    }) {
        errors += 1;
    }
    let stop = Arc::new(AtomicBool::new(false));
    let reqs = Arc::new(AtomicU64::new(0));
    let errs = Arc::new(AtomicU64::new(0));
    let threads = threads.max(1);
    let mut handles = Vec::new();
    for _ in 0..threads {
        let (stop, reqs, errs, uri) = (stop.clone(), reqs.clone(), errs.clone(), uri.clone());
        handles.push(thread::spawn(move || {
            let mut client = RtspClient::new(addr);
            while !stop.load(Ordering::Acquire) {
                match client.describe(&uri) {
                    Ok(200) => {
                        reqs.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        errs.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }
    let (units, seconds, s, l, e) = measure(secs, server_pid, || {
        thread::sleep(Duration::from_secs(secs));
        stop.store(true, Ordering::Release);
        (reqs.load(Ordering::Relaxed), 0)
    });
    for h in handles {
        let _ = h.join();
    }
    Stat {
        mode: "rtsp",
        units,
        seconds,
        server_cpu_us: common::us_per(units, s),
        load_cpu_us: common::us_per(units, l),
        errors: errors + errors_load(&errs) + e,
        extras: format!("threads={threads}"),
    }
}

fn errors_load(c: &AtomicU64) -> u64 {
    c.load(Ordering::Relaxed)
}

fn rtmp_start() -> Stat {
    let port = arg_u(2, 1935u16);
    let secs = arg_u(3, 2u64);
    let server_pid = arg_u(4, 0u32);
    let workers = arg_u(5, 4usize).max(1);
    let engine = Arc::new(client_engine(8, false));
    let source_hub = Hub::default();
    let producer = Producer::spawn(source_hub.clone(), "src", Pace::PerSecond(500));
    let errors = 0u64;

    let start_once = |url: &str| -> u64 {
        match client::push(
            &engine,
            url,
            &source_hub,
            "src",
            RtmpClientConfig::default(),
        ) {
            Ok(c) => {
                let end = Instant::now() + Duration::from_secs(5);
                let mut ok = false;
                while Instant::now() < end {
                    if matches!(c.state(), ClientState::Streaming) {
                        ok = true;
                        break;
                    }
                    if c.is_closed() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                c.close();
                u64::from(ok)
            }
            Err(_) => 0,
        }
    };
    // A warm-up start (unmeasured).
    let _ = start_once(&format!("rtmp://127.0.0.1:{port}/start/warm"));
    thread::sleep(Duration::from_millis(200));

    let stop = Arc::new(AtomicBool::new(false));
    let starts = Arc::new(AtomicU64::new(0));
    let errs = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::new();
    for w in 0..workers {
        let (stop, starts, errs, engine, source_hub) = (
            stop.clone(),
            starts.clone(),
            errs.clone(),
            engine.clone(),
            source_hub.clone(),
        );
        handles.push(thread::spawn(move || {
            let mut i = 0u64;
            while !stop.load(Ordering::Acquire) {
                let url = format!("rtmp://127.0.0.1:{port}/start/{w}/{i}");
                i += 1;
                match client::push(
                    &engine,
                    &url,
                    &source_hub,
                    "src",
                    RtmpClientConfig::default(),
                ) {
                    Ok(c) => {
                        let end = Instant::now() + Duration::from_secs(5);
                        let mut ok = false;
                        while Instant::now() < end {
                            if matches!(c.state(), ClientState::Streaming) {
                                ok = true;
                                break;
                            }
                            if c.is_closed() {
                                break;
                            }
                            thread::sleep(Duration::from_millis(1));
                        }
                        c.close();
                        if ok {
                            starts.fetch_add(1, Ordering::Relaxed);
                        } else {
                            errs.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(_) => {
                        errs.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }
    let (units, seconds, s, l, e) = measure(secs, server_pid, || {
        thread::sleep(Duration::from_secs(secs));
        stop.store(true, Ordering::Release);
        (starts.load(Ordering::Relaxed), 0)
    });
    for h in handles {
        let _ = h.join();
    }
    drop(producer);
    Stat {
        mode: "rtmp-start",
        units,
        seconds,
        server_cpu_us: common::us_per(units, s),
        load_cpu_us: common::us_per(units, l),
        errors: errors + errors_load(&errs) + e,
        extras: format!("workers={workers}"),
    }
}

fn whep() -> Stat {
    let port = arg_u(2, 8080u16);
    let secs = arg_u(3, 2u64);
    let server_pid = arg_u(4, 0u32);
    let threads = arg_u(5, 8usize).max(1);
    let addr = addr(port);
    let stop = Arc::new(AtomicBool::new(false));
    let offers = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));
    let wait_sum = Arc::new(AtomicU64::new(0));
    let wait_n = Arc::new(AtomicU64::new(0));
    let wait_max = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::new();
    for _ in 0..threads {
        let (stop, offers, errors, wait_sum, wait_n, wait_max) = (
            stop.clone(),
            offers.clone(),
            errors.clone(),
            wait_sum.clone(),
            wait_n.clone(),
            wait_max.clone(),
        );
        handles.push(thread::spawn(move || {
            let mut http = HttpClient::new(addr);
            while !stop.load(Ordering::Acquire) {
                let t = Instant::now();
                match http.request(
                    "POST",
                    "/whep/live/cam",
                    Some("application/sdp"),
                    OFFER.as_bytes(),
                ) {
                    Ok((201, _)) => {
                        offers.fetch_add(1, Ordering::Relaxed);
                        let us = t.elapsed().as_micros() as u64;
                        wait_sum.fetch_add(us, Ordering::Relaxed);
                        wait_n.fetch_add(1, Ordering::Relaxed);
                        wait_max.fetch_max(us, Ordering::Relaxed);
                    }
                    _ => {
                        errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }
    let (units, seconds, s, l, e) = measure(secs, server_pid, || {
        thread::sleep(Duration::from_secs(secs));
        stop.store(true, Ordering::Release);
        (offers.load(Ordering::Relaxed), 0)
    });
    for h in handles {
        let _ = h.join();
    }
    let n = wait_n.load(Ordering::Relaxed);
    let avg_ms = if n > 0 {
        wait_sum.load(Ordering::Relaxed) as f64 / n as f64 / 1000.0
    } else {
        0.0
    };
    Stat {
        mode: "whep",
        units,
        seconds,
        server_cpu_us: common::us_per(units, s),
        load_cpu_us: common::us_per(units, l),
        errors: errors.load(Ordering::Relaxed) + e,
        extras: format!(
            "threads={threads} wait-avg-ms={avg_ms:.2} wait-max-ms={:.2}",
            wait_max.load(Ordering::Relaxed) as f64 / 1000.0
        ),
    }
}
