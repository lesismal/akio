//! The new-API loads of the M15-T44 benchmark (feat/cur only; base lacks the APIs):
//! - `rtmps-push <secs> [rate]` — an RTMP push over TLS (`rtmps://`, A297), server and client
//!   in this process: messages/s the server's hub received and the process's CPU per message
//!   (both ends);
//! - `mp4-probe <file> <runs>` — the sans-io MP4 probe (A295) over a file with many samples:
//!   probes/s, CPU per probe, reads and read bytes per probe, and the full `Movie::from_bytes`
//!   parse for comparison.
//!
//! Each mode prints one line like `media-roles-bench` with `cpu=both-ends` or `cpu=in-process`.

#[path = "media_roles_common/mod.rs"]
mod common;

use std::{
    thread,
    time::{Duration, Instant},
};

use akio::{
    Engine, Listener,
    tls::{Certificate, ClientConfig, PrivateKey, RootCerts, ServerConfig, Tls},
};
use akio_media::{
    Hub,
    mp4::{Limits, Movie, Prober},
    rtmp::{
        RtmpConfig, RtmpServer,
        client::{self, ClientState, RtmpClientConfig},
    },
};

use common::{Pace, Producer, self_ticks, us_per, wait_for};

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

fn rtmps_push() {
    let secs = arg_u(2, 2u64);
    let rate = arg_u(3, 0u32);
    let ck = akio_x509::generate_simple_self_signed(["localhost"]).unwrap();
    let cert = ck.0.as_der().to_vec();
    let scfg = ServerConfig::builder(
        vec![Certificate::from_der(cert.clone())],
        PrivateKey::from_pkcs8_der(ck.1.to_pkcs8_der()),
    )
    .build()
    .unwrap();
    let hub_b = Hub::default();
    let srv = Engine::builder()
        .listen(
            Listener::tcp("127.0.0.1:0".parse().unwrap()).serve(Tls::server(
                scfg,
                RtmpServer::new(hub_b.clone(), RtmpConfig::default()),
            )),
        )
        .build()
        .unwrap();
    srv.start().unwrap();
    let addr = srv.local_addrs()[0];
    let e = Engine::builder().client_threads(1).build().unwrap();
    e.start().unwrap();
    let mut roots = RootCerts::empty();
    roots.add(&Certificate::from_der(cert)).unwrap();
    let mut cfg = RtmpClientConfig::default();
    cfg.tls = Some(ClientConfig::builder().roots(roots).build().unwrap());
    cfg.addr = Some(addr);
    let url = format!("rtmps://localhost:{}/live/cam", addr.port());
    let hub_a = Hub::default();
    let mut errors = 0u64;
    let push = match client::push(&e, &url, &hub_a, "src", cfg) {
        Ok(p) => Some(p),
        Err(_) => {
            errors += 1;
            None
        }
    };
    if let Some(p) = &push {
        if !wait_for("rtmps streaming", 10, || {
            matches!(p.state(), ClientState::Streaming)
        }) {
            errors += 1;
        }
    }
    let producer = Producer::spawn(
        hub_a.clone(),
        "src",
        if rate == 0 {
            Pace::Unpaced
        } else {
            Pace::PerSecond(rate)
        },
    );
    if let Some(p) = &push {
        if !wait_for("rtmps media", 10, || {
            hub_b
                .stream_info("live/cam")
                .is_some_and(|s| s.packets_in > 0)
        }) {
            errors += 1;
        }
        let _ = p;
    }
    thread::sleep(Duration::from_millis(300));
    let t0 = Instant::now();
    let s0 = self_ticks();
    let p0 = hub_b
        .stream_info("live/cam")
        .map(|s| s.packets_in)
        .unwrap_or(0);
    thread::sleep(Duration::from_secs(secs));
    let p1 = hub_b
        .stream_info("live/cam")
        .map(|s| s.packets_in)
        .unwrap_or(0);
    let el = t0.elapsed().as_secs_f64();
    let s1 = self_ticks();
    let units = p1.saturating_sub(p0);
    if push.as_ref().is_some_and(|p| p.is_closed()) {
        errors += 1;
    }
    if let Some(p) = &push {
        p.close();
    }
    drop(producer);
    println!(
        "media-roles-feat-bench mode=rtmps-push units={units} seconds={el:.3} rate={:.1} server-cpu-us=0 load-cpu-us={:.3} errors={errors} cpu=both-ends source-rate={rate}",
        if el > 0.0 { units as f64 / el } else { 0.0 },
        us_per(units, s1.saturating_sub(s0))
    );
}

fn mp4_probe() {
    let file = arg(2, "testdata/mp4/h264_aac.mp4");
    let runs = arg_u(3, 20usize).max(1);
    let data = std::fs::read(&file).expect("the MP4 file");
    let limits = Limits::default();
    // The full parse, for comparison (not part of the probe's CPU).
    let t = Instant::now();
    let movie = Movie::from_bytes(&data, &limits).expect("a parseable MP4");
    let parse_us = t.elapsed().as_secs_f64() * 1e6;
    let (mut reads, mut bytes, mut samples, mut moov) = (0usize, 0usize, 0usize, 0u64);
    let t0 = Instant::now();
    let s0 = self_ticks();
    for _ in 0..runs {
        let mut p = Prober::new(data.len() as u64, &limits);
        loop {
            let (off, len) = p.next_read();
            let s = (off as usize).min(data.len());
            let b = &data[s..(s + len).min(data.len())];
            reads += 1;
            bytes += b.len();
            if let Some(pm) = p.feed(b).expect("the probe") {
                samples = pm.tracks.iter().map(|t| t.counts.samples as usize).sum();
                moov = pm.moov_size;
                break;
            }
        }
    }
    let el = t0.elapsed().as_secs_f64();
    let s1 = self_ticks();
    let units = runs as u64;
    println!(
        "media-roles-feat-bench mode=mp4-probe units={units} seconds={el:.3} rate={:.1} server-cpu-us=0 load-cpu-us={:.3} errors=0 cpu=in-process reads-per-probe={} read-bytes-per-probe={} samples={samples} moov-bytes={moov} parse-us={parse_us:.1} file-bytes={} track-counts={}",
        if el > 0.0 { units as f64 / el } else { 0.0 },
        us_per(units, s1.saturating_sub(s0)),
        reads / runs,
        bytes / runs,
        data.len(),
        movie.tracks.len()
    );
}

fn main() {
    match arg(1, "").as_str() {
        "rtmps-push" => rtmps_push(),
        "mp4-probe" => mp4_probe(),
        other => {
            eprintln!("usage: media-roles-feat-bench rtmps-push|mp4-probe ... (got {other})");
            std::process::exit(2);
        }
    }
}
