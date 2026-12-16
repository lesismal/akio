//! Media services for the M15-T44 benchmark, using only API that predates the batch, so the
//! same file builds in base, feat and cur.
//!
//! `media-roles-server <mode> <args>`:
//! - `rtmp <port> [stats_port]` — RTMP server (players wait for a publisher up to 30 s);
//! - `srt <port> [stats_port]` — SRT server (publish with stream ID `#!::r=live/cam,m=publish`);
//! - `hls <http_port>` — HLS at the root (1 s segments, no parts) with a synthetic publisher;
//! - `rtsp <port> [stats_port]` — RTSP over TCP with a synthetic publisher;
//! - `whep <http_port>` — WHEP with a mock media engine and a live Opus publisher.
//!
//! `stats_port` serves `/stats`: one line per hub stream,
//! `path<TAB>packets_in<TAB>publishing<TAB>subscribers`.
//!
//! The load examples/benchmarks are `media-roles-bench` (base-compatible) and
//! `media-roles-feat-bench` (new-API modes).

#[path = "media_roles_common/mod.rs"]
mod common;

use std::{sync::Arc, time::Duration};

use akio::{Engine, Listener};
use akio_http::{Context, Router, serve};
use akio_media::{
    Hub,
    hls::{Hls, HlsConfig},
    http::MediaHttp,
    rtmp::{RtmpConfig, RtmpServer},
    rtsp::{RtspConfig, RtspServer},
    srt::{SrtConfig, SrtServer},
    whip::{WhipConfig, WhipServer},
};

use common::{Holder, MockEngine, Pace, Producer, hold_opus};

fn port(i: usize, default: &str) -> u16 {
    std::env::args()
        .nth(i)
        .unwrap_or_else(|| default.to_owned())
        .parse()
        .expect("a port")
}

fn optional_port(i: usize) -> Option<u16> {
    std::env::args().nth(i).map(|s| s.parse().expect("a port"))
}

fn stats_app(hub: Hub) -> Router {
    Router::new().get("/stats", move |ctx: &mut Context| {
        let mut out = String::new();
        for s in hub.streams() {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\n",
                s.path,
                s.packets_in,
                u8::from(s.publishing),
                s.subscribers
            ));
        }
        ctx.text(200, out);
    })
}

fn main() -> std::io::Result<()> {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let hub = Hub::default();
    let mut engine = Engine::builder();
    let mut producers: Vec<Producer> = Vec::new();
    let mut holders: Vec<Holder> = Vec::new();

    match mode.as_str() {
        "rtmp" => {
            let p = port(2, "1935");
            let mut cfg = RtmpConfig::default();
            cfg.play_wait = Some(Duration::from_secs(30));
            engine = engine.listen(
                Listener::tcp(format!("127.0.0.1:{p}").parse().expect("addr"))
                    .serve(RtmpServer::new(hub.clone(), cfg)),
            );
            if let Some(sp) = optional_port(3) {
                engine = engine.listen(
                    Listener::tcp(format!("127.0.0.1:{sp}").parse().expect("addr"))
                        .serve(serve(stats_app(hub.clone()))),
                );
            }
        }
        "srt" => {
            let p = port(2, "9000");
            let cfg = SrtConfig::default().play_wait(Duration::from_secs(30));
            engine = engine
                .listen(
                    Listener::udp(format!("127.0.0.1:{p}").parse().expect("addr"))
                        .serve(SrtServer::new(hub.clone(), cfg)),
                )
                .udp_client_threads(1);
            if let Some(sp) = optional_port(3) {
                engine = engine.listen(
                    Listener::tcp(format!("127.0.0.1:{sp}").parse().expect("addr"))
                        .serve(serve(stats_app(hub.clone()))),
                );
            }
        }
        "hls" => {
            let p = port(2, "8080");
            producers.push(Producer::spawn(hub.clone(), "live/cam", Pace::RealTime));
            let mut cfg = HlsConfig::default();
            cfg.target_duration = Duration::from_secs(1);
            cfg.part_duration = None;
            cfg.play_wait = Some(Duration::from_secs(10));
            let hls = Hls::new(hub.clone(), cfg);
            let app = Router::new().get("/*path", MediaHttp::new().hls(hls));
            engine = engine.listen(
                Listener::tcp(format!("127.0.0.1:{p}").parse().expect("addr")).serve(serve(app)),
            );
        }
        "rtsp" => {
            let p = port(2, "8554");
            producers.push(Producer::spawn(hub.clone(), "live/cam", Pace::RealTime));
            let mut cfg = RtspConfig::default();
            cfg.play_wait = Some(Duration::from_secs(30));
            engine = engine.listen(
                Listener::tcp(format!("127.0.0.1:{p}").parse().expect("addr"))
                    .serve(RtspServer::new(hub.clone(), cfg)),
            );
            if let Some(sp) = optional_port(3) {
                engine = engine.listen(
                    Listener::tcp(format!("127.0.0.1:{sp}").parse().expect("addr"))
                        .serve(serve(stats_app(hub.clone()))),
                );
            }
        }
        "whep" => {
            let p = port(2, "8080");
            holders.push(hold_opus(&hub, "live/cam"));
            let mut cfg = WhipConfig::default();
            cfg.max_sessions = 0;
            let srv = WhipServer::new(hub.clone(), Arc::new(MockEngine), cfg);
            let app = srv.routes(Router::new());
            engine = engine.listen(
                Listener::tcp(format!("127.0.0.1:{p}").parse().expect("addr")).serve(serve(app)),
            );
        }
        _ => {
            eprintln!("usage: media-roles-server rtmp|srt|hls|rtsp|whep <port> [stats_port]");
            std::process::exit(2);
        }
    }

    let engine = engine.build()?;
    engine.start()?;
    println!("media-roles-server {mode} ready");
    use std::io::Write;
    let _ = std::io::stdout().flush();
    engine.wait();
    drop(producers);
    drop(holders);
    Ok(())
}
