//! The new-API modes of the M15-T44 benchmark (feat/cur only; base lacks the fields):
//! `media-roles-feat-server <mode> <args>`:
//! - `hls <http_port>` — HLS under the `/hls` prefix, serving both ts and fmp4 (`?format=fmp4`);
//! - `whep-wait <http_port> [delay_ms]` — WHEP with `play_wait` 2 s; a publisher arrives after
//!   800 ms (or `delay_ms`), so offers that arrive earlier are held and answered 201 afterwards;
//! - `rtsp-hook <port> [stats_port]` — RTSP with `on_request` set (the hook returns `None`).
//!
//! The base-compatible services and loads are `media-roles-server` / `media-roles-bench`.

#[path = "media_roles_common/mod.rs"]
mod common;

use std::{sync::Arc, thread, time::Duration};

use akio::{Engine, Listener};
use akio_http::{Context, Router, serve};
use akio_media::{
    Hub,
    hls::{Hls, HlsConfig, SegmentFormat},
    http::MediaHttp,
    rtsp::{RequestHook, RtspConfig, RtspServer},
    whip::{WhipConfig, WhipServer},
};

use common::{MockEngine, Pace, Producer, hold_opus};

fn port(i: usize, default: &str) -> u16 {
    std::env::args()
        .nth(i)
        .unwrap_or_else(|| default.to_owned())
        .parse()
        .expect("a port")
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

    match mode.as_str() {
        "hls" => {
            let p = port(2, "8080");
            producers.push(Producer::spawn(hub.clone(), "live/cam", Pace::RealTime));
            let mut cfg = HlsConfig::default();
            cfg.target_duration = Duration::from_secs(1);
            cfg.part_duration = None;
            cfg.play_wait = Some(Duration::from_secs(10));
            cfg.prefix = "/hls".into();
            cfg.formats = vec![SegmentFormat::Fmp4];
            let hls = Hls::new(hub.clone(), cfg);
            let app = Router::new().get("/*path", MediaHttp::new().hls(hls));
            engine = engine.listen(
                Listener::tcp(format!("127.0.0.1:{p}").parse().expect("addr")).serve(serve(app)),
            );
        }
        "whep-wait" => {
            let p = port(2, "8080");
            let delay_ms: u64 = std::env::args()
                .nth(3)
                .and_then(|s| s.parse().ok())
                .unwrap_or(800);
            let mut cfg = WhipConfig::default();
            cfg.max_sessions = 0;
            cfg.play_wait = Duration::from_secs(2);
            let srv = WhipServer::new(hub.clone(), Arc::new(MockEngine), cfg);
            let app = srv.routes(Router::new());
            engine = engine.listen(
                Listener::tcp(format!("127.0.0.1:{p}").parse().expect("addr")).serve(serve(app)),
            );
            let h = hub.clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(delay_ms));
                let _holder = hold_opus(&h, "live/cam");
                loop {
                    thread::park();
                }
            });
        }
        "rtsp-hook" => {
            let p = port(2, "8554");
            producers.push(Producer::spawn(hub.clone(), "live/cam", Pace::RealTime));
            let mut cfg = RtspConfig::default();
            cfg.play_wait = Some(Duration::from_secs(30));
            let hook: RequestHook = Arc::new(|_info| None);
            cfg.on_request = Some(hook);
            engine = engine.listen(
                Listener::tcp(format!("127.0.0.1:{p}").parse().expect("addr"))
                    .serve(RtspServer::new(hub.clone(), cfg)),
            );
            if let Some(sp) = std::env::args().nth(3) {
                let sp: u16 = sp.parse().expect("a port");
                engine = engine.listen(
                    Listener::tcp(format!("127.0.0.1:{sp}").parse().expect("addr"))
                        .serve(serve(stats_app(hub.clone()))),
                );
            }
        }
        _ => {
            eprintln!("usage: media-roles-feat-server hls|whep-wait|rtsp-hook <port> ...");
            std::process::exit(2);
        }
    }

    let engine = engine.build()?;
    engine.start()?;
    println!("media-roles-feat-server {mode} ready");
    use std::io::Write;
    let _ = std::io::stdout().flush();
    engine.wait();
    drop(producers);
    Ok(())
}
