//! Media server for the M15-T25 benchmark (`bench/results/media-2026-12-16`): one hub with the
//! RTMP server (:1935), an RTSP server over TCP (:8554) and the HTTP playback (:8080:
//! HTTP-FLV and HLS with 2 s segments and 500 ms parts) in front of it.
//!
//! `cargo run --release -p akio-media --example media-bench-server`; serves until killed.
//! Publish with `ffmpeg -re -stream_loop -1 -i in.flv -c copy -f flv rtmp://127.0.0.1:1935/live/cam`
//! (or `-f rtsp -rtsp_transport tcp rtsp://127.0.0.1:8554/live/cam`); read
//! `rtmp://127.0.0.1:1935/live/cam`, `rtsp://127.0.0.1:8554/live/cam` or
//! `http://127.0.0.1:8080/live/cam/index.m3u8` (`/live/cam.flv` for HTTP-FLV).
//!
//! The pieces are those of the `guide-media` and `guide-media-rtsp` examples, on the ports and
//! with the HLS settings the reference server (mediamtx) is given for the comparison.

use std::{sync::Arc, time::Duration};

use akio::{Engine, Listener};
use akio_http::{Router, serve};
use akio_media::{
    Hub, HubConfig,
    hls::{Hls, HlsConfig},
    http::MediaHttp,
    httpflv::{HttpFlv, HttpFlvConfig},
    rtmp::{RtmpConfig, RtmpServer},
    rtsp::{RtspConfig, RtspServer},
};

fn main() -> std::io::Result<()> {
    let hub = Hub::new(HubConfig::default());
    // Players wait for a publisher for up to 10 s, as mediamtx's paths do.
    let mut rtmp_cfg = RtmpConfig::default();
    rtmp_cfg.play_wait = Some(Duration::from_secs(10));
    let rtmp = RtmpServer::new(hub.clone(), rtmp_cfg);
    let mut rtsp_cfg = RtspConfig::default();
    rtsp_cfg.play_wait = Some(Duration::from_secs(10));
    let rtsp = RtspServer::new(hub.clone(), rtsp_cfg);
    let mut hls_cfg = HlsConfig::default();
    hls_cfg.target_duration = Duration::from_secs(2);
    hls_cfg.part_duration = Some(Duration::from_millis(500));
    let hls = Hls::new(hub.clone(), hls_cfg);
    let media = MediaHttp::new()
        .flv(HttpFlv::new(hub.clone(), HttpFlvConfig::default()))
        .hls(hls);
    let app = Router::new().get("/*path", media);
    let engine = Arc::new(
        Engine::builder()
            .listen(Listener::tcp("127.0.0.1:1935".parse().expect("addr")).serve(rtmp))
            .listen(Listener::tcp("127.0.0.1:8554".parse().expect("addr")).serve(rtsp))
            .listen(Listener::tcp("127.0.0.1:8080".parse().expect("addr")).serve(serve(app)))
            .build()?,
    );
    engine.start()?;
    println!("media-bench-server ready: rtmp :1935, rtsp :8554 (tcp), http :8080 (hls, http-flv)");
    engine.wait();
    Ok(())
}
