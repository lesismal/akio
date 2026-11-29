//! HTTP-FLV and HLS served under a path prefix (`HttpFlvConfig::prefix`, `HlsConfig::prefix`),
//! and one `Hls` serving both segment formats (`HlsConfig::formats`): `?format=` picks a
//! playlist's, the extension a segment's; a request outside the prefix or for a format not
//! served is 404, and the defaults behave as before.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use akio::{Engine, Listener};
use akio_http::{Router, serve};
use akio_media::{
    Hub, Packet, PeerInfo, Tracks,
    av::MILLISECOND,
    flv::{Decoder, Demuxer, Event},
    hls::{Hls, HlsConfig, HlsEncryption, Multivariant, RandomKeys, SegmentFormat, Variant},
    http::MediaHttp,
    httpflv::{HttpFlv, HttpFlvConfig},
};

const SAMPLE: &[u8] = include_bytes!("../testdata/h264_aac.flv");

fn sample() -> (Tracks, Vec<Packet>) {
    let mut dec = Decoder::new();
    let (mut tracks, mut pkts) = (None, Vec::new());
    for t in Demuxer::new().feed(SAMPLE).unwrap() {
        for e in dec.write(t.tag_type, t.ts, &t.body) {
            match e {
                Event::Tracks(t) => tracks = Some(t),
                Event::Packet(p) => pkts.push(p),
                _ => {}
            }
        }
    }
    (tracks.unwrap(), pkts)
}

/// Publishes the sample in a loop, in real time, on `path` until `stop`.
fn publish(hub: &Hub, path: &str, stop: Arc<AtomicBool>) -> JoinHandle<()> {
    let hub = hub.clone();
    let path = path.to_owned();
    std::thread::spawn(move || {
        let (tracks, pkts) = sample();
        let first = pkts.iter().map(|p| p.dts).min().unwrap();
        let last = pkts.iter().map(|p| p.dts).max().unwrap();
        let span = last - first + 40 * MILLISECOND;
        let p = hub.publish(&path, tracks, PeerInfo::default()).unwrap();
        let t0 = Instant::now();
        let mut round = 0;
        while !stop.load(Ordering::Acquire) {
            for pkt in &pkts {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let at = pkt.dts - first + round * span;
                let wait = Duration::from_nanos(at.max(0) as u64).saturating_sub(t0.elapsed());
                std::thread::sleep(wait);
                let mut q = pkt.clone();
                q.dts += round * span;
                q.pts += round * span;
                p.write(q);
            }
            round += 1;
        }
    })
}

struct Server {
    engine: Arc<Engine>,
    http: SocketAddr,
    hls: Hls,
    stop: Arc<AtomicBool>,
    publisher: JoinHandle<()>,
}

impl Server {
    fn end(self) {
        self.stop.store(true, Ordering::Release);
        self.publisher.join().unwrap();
        self.engine.shutdown();
    }
}

/// Serves `flv` and `hls` (a multivariant playlist `live/all` of `live/cam`) with `live/cam`
/// published.
fn start(flv: HttpFlvConfig, hls: HlsConfig) -> Server {
    let hub = Hub::default();
    let h = Hls::new(hub.clone(), hls);
    let mut m = Multivariant::new();
    m.variants.push(Variant::new("live/cam"));
    h.add_multivariant("live/all", m);
    let media = MediaHttp::new()
        .flv(HttpFlv::new(hub.clone(), flv))
        .hls(h.clone());
    let app = Router::new().get("/*path", media);
    let engine = Arc::new(
        Engine::builder()
            .listen(Listener::tcp("127.0.0.1:0".parse().unwrap()).serve(serve(app)))
            .build()
            .unwrap(),
    );
    engine.start().unwrap();
    let http = engine.local_addrs()[0];
    let stop = Arc::new(AtomicBool::new(false));
    let publisher = publish(&hub, "live/cam", stop.clone());
    Server {
        engine,
        http,
        hls: h,
        stop,
        publisher,
    }
}

fn hls_config() -> HlsConfig {
    let mut cfg = HlsConfig::default();
    cfg.target_duration = Duration::from_secs(1);
    cfg.play_wait = Some(Duration::from_secs(5));
    cfg
}

/// GET returning (status, head, body) for a complete response.
fn get(addr: SocketAddr, path: &str) -> (u16, String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut all = Vec::new();
    let _ = s.read_to_end(&mut all);
    let end = all.windows(4).position(|w| w == b"\r\n\r\n").expect("head");
    let head = String::from_utf8_lossy(&all[..end]).into_owned();
    let status = head[9..12].parse().unwrap();
    (status, head, all[end + 4..].to_vec())
}

fn get_text(addr: SocketAddr, path: &str) -> (u16, String) {
    let (status, _, body) = get(addr, path);
    (status, String::from_utf8(body).unwrap())
}

/// The URIs (non-tag lines) of a playlist.
fn uris(pl: &str) -> Vec<&str> {
    pl.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// The status of an HTTP-FLV request, and the first bytes of its (never-ending) body.
fn flv_start(addr: SocketAddr, path: &str) -> (u16, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(s, "GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let status = String::from_utf8_lossy(&buf[9..12]).parse().unwrap();
            let body = &buf[end + 4..];
            // Chunked: the first chunk's data after its size line.
            if status != 200 {
                return (status, body.to_vec());
            }
            if let Some(nl) = body.windows(2).position(|w| w == b"\r\n") {
                if body.len() >= nl + 2 + 3 {
                    return (status, body[nl + 2..].to_vec());
                }
            }
        }
        let n = s.read(&mut chunk).expect("read");
        assert!(n > 0, "closed: {}", String::from_utf8_lossy(&buf));
        buf.extend_from_slice(&chunk[..n]);
    }
}

#[test]
fn prefixed_hls_in_both_formats() {
    let mut flv = HttpFlvConfig::default();
    flv.play_wait = Some(Duration::from_secs(5));
    flv.prefix = "flv".to_owned();
    let mut cfg = hls_config();
    // A trailing `/` is ignored.
    cfg.prefix = "/hls/".to_owned();
    cfg.formats = vec![SegmentFormat::Fmp4];
    let srv = start(flv, cfg);
    let a = srv.http;

    // The default format: MPEG-TS, segment URIs relative to the playlist.
    let (status, ts) = get_text(a, "/hls/live/cam/index.m3u8");
    assert_eq!(status, 200, "{ts}");
    assert!(!ts.contains("#EXT-X-MAP"), "{ts}");
    let seg = *uris(&ts).first().expect("a segment");
    assert!(seg.starts_with("seg-") && seg.ends_with(".ts"), "{ts}");
    let (status, head, data) = get(a, &format!("/hls/live/cam/{seg}"));
    assert_eq!(status, 200, "{head}");
    assert!(head.to_ascii_lowercase().contains("video/mp2t"), "{head}");
    assert_eq!(data[0], 0x47);

    // `?format=fmp4`: the other muxer, its init segment and segments chosen by extension.
    let (status, mp4) = get_text(a, "/hls/live/cam/index.m3u8?format=fmp4");
    assert_eq!(status, 200, "{mp4}");
    assert!(mp4.contains("#EXT-X-MAP:URI=\"init-0.mp4\""), "{mp4}");
    let seg = *uris(&mp4).first().expect("a segment");
    assert!(seg.starts_with("seg-") && seg.ends_with(".m4s"), "{mp4}");
    let (status, head, init) = get(a, "/hls/live/cam/init-0.mp4");
    assert_eq!(status, 200, "{head}");
    assert_eq!(&init[4..8], b"ftyp");
    let (status, head, data) = get(a, &format!("/hls/live/cam/{seg}"));
    assert_eq!(status, 200, "{head}");
    assert!(
        head.to_ascii_lowercase().contains("video/iso.segment"),
        "{head}"
    );
    assert_eq!(&data[4..8], b"styp");
    // One stream path, two muxers.
    assert_eq!(srv.hls.active(), ["live/cam"]);

    // Naming the default format is the default; a blocking reload keeps the format.
    let (status, again) = get_text(a, "/hls/live/cam/index.m3u8?format=ts");
    assert_eq!(status, 200);
    assert!(uris(&again).iter().all(|u| u.ends_with(".ts")), "{again}");
    let (status, again) = get_text(a, "/hls/live/cam/index.m3u8?_HLS_msn=0&format=fmp4");
    assert_eq!(status, 200);
    assert!(uris(&again).iter().all(|u| u.ends_with(".m4s")), "{again}");

    // A multivariant playlist in each format: the format goes with the variants' URIs.
    let (status, m) = get_text(a, "/hls/live/all.m3u8?format=fmp4");
    assert_eq!(status, 200, "{m}");
    assert!(m.contains("#EXT-X-VERSION:7\n"), "{m}");
    assert_eq!(uris(&m), ["cam/index.m3u8?format=fmp4"], "{m}");
    let (status, m) = get_text(a, "/hls/live/all.m3u8");
    assert_eq!(status, 200, "{m}");
    assert!(m.contains("#EXT-X-VERSION:3\n"), "{m}");
    assert_eq!(uris(&m), ["cam/index.m3u8"], "{m}");

    // Unknown formats, unknown extensions and paths outside the prefix are 404.
    for p in [
        "/hls/live/cam/index.m3u8?format=mp4",
        "/hls/live/all.m3u8?format=x",
        "/hls/live/cam/seg-0.mp3",
        "/live/cam/index.m3u8",
        "/hlsx/live/cam/index.m3u8",
        "/hls",
        "/hls/",
        "/flv/live/cam/index.m3u8",
    ] {
        assert_eq!(get(a, p).0, 404, "{p}");
    }

    // HTTP-FLV under its prefix.
    let (status, body) = flv_start(a, "/flv/live/cam.flv");
    assert_eq!(status, 200);
    assert_eq!(&body[..3], b"FLV");
    for p in ["/live/cam.flv", "/flvx/live/cam.flv", "/hls/live/cam.flv"] {
        assert_eq!(flv_start(a, p).0, 404, "{p}");
    }
    srv.end();
}

#[test]
fn defaults_serve_one_format_at_the_root() {
    let mut flv = HttpFlvConfig::default();
    flv.play_wait = Some(Duration::from_secs(5));
    let mut cfg = hls_config();
    cfg.format = SegmentFormat::Fmp4;
    let srv = start(flv, cfg);
    let a = srv.http;
    let (status, pl) = get_text(a, "/live/cam/index.m3u8");
    assert_eq!(status, 200, "{pl}");
    assert!(pl.contains("#EXT-X-MAP:URI=\"init-0.mp4\""), "{pl}");
    assert_eq!(get(a, "/live/cam/init-0.mp4").0, 200);
    // `?format=` naming the configured format is that format; the other is not served.
    assert_eq!(get(a, "/live/cam/index.m3u8?format=fmp4").0, 200);
    assert_eq!(get(a, "/live/cam/index.m3u8?format=ts").0, 404);
    assert_eq!(get(a, "/live/cam/seg-0.ts").0, 404);
    let (status, body) = flv_start(a, "/live/cam.flv");
    assert_eq!(status, 200);
    assert_eq!(&body[..3], b"FLV");
    srv.end();
}

/// With encryption, each format's muxer has keys of its own: the other format's key URIs
/// carry `?format=`, as its playlist's request did.
#[test]
fn keys_of_each_format() {
    let mut cfg = hls_config();
    cfg.prefix = "/hls".to_owned();
    cfg.formats = vec![SegmentFormat::Fmp4, SegmentFormat::MpegTs];
    cfg.encryption = Some(HlsEncryption::new(RandomKeys::new().unwrap()));
    let srv = start(HttpFlvConfig::default(), cfg);
    let a = srv.http;
    let key_uri = |pl: &str| -> String {
        let l = pl
            .lines()
            .find_map(|l| l.strip_prefix("#EXT-X-KEY:METHOD=AES-128,URI=\""))
            .unwrap_or_else(|| panic!("no key: {pl}"));
        l[..l.find('"').unwrap()].to_owned()
    };
    let (status, ts) = get_text(a, "/hls/live/cam/index.m3u8");
    assert_eq!(status, 200, "{ts}");
    assert_eq!(key_uri(&ts), "key-0.key");
    let (status, mp4) = get_text(a, "/hls/live/cam/index.m3u8?format=fmp4");
    assert_eq!(status, 200, "{mp4}");
    assert_eq!(key_uri(&mp4), "key-0.key?format=fmp4");
    let (status, _, k_ts) = get(a, "/hls/live/cam/key-0.key");
    assert_eq!(status, 200);
    let (status, _, k_mp4) = get(a, "/hls/live/cam/key-0.key?format=fmp4");
    assert_eq!(status, 200);
    assert_eq!((k_ts.len(), k_mp4.len()), (16, 16));
    // Random keys: two muxers, two keys.
    assert_ne!(k_ts, k_mp4);
    assert_eq!(get(a, "/hls/live/cam/key-0.key?format=x").0, 404);
    assert_eq!(get(a, "/live/cam/key-0.key").0, 404);
    srv.end();
}
