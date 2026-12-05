//! RTMP client tests: akio's client against akio's server both ways (push hub A to the
//! server's hub B, pull from hub B into hub C), against ffmpeg (`-listen 1` as the server it
//! pushes to and pulls from; skipped when ffmpeg/ffprobe are not installed), and against
//! mediamtx in Docker (ignored by default:
//! `cargo test -p akio-media --test rtmp_client -- --ignored mediamtx`).

use std::{
    net::{SocketAddr, TcpListener},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use akio::{Engine, Listener};
use akio_media::{
    Codec, Hub, Packet, PeerInfo, Publisher, Sink, SubscribeOptions, Subscription, Tracks,
    av::SECOND,
    flv::{Decoder, Demuxer, Event},
    hub::HubError,
    rtmp::{
        RtmpConfig, RtmpServer,
        client::{self, ClientError, ClientState, RtmpClient, RtmpClientConfig},
    },
};

const H264: &[u8] = include_bytes!("../testdata/h264_aac.flv");
const H265: &[u8] = include_bytes!("../testdata/h265_aac.flv");

fn testdata(name: &str) -> String {
    format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// Tracks and packets of an FLV file.
fn decode(flv: &[u8]) -> (Tracks, Vec<Packet>) {
    let mut dec = Decoder::new();
    let mut tracks = None;
    let mut pkts = Vec::new();
    for t in Demuxer::new().feed(flv).unwrap() {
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

fn video_count(flv: &[u8]) -> usize {
    decode(flv).1.iter().filter(|p| p.track == 0).count()
}

fn audio_count(flv: &[u8]) -> usize {
    decode(flv).1.iter().filter(|p| p.track != 0).count()
}

/// Publishes `flv` at `path` in one go.
fn publish_all(hub: &Hub, path: &str, flv: &[u8]) -> Publisher {
    let (tracks, pkts) = decode(flv);
    let p = hub.publish(path, tracks, PeerInfo::default()).unwrap();
    for pkt in pkts {
        p.write(pkt);
    }
    p
}

/// Publishes `flv` at `path` `loops` times in real time on a thread.
fn publish_paced(hub: &Hub, path: &str, flv: &[u8], loops: usize) -> std::thread::JoinHandle<()> {
    let (tracks, pkts) = decode(flv);
    let p = hub.publish(path, tracks, PeerInfo::default()).unwrap();
    let span = pkts.iter().map(|p| p.dts).max().unwrap() + SECOND / 25;
    std::thread::spawn(move || {
        let start = Instant::now();
        for n in 0..loops {
            let off = span * n as i64;
            for pkt in &pkts {
                let at = Duration::from_nanos((pkt.dts + off).max(0) as u64);
                if let Some(d) = at.checked_sub(start.elapsed()) {
                    std::thread::sleep(d);
                }
                let mut q = pkt.clone();
                q.dts += off;
                q.pts += off;
                p.write(q);
            }
        }
        drop(p);
    })
}

#[derive(Default)]
struct Counts {
    tracks: Mutex<Option<Tracks>>,
    video: AtomicUsize,
    audio: AtomicUsize,
    closed: AtomicBool,
    /// The tracks of the packets, in the order they came.
    order: Mutex<Vec<usize>>,
    /// Signalled on every packet and on close ([`Counts::wait`]).
    changed: (Mutex<()>, Condvar),
}

struct Count(Arc<Counts>);

impl Sink for Count {
    fn on_tracks(&mut self, t: &Tracks) {
        *self.0.tracks.lock().unwrap() = Some(t.clone());
    }
    fn on_packet(&mut self, p: &Arc<Packet>) {
        if p.track == 0 {
            self.0.video.fetch_add(1, Ordering::Relaxed);
        } else {
            self.0.audio.fetch_add(1, Ordering::Relaxed);
        }
        self.0.order.lock().unwrap().push(p.track);
        self.0.signal();
    }
    fn on_close(&mut self, _err: HubError) {
        self.0.closed.store(true, Ordering::Relaxed);
        self.0.signal();
    }
}

fn count(hub: &Hub, path: &str) -> (Arc<Counts>, Subscription) {
    let c = Arc::new(Counts::default());
    let mut o = SubscribeOptions::new(PeerInfo::default());
    o.start_wait = Some(Duration::from_secs(30));
    let sub = hub.subscribe(path, Count(c.clone()), o).unwrap();
    (c, sub)
}

impl Counts {
    fn signal(&self) {
        let _g = self.changed.0.lock().unwrap();
        self.changed.1.notify_all();
    }

    /// Waits on the sink's own packets until it holds exactly `video` and `audio` packets (at
    /// most `secs`): fails with what it holds, also when it got more.
    fn wait(&self, what: &str, secs: u64, video: usize, audio: usize) {
        let deadline = Instant::now() + Duration::from_secs(secs);
        let mut g = self.changed.0.lock().unwrap();
        loop {
            let (v, a) = (
                self.video.load(Ordering::Relaxed),
                self.audio.load(Ordering::Relaxed),
            );
            assert!(
                v <= video && a <= audio,
                "{what}: {v} video / {a} audio, more than the source's {video} / {audio}"
            );
            if (v, a) == (video, audio) {
                return;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(
                !left.is_zero(),
                "{what}: {v} video / {a} audio of the source's {video} / {audio}"
            );
            g = self.changed.1.wait_timeout(g, left).unwrap().0;
        }
    }

    fn codecs(&self) -> Vec<Codec> {
        self.tracks
            .lock()
            .unwrap()
            .as_ref()
            .map(|t| t.iter().map(|t| t.codec).collect())
            .unwrap_or_default()
    }
}

fn wait_for(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn client_engine() -> Engine {
    let e = Engine::builder().client_threads(1).build().unwrap();
    e.start().unwrap();
    e
}

fn server(cfg: RtmpConfig) -> (Hub, Engine, SocketAddr) {
    let hub = Hub::default();
    let e = Engine::builder()
        .listen(
            Listener::tcp("127.0.0.1:0".parse().unwrap()).serve(RtmpServer::new(hub.clone(), cfg)),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let addr = e.local_addrs()[0];
    (hub, e, addr)
}

fn streaming(c: &RtmpClient) -> bool {
    assert!(!c.is_closed(), "client ended: {:?}", c.error());
    c.state() == ClientState::Streaming
}

/// Push hub A -> akio's RTMP server (hub B) -> pull into hub C, H.264/AAC and H.265/AAC
/// (Enhanced RTMP `hvc1` both ways).
#[test]
fn loopback_push_and_pull_through_only_server() {
    let mut cfg = RtmpConfig::default();
    cfg.play_wait = Some(Duration::from_secs(10));
    let (hub_b, _srv, addr) = server(cfg);
    let e = client_engine();
    for (flv, video) in [(H264, Codec::H264), (H265, Codec::H265)] {
        let hub_a = Hub::default();
        let hub_c = Hub::default();
        let url = format!("rtmp://{addr}/live/s?token=1");
        // The player first: the server lets it wait for the publisher.
        let puller = client::pull(&e, &url, &hub_c, "pulled", RtmpClientConfig::default()).unwrap();
        wait_for("pull streaming", 10, || streaming(&puller));
        let (in_b, _sb) = count(&hub_b, "live/s");
        let (in_c, _sc) = count(&hub_c, "pulled");
        let pusher = client::push(&e, &url, &hub_a, "src", RtmpClientConfig::default()).unwrap();
        wait_for("push subscribed", 10, || {
            streaming(&pusher) && hub_a.stream_info("src").is_some_and(|s| s.subscribers == 1)
        });
        let (video_n, audio_n) = (video_count(flv), audio_count(flv));
        assert!(audio_n > 0);
        let source = publish_all(&hub_a, "src", flv);
        // Every packet of the source, in B and then in C. (Waiting for the video alone and then
        // comparing the audio raced: the file ends with audio after its last video, which C
        // could still be receiving.)
        in_b.wait("B", 10, video_n, audio_n);
        in_c.wait("C", 10, video_n, audio_n);
        // In the source's order, audio and video interleaved as published, through the server
        // and the pull.
        let order: Vec<usize> = decode(flv).1.iter().map(|p| p.track).collect();
        assert_eq!(*in_b.order.lock().unwrap(), order, "B's order");
        assert_eq!(*in_c.order.lock().unwrap(), order, "C's order");
        assert_eq!(in_c.codecs(), [video, Codec::Aac]);
        assert_eq!(
            hub_b.stream_info("live/s").unwrap().publisher.query,
            "token=1"
        );
        // The source leaves: the push ends, the server's stream with it.
        drop(source);
        wait_for("push end", 10, || pusher.is_closed());
        assert_eq!(
            pusher.error(),
            Some(ClientError::Hub(HubError::Unpublished))
        );
        wait_for("B closed", 10, || in_b.closed.load(Ordering::Relaxed));
        assert!(!puller.is_closed(), "the server keeps its player waiting");
        puller.close();
        wait_for("C unpublished", 10, || in_c.closed.load(Ordering::Relaxed));
        assert_eq!(puller.error(), None);
    }
}

type States = Arc<Mutex<Vec<(ClientState, Option<ClientError>)>>>;

/// A TCP proxy whose connections can be cut.
struct Proxy {
    addr: SocketAddr,
    conns: Arc<Mutex<Vec<std::net::TcpStream>>>,
}

impl Proxy {
    fn start(to: SocketAddr) -> Proxy {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let conns: Arc<Mutex<Vec<std::net::TcpStream>>> = Arc::default();
        let c2 = conns.clone();
        std::thread::spawn(move || {
            for a in l.incoming() {
                let Ok(a) = a else { return };
                let Ok(b) = std::net::TcpStream::connect(to) else {
                    continue;
                };
                c2.lock().unwrap().push(a.try_clone().unwrap());
                c2.lock().unwrap().push(b.try_clone().unwrap());
                for (mut r, mut w) in [(a.try_clone().unwrap(), b.try_clone().unwrap()), (b, a)] {
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut r, &mut w);
                        let _ = w.shutdown(std::net::Shutdown::Both);
                    });
                }
            }
        });
        Proxy { addr, conns }
    }

    fn cut(&self) {
        for c in self.conns.lock().unwrap().drain(..) {
            let _ = c.shutdown(std::net::Shutdown::Both);
        }
    }
}

fn recording(cfg: &mut RtmpClientConfig) -> States {
    let states: States = Arc::default();
    let st = states.clone();
    cfg.on_state = Some(Arc::new(move |s, e| {
        st.lock().unwrap().push((s, e.cloned()));
    }));
    states
}

/// A298: the state hook hears a push's session go live and end, in order, with the error that
/// ended it; stats count the bytes and connections.
#[test]
fn state_hook_and_stats() {
    let (hub_b, _srv, addr) = server(RtmpConfig::default());
    let e = client_engine();
    let hub_a = Hub::default();
    let mut cfg = RtmpClientConfig::default();
    let states = recording(&mut cfg);
    let (in_b, _sb) = count(&hub_b, "live/s");
    let url = format!("rtmp://{addr}/live/s");
    let pusher = client::push(&e, &url, &hub_a, "src", cfg).unwrap();
    wait_for("push subscribed", 10, || {
        streaming(&pusher) && hub_a.stream_info("src").is_some_and(|s| s.subscribers == 1)
    });
    let source = publish_all(&hub_a, "src", H264);
    let want = video_count(H264);
    wait_for("video in B", 10, || {
        in_b.video.load(Ordering::Relaxed) >= want
    });
    drop(source);
    wait_for("push end", 10, || pusher.is_closed());
    let got = states.lock().unwrap().clone();
    assert_eq!(
        got,
        [
            (ClientState::Handshaking, None),
            (ClientState::Negotiating, None),
            (ClientState::Streaming, None),
            (
                ClientState::Closed,
                Some(ClientError::Hub(HubError::Unpublished))
            ),
        ]
    );
    let st = pusher.stats();
    assert_eq!(st.connections, 1);
    assert!(st.bytes_sent > H264.len() as u64 / 2, "{st:?}");
    assert!(st.bytes_received > 3000, "{st:?}"); // S0 S1 S2 and the answers
    pusher.close();
    assert_eq!(
        states.lock().unwrap().len(),
        4,
        "close after the end tells nothing"
    );
}

/// A298: a refusal for credentials is told as Closed with the server's status (the owner
/// retries on its own backoff), even with a Reconnect set; a session lost to a server going
/// away is told as Reconnecting, then Streaming again.
#[test]
fn state_hook_tells_refusals_and_reconnects() {
    let mut hc = akio_media::HubConfig::default();
    hc.on_publish = Some(Arc::new(|_: &str, i: &PeerInfo| {
        if i.query == "token=ok" {
            Ok(())
        } else {
            Err("bad token".into())
        }
    }));
    let hub_b = Hub::new(hc);
    let srv = Engine::builder()
        .listen(
            Listener::tcp("127.0.0.1:0".parse().unwrap())
                .serve(RtmpServer::new(hub_b, RtmpConfig::default())),
        )
        .build()
        .unwrap();
    srv.start().unwrap();
    let addr = srv.local_addrs()[0];
    let e = Arc::new(client_engine());
    let hub_a = Hub::default();
    let _source = publish_paced(&hub_a, "src", H264, 30);

    let mut cfg = RtmpClientConfig::default();
    cfg.reconnect = Some(client::Reconnect::new(&e));
    let states = recording(&mut cfg);
    let refused = client::push(
        &e,
        &format!("rtmp://{addr}/live/s?token=bad"),
        &hub_a,
        "src",
        cfg,
    )
    .unwrap();
    wait_for("refused", 10, || refused.is_closed());
    let last = states.lock().unwrap().last().cloned().unwrap();
    assert_eq!(last.0, ClientState::Closed);
    assert!(
        matches!(&last.1, Some(ClientError::Rejected { code, description })
            if code == "NetStream.Publish.Unauthorized" && description == "bad token"),
        "{last:?}"
    );
    assert!(
        !states
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.0 == ClientState::Reconnecting)
    );

    let mut cfg = RtmpClientConfig::default();
    cfg.reconnect = Some(client::Reconnect::new(&e).initial_delay(Duration::from_millis(50)));
    let states = recording(&mut cfg);
    let proxy = Proxy::start(addr);
    let pusher = client::push(
        &e,
        &format!("rtmp://{}/live/s?token=ok", proxy.addr),
        &hub_a,
        "src",
        cfg,
    )
    .unwrap();
    wait_for("streaming", 10, || streaming(&pusher));
    // The connection is cut under it.
    proxy.cut();
    wait_for("streaming again", 15, || {
        pusher.reconnects() == 1 && pusher.state() == ClientState::Streaming
    });
    let got = states.lock().unwrap().clone();
    let i = got
        .iter()
        .position(|s| s.0 == ClientState::Reconnecting)
        .expect("Reconnecting told");
    assert!(got[i].1.is_some(), "Reconnecting carries the error");
    assert_eq!(got.last().unwrap().0, ClientState::Streaming);
    assert_eq!(pusher.stats().connections, 2);
    pusher.close();
    assert_eq!(
        states.lock().unwrap().last().unwrap(),
        &(ClientState::Closed, None)
    );
}

/// A297: a push to `rtmps://` runs over TLS to a server whose certificate the client's roots
/// trust, under the URL's host name; roots that do not trust it end the push.
#[test]
fn push_over_tls() {
    use akio::tls::{Certificate, ClientConfig, PrivateKey, RootCerts, ServerConfig, Tls};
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
    let e = client_engine();
    let mut roots = RootCerts::empty();
    roots.add(&Certificate::from_der(cert)).unwrap();
    let mut cfg = RtmpClientConfig::default();
    cfg.tls = Some(ClientConfig::builder().roots(roots).build().unwrap());
    cfg.addr = Some(addr);
    let url = format!("rtmps://localhost:{}/live/s", addr.port());

    let hub_a = Hub::default();
    let (in_b, _sb) = count(&hub_b, "live/s");
    let pusher = client::push(&e, &url, &hub_a, "src", cfg).unwrap();
    assert!(pusher.url().tls);
    wait_for("push subscribed", 10, || {
        streaming(&pusher) && hub_a.stream_info("src").is_some_and(|s| s.subscribers == 1)
    });
    let want = video_count(H264);
    let _source = publish_all(&hub_a, "src", H264);
    wait_for("video in B", 10, || {
        in_b.video.load(Ordering::Relaxed) >= want
    });
    assert_eq!(in_b.codecs(), [Codec::H264, Codec::Aac]);
    pusher.close();

    // Roots that do not trust the server: the handshake fails, the push ends.
    let mut cfg = RtmpClientConfig::default();
    let other = akio_x509::generate_simple_self_signed(["localhost"]).unwrap();
    let mut roots = RootCerts::empty();
    roots
        .add(&Certificate::from_der(other.0.as_der().to_vec()))
        .unwrap();
    cfg.tls = Some(ClientConfig::builder().roots(roots).build().unwrap());
    cfg.addr = Some(addr);
    let refused = client::push(&e, &url, &Hub::default(), "src", cfg).unwrap();
    wait_for("refused", 10, || refused.is_closed());
    assert!(
        matches!(
            refused.error(),
            Some(ClientError::Disconnected(_) | ClientError::TimedOut(_))
        ),
        "{:?}",
        refused.error()
    );
}

/// Follow-up of akit's A301: the server engine's graceful shutdown ends its sessions, so
/// `wait` does not sit out the 20 s shutdown timeout while a publisher and a player are
/// connected (each would keep its connection open). The player hears `NetStream.Play.Stop`,
/// the publisher's connection closes once what was queued for it is sent.
#[test]
fn server_engine_shutdown_ends_its_sessions() {
    let hub_b = Hub::default();
    let srv = Engine::builder()
        .config({
            let mut v = akio::Config::default();
            v.shutdown_timeout = Duration::from_secs(20);
            v
        })
        .listen(
            Listener::tcp("127.0.0.1:0".parse().unwrap())
                .serve(RtmpServer::new(hub_b.clone(), RtmpConfig::default())),
        )
        .build()
        .unwrap();
    srv.start().unwrap();
    let addr = srv.local_addrs()[0];
    let e = client_engine();
    let hub_a = Hub::default();
    let hub_c = Hub::default();
    let url = format!("rtmp://{addr}/live/s");
    let pusher = client::push(&e, &url, &hub_a, "src", RtmpClientConfig::default()).unwrap();
    wait_for("push subscribed", 10, || {
        streaming(&pusher) && hub_a.stream_info("src").is_some_and(|s| s.subscribers == 1)
    });
    let _source = publish_all(&hub_a, "src", H264);
    wait_for("published on B", 10, || {
        hub_b.stream_info("live/s").is_some_and(|s| s.publishing)
    });
    let puller = client::pull(&e, &url, &hub_c, "pulled", RtmpClientConfig::default()).unwrap();
    wait_for("pull streaming", 10, || streaming(&puller));
    let t0 = Instant::now();
    srv.shutdown();
    srv.wait();
    assert!(t0.elapsed() < Duration::from_secs(10), "{:?}", t0.elapsed());
    wait_for("both ended", 10, || {
        puller.is_closed() && pusher.is_closed()
    });
    assert_eq!(
        puller.error(),
        Some(ClientError::Ended("NetStream.Play.Stop".into()))
    );
    assert!(hub_b.stream_info("live/s").is_none_or(|s| !s.publishing));
}

fn have(tool: &str) -> bool {
    Command::new(tool)
        .arg("-version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Kill {
    fn wait_exit(&mut self, secs: u64) -> bool {
        let deadline = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < deadline {
            if let Ok(Some(s)) = self.0.try_wait() {
                return s.success();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }
}

/// Starts a client until the server listens: a refused connection is retried.
fn until_connected(mut start: impl FnMut() -> RtmpClient) -> RtmpClient {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let c = start();
        while matches!(c.state(), ClientState::Connecting) {
            std::thread::sleep(Duration::from_millis(10));
        }
        if !matches!(c.error(), Some(ClientError::Connect(_))) {
            return c;
        }
        drop(c);
        assert!(Instant::now() < deadline, "server never listened");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Starts ffmpeg listening (the command `ffmpeg` makes for a URL) on a port picked here, held
/// until right before ffmpeg starts, then a client of it (`client`) once it listens. Another
/// socket can still take the port before ffmpeg binds it, and ffmpeg then exits at once: both
/// start again on a fresh port (at most five tries).
fn with_ffmpeg_listening(
    ffmpeg: impl Fn(&str) -> Command,
    mut client: impl FnMut(&str) -> RtmpClient,
) -> (Kill, RtmpClient) {
    for tries in 1.. {
        let pick = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("rtmp://{}/live/s", pick.local_addr().unwrap());
        drop(pick);
        let mut ff = Kill(ffmpeg(&url).stdin(Stdio::null()).spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let c = client(&url);
            while matches!(c.state(), ClientState::Connecting) {
                std::thread::sleep(Duration::from_millis(10));
            }
            if !matches!(c.error(), Some(ClientError::Connect(_))) {
                return (ff, c);
            }
            drop(c);
            if tries < 5 && ff.0.try_wait().unwrap().is_some() {
                eprintln!("ffmpeg exited before listening: a fresh port");
                break;
            }
            assert!(Instant::now() < deadline, "server never listened");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    unreachable!()
}

/// `(codec_name, packets)` of each stream of `path`.
fn ffprobe_packets(path: &str) -> Vec<(String, usize)> {
    let out = Command::new("ffprobe")
        .args([
            "-v",
            "error",
            "-count_packets",
            "-show_entries",
            "stream=codec_name,nb_read_packets",
            "-of",
            "csv=p=0",
            path,
        ])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let (c, n) = l.trim().split_once(',')?;
            Some((c.to_owned(), n.parse().ok()?))
        })
        .collect()
}

fn out_file(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("akio-rtmp-client-{}-{name}", std::process::id()))
}

/// ffmpeg as the server our push publishes to (`ffmpeg -listen 1 -i rtmp://...`), then
/// ffprobe counts what it wrote.
#[test]
fn ffmpeg_receives_a_push() {
    if !have("ffmpeg") || !have("ffprobe") {
        eprintln!("ffmpeg/ffprobe not found: skipped");
        return;
    }
    let e = client_engine();
    for (flv, name, codec) in [(H264, "h264", "h264"), (H265, "h265", "hevc")] {
        let out = out_file(&format!("{name}.flv"));
        let hub = Hub::default();
        let (mut ff, pusher) = with_ffmpeg_listening(
            |url| {
                let mut c = Command::new("ffmpeg");
                c.args(["-v", "error", "-listen", "1", "-timeout", "20", "-i", url])
                    .args(["-c", "copy", "-f", "flv", "-y"])
                    .arg(&out);
                c
            },
            |url| client::push(&e, url, &hub, "src", RtmpClientConfig::default()).unwrap(),
        );
        wait_for("push subscribed", 10, || {
            streaming(&pusher) && hub.stream_info("src").is_some_and(|s| s.subscribers == 1)
        });
        let source = publish_all(&hub, "src", flv);
        // Let it drain, then the source leaves and the push unpublishes.
        std::thread::sleep(Duration::from_millis(300));
        drop(source);
        wait_for("push end", 10, || pusher.is_closed());
        assert!(ff.wait_exit(20), "ffmpeg failed or hung");
        let probe = ffprobe_packets(out.to_str().unwrap());
        let _ = std::fs::remove_file(&out);
        assert_eq!(
            probe.iter().find(|(c, _)| c == codec).map(|p| p.1),
            Some(video_count(flv)),
            "{name}: ffprobe said {probe:?}"
        );
        assert!(
            probe.iter().any(|(c, n)| c == "aac" && *n > 0),
            "{name}: ffprobe said {probe:?}"
        );
    }
}

/// ffmpeg as the server our pull plays from (`ffmpeg -re -i file -f flv -listen 1 rtmp://...`).
#[test]
fn ffmpeg_serves_a_pull() {
    if !have("ffmpeg") {
        eprintln!("ffmpeg not found: skipped");
        return;
    }
    let e = client_engine();
    for (flv, file, codec) in [
        (H264, "h264_aac.flv", Codec::H264),
        (H265, "h265_aac.flv", Codec::H265),
    ] {
        let hub = Hub::default();
        let (got, _sub) = count(&hub, "pulled");
        let (mut ff, puller) = with_ffmpeg_listening(
            |url| {
                let mut c = Command::new("ffmpeg");
                c.args(["-v", "error", "-re", "-i", &testdata(file)]).args([
                    "-c", "copy", "-f", "flv", "-listen", "1", "-timeout", "20", url,
                ]);
                c
            },
            |url| client::pull(&e, url, &hub, "pulled", RtmpClientConfig::default()).unwrap(),
        );
        // ffmpeg sends the file in real time and closes at its end.
        wait_for("pull end", 20, || puller.is_closed());
        assert!(
            matches!(puller.error(), Some(ClientError::Disconnected(_))),
            "{:?}",
            puller.error()
        );
        assert!(ff.wait_exit(10), "ffmpeg failed");
        assert_eq!(got.codecs(), [codec, Codec::Aac], "{file}");
        assert_eq!(
            got.video.load(Ordering::Relaxed),
            video_count(flv),
            "{file}"
        );
        assert!(got.audio.load(Ordering::Relaxed) > 0);
        assert!(got.closed.load(Ordering::Relaxed), "unpublished at the end");
    }
}

struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        if std::thread::panicking() {
            if let Ok(o) = Command::new("docker").args(["logs", &self.0]).output() {
                eprintln!(
                    "mediamtx logs:\n{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                );
            }
        }
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// mediamtx in Docker: push to it, pull it back, and ffprobe it. Needs Docker and the
/// `bluenviron/mediamtx` image:
/// `cargo test -p akio-media --test rtmp_client -- --ignored mediamtx`.
#[test]
#[ignore = "needs Docker (bluenviron/mediamtx); run with --ignored"]
fn mediamtx_push_and_pull() {
    let port = free_port();
    let out = Command::new("docker")
        .args(["run", "--rm", "-d", "-p"])
        .arg(format!("127.0.0.1:{port}:1935"))
        .arg("bluenviron/mediamtx:latest")
        .output()
        .expect("docker");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _c = Container(String::from_utf8_lossy(&out.stdout).trim().to_owned());
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    // Docker Desktop accepts on the mapped port before mediamtx listens: wait for its log line.
    wait_for("mediamtx", 30, || {
        Command::new("docker")
            .args(["logs", &_c.0])
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("[RTMP] started"))
    });
    let e = client_engine();
    for (flv, codec, name) in [(H264, Codec::H264, "h264"), (H265, Codec::H265, "hevc")] {
        let url = format!("rtmp://{addr}/live/{name}");
        let hub_a = Hub::default();
        let hub_c = Hub::default();
        let pusher = until_connected(|| {
            client::push(&e, &url, &hub_a, "src", RtmpClientConfig::default()).unwrap()
        });
        wait_for("push subscribed", 10, || {
            streaming(&pusher) && hub_a.stream_info("src").is_some_and(|s| s.subscribers == 1)
        });
        let feeder = publish_paced(&hub_a, "src", flv, 6);
        // mediamtx makes the path available once it has seen every track (about 2 s): a pull
        // before that is closed ("no stream is available"), so retry.
        let t = Instant::now();
        let mut attempt = 0;
        let (got, _sub, puller) = loop {
            attempt += 1;
            let path = format!("pulled{attempt}");
            let (got, sub) = count(&hub_c, &path);
            let puller = until_connected(|| {
                client::pull(&e, &url, &hub_c, &path, RtmpClientConfig::default()).unwrap()
            });
            while got.video.load(Ordering::Relaxed) < 25 && !puller.is_closed() {
                std::thread::sleep(Duration::from_millis(10));
            }
            if got.video.load(Ordering::Relaxed) >= 25 {
                break (got, sub, puller);
            }
            if t.elapsed() > Duration::from_secs(10) {
                let logs = Command::new("docker")
                    .args(["logs", &_c.0])
                    .output()
                    .unwrap();
                panic!(
                    "pull: {:?} video {}\n{}{}",
                    puller.error(),
                    got.video.load(Ordering::Relaxed),
                    String::from_utf8_lossy(&logs.stdout),
                    String::from_utf8_lossy(&logs.stderr)
                );
            }
            std::thread::sleep(Duration::from_millis(300));
        };
        assert_eq!(got.codecs(), [codec, Codec::Aac], "{name}");
        assert!(got.audio.load(Ordering::Relaxed) > 0);
        if have("ffprobe") {
            let probe = Command::new("ffprobe")
                .args(["-v", "error", "-rw_timeout", "5000000"])
                // mediamtx sends H.265 only to a client announcing it (Enhanced RTMP).
                .args(["-rtmp_enhanced_codecs", "hvc1,mp4a"])
                .args(["-show_entries", "stream=codec_name", "-of", "csv=p=0", &url])
                .output()
                .unwrap();
            let probe = String::from_utf8_lossy(&probe.stdout).into_owned();
            assert!(probe.contains(name) && probe.contains("aac"), "{probe:?}");
        }
        feeder.join().unwrap();
        wait_for("push end", 10, || pusher.is_closed());
        assert_eq!(
            pusher.error(),
            Some(ClientError::Hub(HubError::Unpublished))
        );
        wait_for("pull end", 15, || puller.is_closed());
    }
}

/// The server's host name moves to another address while the clients reconnect: a push and a
/// pull of `rtmp://$AKIO_MOVING_RTMP/live/mv`, both reconnecting, must find the server at
/// its new address (the name is looked up again on every try). Run by
/// `tools/interop/media/rtsp-server-redirect.sh rtmp`, which moves the name `rtmpsrv` from one
/// mediamtx container to another on a Docker network; skipped without the variable.
#[test]
fn rtmp_server_moves_to_another_address() {
    use std::io::Write as _;
    let Ok(srv) = std::env::var("AKIO_MOVING_RTMP") else {
        eprintln!(
            "AKIO_MOVING_RTMP not set: skipped (see tools/interop/media/rtsp-server-redirect.sh)"
        );
        return;
    };
    let e = Arc::new(client_engine());
    let mut cfg = RtmpClientConfig::default();
    cfg.reconnect = Some(
        akio_media::Reconnect::new(&e)
            .initial_delay(Duration::from_millis(200))
            .max_delay(Duration::from_secs(1)),
    );
    let hub = Hub::default();
    let _feeder = publish_paced(&hub, "src", H264, 1000);
    let url = format!("rtmp://{srv}/live/mv");
    let push = client::push(&e, &url, &hub, "src", cfg.clone()).unwrap();
    let (got, _sub) = count(&hub, "back");
    let pull = client::pull(&e, &url, &hub, "back", cfg).unwrap();
    wait_for("media back", 30, || got.video.load(Ordering::Relaxed) > 50);
    let first = (push.addr(), pull.addr());
    println!("READY: push {} pull {}", first.0, first.1);
    std::io::stdout().flush().unwrap();
    let secs = std::env::var("AKIO_MOVING_WAIT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(120);
    wait_for("both reconnected", secs, || {
        push.reconnects() >= 1
            && pull.reconnects() >= 1
            && push.state() == ClientState::Streaming
            && pull.state() == ClientState::Streaming
    });
    let before = got.video.load(Ordering::Relaxed);
    wait_for("media from the new server", 30, || {
        got.video.load(Ordering::Relaxed) > before + 50
    });
    assert_ne!(push.addr(), first.0, "push dialed the old address");
    assert_ne!(pull.addr(), first.1, "pull dialed the old address");
    println!(
        "MOVED: push {} -> {} ({} reconnects), pull {} -> {} ({} reconnects)",
        first.0,
        push.addr(),
        push.reconnects(),
        first.1,
        pull.addr(),
        pull.reconnects()
    );
    drop((push, pull));
}
