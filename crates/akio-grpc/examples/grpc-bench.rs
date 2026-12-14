//! Unary gRPC benchmark: server, external client, and legacy in-process loopback modes.
//!
//! Server mode (matches `http-bench` CLI conventions, serving `/bench.Echo/Unary` with real
//! `akio-protobuf` decode/encode and `/bench.Echo/Raw` without protobuf):
//!
//!   `grpc-bench server <addr> <threads> <epoll|uring|work-stealing>`
//!
//! External client mode (drives akio-grpc, tonic, or grpc-go with the exact same protobuf
//! `bench.EchoMessage` on the wire; when `server_pid` is given on Linux, samples `/proc/<pid>/stat`
//! over the measured window for server CPU ns/call):
//!
//!   `grpc-bench client <addr> <pb|pb-e2e|raw> <conns> <depth> <secs> <bytes> <threads> [server_pid] [clk_tck]`
//!
//! Legacy in-process loopback mode (preserved for older scripts):
//!
//!   `grpc-bench [conns] [depth] [secs] [payload] [timeout_ms]`

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use akio::{Backend, Engine, Listener, Scheduling, WorkStealingConfig};
use akio_grpc::{CallOptions, Code, GrpcClient, GrpcServer, Status, codec};
use akio_http::h2client::{H2Client, H2Options};
use akio_protobuf::{
    DecodeError, Message as PbMessage,
    encoding::{self as pb, BytesCodec, Int64, Reader, StringCodec, Uint64, WireType},
};

/// `bench.EchoMessage` from `crates/akio-grpc/proto/bench_echo.proto`, implemented identically to
/// `akio-protobuf-build` output.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct EchoMessage {
    id: u64,
    timestamp: i64,
    tag: String,
    payload: Vec<u8>,
}

impl PbMessage for EchoMessage {
    fn encode_raw(&self, buf: &mut Vec<u8>) {
        pb::encode_implicit::<Uint64>(1, &self.id, buf);
        pb::encode_implicit::<Int64>(2, &self.timestamp, buf);
        pb::encode_implicit::<StringCodec>(3, &self.tag, buf);
        pb::encode_implicit::<BytesCodec>(4, &self.payload, buf);
    }

    fn encoded_len(&self) -> usize {
        pb::implicit_len::<Uint64>(1, &self.id)
            + pb::implicit_len::<Int64>(2, &self.timestamp)
            + pb::implicit_len::<StringCodec>(3, &self.tag)
            + pb::implicit_len::<BytesCodec>(4, &self.payload)
    }

    fn merge_field(
        &mut self,
        field: u32,
        wire_type: WireType,
        r: &mut Reader<'_>,
    ) -> Result<(), DecodeError> {
        match field {
            1 if pb::accepts::<Uint64>(wire_type) => {
                pb::merge_value::<Uint64>(1, wire_type, r, &mut self.id)
            }
            2 if pb::accepts::<Int64>(wire_type) => {
                pb::merge_value::<Int64>(2, wire_type, r, &mut self.timestamp)
            }
            3 if pb::accepts::<StringCodec>(wire_type) => {
                pb::merge_value::<StringCodec>(3, wire_type, r, &mut self.tag)
            }
            4 if pb::accepts::<BytesCodec>(wire_type) => {
                pb::merge_value::<BytesCodec>(4, wire_type, r, &mut self.payload)
            }
            _ => r.skip_field(field, wire_type).map(drop),
        }
    }
}

impl codec::Message for EchoMessage {
    fn encode_to(&self, buf: &mut Vec<u8>) {
        PbMessage::encode(self, buf);
    }

    fn decode_from(bytes: &[u8]) -> Result<Self, Status> {
        <Self as PbMessage>::decode(bytes)
            .map_err(|e| Status::new(Code::InvalidArgument, e.to_string()))
    }
}

/// Builds an `EchoMessage` whose protobuf wire size matches `target_bytes` (for `target_bytes >= 24`).
fn make_echo_message(target_bytes: usize) -> EchoMessage {
    let mut msg = EchoMessage {
        id: 1_000,
        timestamp: 1_700_000_000,
        tag: "bench-echo".to_owned(),
        payload: Vec::new(),
    };
    let header_len = msg.encoded_len();
    // Solve for payload length `n` such that `header_len + 1 + varint_len(n) + n == target_bytes`.
    if target_bytes > header_len + 2 {
        let rem = target_bytes - header_len - 1;
        let mut n = rem.saturating_sub(1);
        for _ in 0..4 {
            let vlen = pb::varint_len(n as u64);
            let want = rem.saturating_sub(vlen);
            if want == n {
                break;
            }
            n = want;
        }
        msg.payload = vec![b'x'; n];
    }
    msg
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClientMode {
    /// Calls `/bench.Echo/Unary` with pre-encoded valid protobuf bytes (isolates server pb cost).
    Pb,
    /// Calls `/bench.Echo/Unary` and also encodes/decodes protobuf on the client per call.
    PbE2e,
    /// Calls `/bench.Echo/Raw` with raw bytes (no protobuf decode/encode on server or client).
    Raw,
}

impl ClientMode {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "pb" => Some(Self::Pb),
            "pb-e2e" => Some(Self::PbE2e),
            "raw" => Some(Self::Raw),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Pb => "pb",
            Self::PbE2e => "pb-e2e",
            Self::Raw => "raw",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Self::Pb | Self::PbE2e => "/bench.Echo/Unary",
            Self::Raw => "/bench.Echo/Raw",
        }
    }
}

/// Reads user + system CPU ticks of `pid` from `/proc/<pid>/stat` (Linux).
fn server_cpu_ticks(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after = text.rsplit_once(')')?.1;
    let mut fields = after.split_whitespace();
    let utime: u64 = fields.nth(11)?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    Some(utime + stime)
}

fn run_server(args: &[String]) -> std::io::Result<()> {
    if args.len() < 3 {
        eprintln!("usage: grpc-bench server <addr> <threads> <epoll|uring|work-stealing>");
        std::process::exit(2);
    }
    let addr: SocketAddr = args[0].parse().expect("server address");
    let threads: usize = args[1].parse().expect("threads");
    let backend = match args[2].as_str() {
        "uring" => Backend::IoUring(Default::default()),
        _ => Backend::Epoll,
    };
    let work_stealing = args[2] == "work-stealing";

    let grpc = GrpcServer::new()
        .unary("/bench.Echo/Unary", |_md, req, sink| {
            let mut msg = match codec::decode::<EchoMessage>(&req) {
                Ok(m) => m,
                Err(st) => return sink.finish(st),
            };
            msg.id = msg.id.wrapping_add(1);
            sink.send_message(&msg);
            sink.finish(Status::ok());
        })
        .unary("/bench.Echo/Raw", |_md, req, sink| {
            sink.send(&req);
            sink.finish(Status::ok());
        });

    let mut listener = Listener::tcp(addr).backend(backend);
    listener = if work_stealing {
        listener.scheduling(Scheduling::WorkStealing(WorkStealingConfig::new(
            1, threads,
        )))
    } else {
        listener.scheduling(Scheduling::EventLoops).threads(threads)
    };
    let engine = Engine::builder()
        .listen(listener.serve(akio_http::serve(grpc)))
        .build()?;
    println!("listening on {:?}", engine.local_addrs());
    engine.run()
}

struct ClientDriver {
    client: GrpcClient,
    mode: ClientMode,
    req_msg: EchoMessage,
    req_bytes: Vec<u8>,
    expected_len: usize,
    done: AtomicU64,
    failed: AtomicU64,
    stop: Arc<AtomicBool>,
}

fn issue_client(d: &Arc<ClientDriver>) {
    if d.stop.load(Ordering::Relaxed) {
        return;
    }
    let d2 = d.clone();
    let d_msg = d.clone();
    let expected_len = d.expected_len;
    let mode = d.mode;
    let expected_id = d.req_msg.id.wrapping_add(1);
    let expected_payload_len = d.req_msg.payload.len();
    let got_ok = Arc::new(AtomicBool::new(false));
    let got_ok_done = got_ok.clone();

    let sink = d.client.bidi(
        mode.path(),
        CallOptions::default(),
        move |m| {
            let valid = match mode {
                ClientMode::Pb | ClientMode::Raw => m.len() == expected_len,
                ClientMode::PbE2e => match codec::decode::<EchoMessage>(&m) {
                    Ok(reply) => {
                        reply.id == expected_id && reply.payload.len() == expected_payload_len
                    }
                    Err(_) => false,
                },
            };
            if valid {
                got_ok.store(true, Ordering::Relaxed);
            } else {
                d_msg.failed.fetch_add(1, Ordering::Relaxed);
            }
        },
        move |st, _| {
            if st.code == Code::Ok && got_ok_done.load(Ordering::Relaxed) {
                d2.done.fetch_add(1, Ordering::Relaxed);
            } else if !d2.stop.load(Ordering::Relaxed) {
                d2.failed.fetch_add(1, Ordering::Relaxed);
            }
            issue_client(&d2);
        },
    );
    let sent = match mode {
        ClientMode::Pb | ClientMode::Raw => sink.send(&d.req_bytes),
        ClientMode::PbE2e => sink.send_message(&d.req_msg),
    };
    if !sent && !d.stop.load(Ordering::Relaxed) {
        d.failed.fetch_add(1, Ordering::Relaxed);
    }
    sink.close_send();
}

fn run_client(args: &[String]) -> std::io::Result<()> {
    if args.len() < 7 {
        eprintln!(
            "usage: grpc-bench client <addr> <pb|pb-e2e|raw> <conns> <depth> <secs> <bytes> <threads> [server_pid] [clk_tck]"
        );
        std::process::exit(2);
    }
    let addr: SocketAddr = args[0].parse().expect("server address");
    let mode = ClientMode::parse(&args[1]).expect("mode (pb|pb-e2e|raw)");
    let conns: usize = args[2].parse().expect("conns");
    let depth: usize = args[3].parse().expect("depth");
    let secs: u64 = args[4].parse().expect("secs");
    let target_bytes: usize = args[5].parse().expect("bytes");
    let client_threads: usize = args[6].parse().expect("client threads");
    let server_pid: u32 = args.get(7).and_then(|s| s.parse().ok()).unwrap_or(0);
    let clk_tck: u64 = args
        .get(8)
        .and_then(|s| s.parse().ok())
        .filter(|&v| v > 0)
        .unwrap_or(100);

    let req_msg = make_echo_message(target_bytes);
    let req_bytes = codec::encode(&req_msg);
    let base = format!("http://{addr}");

    let engine = Arc::new(
        Engine::builder()
            .client_threads(client_threads)
            .build()?,
    );
    engine.start()?;

    let stop = Arc::new(AtomicBool::new(false));
    let mut drivers = Vec::with_capacity(conns);
    let mut expected_len = req_bytes.len();
    for i in 0..conns {
        let h2 = H2Client::dial_blocking(&engine, addr, None, H2Options::default())?;
        let client = GrpcClient::new(h2, &base);
        // Verify full wire semantics on the first connection before timed load starts.
        if i == 0 {
            let mut opts = CallOptions::default();
            opts.timeout = Some(Duration::from_secs(5));
            let reply_bytes = client
                .unary(mode.path(), &req_bytes, opts)
                .map_err(|st| std::io::Error::other(format!("warm-up check failed: {st}")))?;
            match mode {
                ClientMode::Pb | ClientMode::PbE2e => {
                    let reply = codec::decode::<EchoMessage>(&reply_bytes).map_err(|st| {
                        std::io::Error::other(format!("warm-up decode failed: {st}"))
                    })?;
                    let want = EchoMessage {
                        id: req_msg.id.wrapping_add(1),
                        timestamp: req_msg.timestamp,
                        tag: req_msg.tag.clone(),
                        payload: req_msg.payload.clone(),
                    };
                    if reply != want {
                        return Err(std::io::Error::other(format!(
                            "warm-up reply mismatch: id={} (want {}), tag={:?}, payload_len={}",
                            reply.id,
                            want.id,
                            reply.tag,
                            reply.payload.len()
                        )));
                    }
                    expected_len = reply_bytes.len();
                }
                ClientMode::Raw => {
                    if reply_bytes != req_bytes {
                        return Err(std::io::Error::other(format!(
                            "warm-up raw mismatch: got {} bytes, want {}",
                            reply_bytes.len(),
                            req_bytes.len()
                        )));
                    }
                    expected_len = reply_bytes.len();
                }
            }
        }
        drivers.push(Arc::new(ClientDriver {
            client,
            mode,
            req_msg: req_msg.clone(),
            req_bytes: req_bytes.clone(),
            expected_len,
            done: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            stop: stop.clone(),
        }));
    }

    for d in &drivers {
        for _ in 0..depth {
            issue_client(d);
        }
    }

    // 1 s warm-up under full concurrency.
    std::thread::sleep(Duration::from_secs(1));

    let totals = || {
        let mut ok = 0u64;
        let mut fail = 0u64;
        for d in &drivers {
            ok += d.done.load(Ordering::Relaxed);
            fail += d.failed.load(Ordering::Relaxed);
        }
        (ok, fail)
    };

    let (c0, f0) = totals();
    let s0 = server_cpu_ticks(server_pid);
    let t0 = Instant::now();
    std::thread::sleep(Duration::from_secs(secs));
    let el = t0.elapsed();
    let s1 = server_cpu_ticks(server_pid);
    let (c1, f1) = totals();
    stop.store(true, Ordering::Relaxed);

    let calls = c1.saturating_sub(c0);
    let fails = f1; // count any warm-up or measured failure
    let rate = calls as f64 / el.as_secs_f64();
    let srv_cpu_secs = match (s0, s1) {
        (Some(a), Some(b)) => b.saturating_sub(a) as f64 / clk_tck as f64,
        _ => 0.0,
    };
    let srv_ns = if calls > 0 && srv_cpu_secs > 0.0 {
        srv_cpu_secs * 1e9 / calls as f64
    } else {
        0.0
    };
    println!(
        "grpc-bench client mode={} conns={conns} depth={depth} bytes={} threads={client_threads}: \
         {rate:.0} calls/s ({calls} in {:.2} s, srv_cpu {srv_cpu_secs:.3} s, {srv_ns:.0} ns/call, \
         {fails} failed)",
        mode.name(),
        req_bytes.len(),
        el.as_secs_f64(),
    );

    std::thread::sleep(Duration::from_millis(100));
    engine.shutdown();
    engine.wait();

    if fails > 0 || calls == 0 || f0 > 0 {
        std::process::exit(1);
    }
    Ok(())
}

// ---- legacy in-process loopback mode ---------------------------------------------------------

fn arg(i: usize, default: u64) -> u64 {
    std::env::args()
        .nth(i)
        .and_then(|a| a.parse().ok())
        .unwrap_or(default)
}

struct LegacyDriver {
    client: GrpcClient,
    payload: Vec<u8>,
    timeout: Option<Duration>,
    done: AtomicU64,
    stop: Arc<AtomicBool>,
}

fn issue_legacy(d: &Arc<LegacyDriver>) {
    if d.stop.load(Ordering::Relaxed) {
        return;
    }
    let mut opts = CallOptions::default();
    opts.timeout = d.timeout;
    let d2 = d.clone();
    let sink = d.client.bidi(
        "/bench.Echo/Unary",
        opts,
        |_m| {},
        move |st, _| {
            if st.code == Code::Ok {
                d2.done.fetch_add(1, Ordering::Relaxed);
            }
            issue_legacy(&d2);
        },
    );
    sink.send(&d.payload);
    sink.close_send();
}

fn run_legacy() -> std::io::Result<()> {
    let conns = arg(1, 4) as usize;
    let depth = arg(2, 64) as usize;
    let secs = arg(3, 5);
    let payload = vec![b'x'; arg(4, 64) as usize];
    let timeout = match arg(5, 0) {
        0 => None,
        ms => Some(Duration::from_millis(ms)),
    };
    let grpc = GrpcServer::new().unary("/bench.Echo/Unary", |_md, req, sink| {
        sink.send(&req);
        sink.finish(Status::ok());
    });
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let e = Arc::new(
        Engine::builder()
            .listen(
                Listener::tcp("127.0.0.1:0".parse().expect("addr"))
                    .threads((threads / 2).max(1))
                    .serve(akio_http::serve(grpc)),
            )
            .client_threads((threads / 2).max(1))
            .build()?,
    );
    e.start()?;
    let addr = e.local_addrs()[0];
    let base = format!("http://{addr}");
    let stop = Arc::new(AtomicBool::new(false));
    let drivers: Vec<_> = (0..conns)
        .map(|_| {
            let h2 = H2Client::dial_blocking(&e, addr, None, H2Options::default())?;
            Ok(Arc::new(LegacyDriver {
                client: GrpcClient::new(h2, &base),
                payload: payload.clone(),
                timeout,
                done: AtomicU64::new(0),
                stop: stop.clone(),
            }))
        })
        .collect::<std::io::Result<_>>()?;
    for d in &drivers {
        for _ in 0..depth {
            issue_legacy(d);
        }
    }
    std::thread::sleep(Duration::from_secs(1)); // warm-up
    let count = || {
        drivers
            .iter()
            .map(|d| d.done.load(Ordering::Relaxed))
            .sum::<u64>()
    };
    let (c0, t0) = (count(), Instant::now());
    std::thread::sleep(Duration::from_secs(secs));
    let (c1, el) = (count(), t0.elapsed());
    stop.store(true, Ordering::Relaxed);
    println!(
        "grpc conns={conns} depth={depth} payload={} timeout={timeout:?}: {:.0} calls/s",
        payload.len(),
        (c1 - c0) as f64 / el.as_secs_f64()
    );
    std::thread::sleep(Duration::from_millis(200));
    e.shutdown();
    e.wait();
    Ok(())
}

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("server") => run_server(&args[1..]),
        Some("client") => run_client(&args[1..]),
        _ => run_legacy(),
    }
}
