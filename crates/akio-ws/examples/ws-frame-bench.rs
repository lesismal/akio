//! Micro-benchmark of WebSocket frame parsing, masking and UTF-8 validation, plus an end-to-end
//! loopback echo sanity mode for A/B comparisons (`M15-T14`).
//!
//! Usage:
//!   ws-frame-bench micro [--filter SUBSTR] [--min-ms 150]
//!   ws-frame-bench echo-server <addr> <threads> <epoll|uring>
//!   ws-frame-bench echo-client <addr> <conns> <pipeline> <text|utf8|binary> <msg_bytes> <secs> <threads>

use std::{
    hint::black_box,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use akio::{Backend, Engine, Listener, Scheduling};
use akio_http::{
    Context, Router, WsOptions, serve,
    ws::{MessageRef, WsHandler, WsSender},
};
use akio_ws::protocol::{Decoder, EventRef, Opcode, Role, encode_frame, encode_frame_masked};

const KEY: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("micro") => run_micro(&args[2..]),
        Some("echo-server") => run_echo_server(&args[2..]),
        Some("echo-client") => run_echo_client(&args[2..]),
        _ => {
            eprintln!("usage:");
            eprintln!("  {} micro [--filter SUBSTR] [--min-ms 150]", args[0]);
            eprintln!("  {} echo-server <addr> <threads> <epoll|uring>", args[0]);
            eprintln!(
                "  {} echo-client <addr> <conns> <pipeline> <text|utf8|binary> <msg_bytes> <secs> <threads>",
                args[0]
            );
            std::process::exit(2);
        }
    }
}

fn make_binary(len: usize) -> Vec<u8> {
    let mut x = 0x9e37_79b9u32;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

fn make_ascii(len: usize) -> Vec<u8> {
    let pat = b"{\"type\":\"msg\",\"id\":123456789,\"text\":\"The quick brown fox jumps over the lazy dog!\"} ";
    pat.iter().copied().cycle().take(len).collect()
}

fn make_multibyte(len: usize) -> Vec<u8> {
    // Mix of 3-byte CJK, 2-byte Latin/Cyrillic, and 4-byte emoji (no ASCII).
    let pat = "你好世界こんにちは안녕Привет🎉🚀🌍αβγδε café naïve résumé 日本語テスト".as_bytes();
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        out.extend_from_slice(pat);
    }
    let mut end = len.min(out.len());
    while end > 0 && std::str::from_utf8(&out[..end]).is_err() {
        end -= 1;
    }
    while end < len {
        out.truncate(end);
        let rem = len - end;
        match rem {
            1 => out.push(b'a'),
            2 => out.extend_from_slice("é".as_bytes()),
            3 => out.extend_from_slice("中".as_bytes()),
            _ => out.extend_from_slice("🚀".as_bytes()),
        }
        end = out.len();
    }
    out.truncate(len);
    assert!(std::str::from_utf8(&out).is_ok());
    out
}

fn make_mixed_utf8(len: usize) -> Vec<u8> {
    // ~90% ASCII JSON with occasional CJK/European/emoji values.
    let pat = "{\"user\":\"alice_01\",\"city\":\"München\",\"msg\":\"hello world 1234567890 ok\",\"tag\":\"测试🚀\"},\n"
        .as_bytes();
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        out.extend_from_slice(pat);
    }
    let mut end = len.min(out.len());
    while end > 0 && std::str::from_utf8(&out[..end]).is_err() {
        end -= 1;
    }
    out.truncate(end);
    while out.len() < len {
        out.push(b' ');
    }
    assert!(std::str::from_utf8(&out).is_ok());
    out
}

fn measure<F>(
    group: &str,
    name: &str,
    payload_bytes_per_op: usize,
    ops_per_call: usize,
    min_ms: u64,
    filter: Option<&str>,
    mut f: F,
) where
    F: FnMut() -> usize,
{
    if let Some(sub) = filter {
        if !name.contains(sub) && !group.contains(sub) {
            return;
        }
    }
    // Warm up and calibrate batch size so each sample runs at least `min_ms`.
    let warmup_end = Instant::now() + Duration::from_millis(25);
    let mut warm_calls = 0u64;
    let mut sink = 0usize;
    while Instant::now() < warmup_end {
        sink = sink.wrapping_add(f());
        warm_calls += 1;
    }
    black_box(sink);

    let min_dur = Duration::from_millis(min_ms);
    let target_calls = ((u128::from(warm_calls) * u128::from(min_ms)) / 25).max(8) as u64;
    let mut calls = target_calls;
    let (elapsed, total_calls) = loop {
        let t0 = Instant::now();
        let mut acc = 0usize;
        for _ in 0..calls {
            acc = acc.wrapping_add(f());
        }
        black_box(acc);
        let dt = t0.elapsed();
        if dt >= min_dur || calls >= 100_000_000 {
            break (dt, calls);
        }
        let scale = ((min_dur.as_nanos() * 11 / 10) / dt.as_nanos().max(1)).clamp(2, 16) as u64;
        calls = calls.saturating_mul(scale);
    };

    let total_ops = total_calls as f64 * ops_per_call as f64;
    let secs = elapsed.as_secs_f64();
    let ns_per_op = (secs * 1e9) / total_ops;
    let mib_s = (total_ops * payload_bytes_per_op as f64) / (1024.0 * 1024.0) / secs;
    println!(
        "micro\t{group}\t{name}\t{payload_bytes_per_op}\t{}\t{ns_per_op:.2}\t{mib_s:.2}",
        total_ops as u64
    );
}

fn run_micro(args: &[String]) {
    let mut filter: Option<String> = None;
    let mut min_ms: u64 = 150;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--filter" => {
                i += 1;
                filter = args.get(i).cloned();
            }
            "--min-ms" => {
                i += 1;
                min_ms = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .expect("--min-ms number");
            }
            other => {
                eprintln!("unknown micro arg: {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }
    let flt = filter.as_deref();
    println!("suite\tgroup\tcase\tpayload_bytes\tops\tns_per_op\tmib_s");

    // -------------------------------------------------------------------------
    // 1. Frame parsing (Decoder::decode_ref)
    // -------------------------------------------------------------------------
    for &(label, size) in &[
        ("parse_srv_bin_16", 16usize),
        ("parse_srv_bin_64", 64),
        ("parse_srv_bin_125", 125),
        ("parse_srv_bin_1k", 1024),
        ("parse_srv_bin_16k", 16 * 1024),
        ("parse_srv_bin_64k", 64 * 1024),
    ] {
        let payload = make_binary(size);
        let mut wire = Vec::new();
        encode_frame_masked(Opcode::Binary, true, false, &payload, KEY, &mut wire);
        let mut dec = Decoder::new(Role::Server, 1 << 20, None);
        measure("parse", label, size, 1, min_ms, flt, || {
            let mut got = 0usize;
            dec.decode_ref(black_box(&wire), |ev| {
                if let EventRef::Binary(b) = ev {
                    got += b.len();
                    black_box(b.as_ptr());
                }
                true
            })
            .expect("decode");
            got
        });
    }

    // Batched short frames in one read (pipelined echo pattern).
    for &(label, size) in &[
        ("parse_srv_bin_batch64_16b", 16usize),
        ("parse_srv_bin_batch64_64b", 64),
    ] {
        let payload = make_binary(size);
        let mut wire = Vec::new();
        for n in 0..64u8 {
            let k = [KEY[0] ^ n, KEY[1], KEY[2], KEY[3]];
            encode_frame_masked(Opcode::Binary, true, false, &payload, k, &mut wire);
        }
        let mut dec = Decoder::new(Role::Server, 1 << 20, None);
        measure("parse", label, size, 64, min_ms, flt, || {
            let mut got = 0usize;
            dec.decode_ref(black_box(&wire), |ev| {
                if let EventRef::Binary(b) = ev {
                    got += b.len();
                }
                true
            })
            .expect("decode");
            got
        });
    }

    // Client role (unmasked binary: header parse + zero-copy borrow).
    for &(label, size) in &[
        ("parse_cli_bin_64", 64usize),
        ("parse_cli_bin_1k", 1024),
        ("parse_cli_bin_64k", 64 * 1024),
    ] {
        let payload = make_binary(size);
        let mut wire = Vec::new();
        encode_frame(Opcode::Binary, true, false, &payload, &mut wire);
        let mut dec = Decoder::new(Role::Client, 1 << 20, None);
        measure("parse", label, size, 1, min_ms, flt, || {
            let mut got = 0usize;
            dec.decode_ref(black_box(&wire), |ev| {
                if let EventRef::Binary(b) = ev {
                    got += b.len();
                    black_box(b.as_ptr());
                }
                true
            })
            .expect("decode");
            got
        });
    }

    // Fragmented binary message (8 x 1 KiB) with interleaved Ping.
    {
        let chunk = make_binary(1024);
        let mut wire = Vec::new();
        for idx in 0..8usize {
            let op = if idx == 0 {
                Opcode::Binary
            } else {
                Opcode::Continue
            };
            encode_frame_masked(op, idx == 7, false, &chunk, KEY, &mut wire);
            if idx == 3 {
                encode_frame_masked(
                    Opcode::Ping,
                    true,
                    false,
                    b"ping-payload-16!",
                    KEY,
                    &mut wire,
                );
            }
        }
        let mut dec = Decoder::new(Role::Server, 1 << 20, None);
        measure(
            "parse",
            "parse_srv_frag_8x1k",
            8 * 1024,
            1,
            min_ms,
            flt,
            || {
                let mut got = 0usize;
                dec.decode_ref(black_box(&wire), |ev| {
                    match ev {
                        EventRef::Binary(b) | EventRef::Ping(b) => got += b.len(),
                        _ => {}
                    }
                    true
                })
                .expect("decode");
                got
            },
        );
    }

    // Split reads across header + payload (7-byte chunks -> header split + non-zero mask_pos).
    {
        let payload = make_binary(64);
        let mut wire = Vec::new();
        for _ in 0..16 {
            encode_frame_masked(Opcode::Binary, true, false, &payload, KEY, &mut wire);
        }
        let mut dec = Decoder::new(Role::Server, 1 << 20, None);
        measure(
            "parse",
            "parse_srv_split_7b_64b",
            64,
            16,
            min_ms,
            flt,
            || {
                let mut got = 0usize;
                for piece in black_box(wire.as_slice()).chunks(7) {
                    dec.decode_ref(piece, |ev| {
                        if let EventRef::Binary(b) = ev {
                            got += b.len();
                        }
                        true
                    })
                    .expect("decode");
                }
                got
            },
        );
    }

    // Control frame (masked Ping 16B).
    {
        let mut wire = Vec::new();
        for _ in 0..64 {
            encode_frame_masked(
                Opcode::Ping,
                true,
                false,
                b"0123456789abcdef",
                KEY,
                &mut wire,
            );
        }
        let mut dec = Decoder::new(Role::Server, 1 << 20, None);
        measure(
            "parse",
            "parse_srv_ctrl_ping_16b",
            16,
            64,
            min_ms,
            flt,
            || {
                let mut got = 0usize;
                dec.decode_ref(black_box(&wire), |ev| {
                    if let EventRef::Ping(b) = ev {
                        got += b.len();
                    }
                    true
                })
                .expect("decode");
                got
            },
        );
    }

    // -------------------------------------------------------------------------
    // 2. Masking (encode_frame_masked + unaligned + non-zero mask_pos)
    // -------------------------------------------------------------------------
    for &(label, size) in &[
        ("mask_enc_7", 7usize),
        ("mask_enc_16", 16),
        ("mask_enc_64", 64),
        ("mask_enc_125", 125),
        ("mask_enc_1k", 1024),
        ("mask_enc_4k", 4096),
        ("mask_enc_64k", 64 * 1024),
        ("mask_enc_256k", 256 * 1024),
    ] {
        let payload = make_binary(size);
        let mut out = Vec::with_capacity(size + 16);
        measure("mask", label, size, 1, min_ms, flt, || {
            out.clear();
            encode_frame_masked(
                Opcode::Binary,
                true,
                false,
                black_box(&payload),
                KEY,
                &mut out,
            );
            black_box(out.as_ptr());
            out.len()
        });
    }

    // Unaligned source slices into encode_frame_masked (offsets 1, 3, 7).
    for &(label, size, off) in &[
        ("mask_enc_unaligned_off1_4k", 4096usize, 1usize),
        ("mask_enc_unaligned_off3_4k", 4096, 3),
        ("mask_enc_unaligned_off7_64k", 64 * 1024, 7),
    ] {
        let raw = make_binary(size + off + 8);
        let payload = &raw[off..off + size];
        let mut out = Vec::with_capacity(size + 16);
        measure("mask", label, size, 1, min_ms, flt, || {
            out.clear();
            encode_frame_masked(
                Opcode::Binary,
                true,
                false,
                black_box(payload),
                KEY,
                &mut out,
            );
            black_box(out.as_ptr());
            out.len()
        });
    }

    // Unaligned wire buffers into Decoder::decode_ref (offsets 1, 3).
    for &(label, size, off) in &[
        ("mask_dec_unaligned_off1_4k", 4096usize, 1usize),
        ("mask_dec_unaligned_off3_64k", 64 * 1024, 3),
    ] {
        let payload = make_binary(size);
        let mut raw = vec![0u8; off];
        encode_frame_masked(Opcode::Binary, true, false, &payload, KEY, &mut raw);
        let wire = &raw[off..];
        let mut dec = Decoder::new(Role::Server, 1 << 20, None);
        measure("mask", label, size, 1, min_ms, flt, || {
            let mut got = 0usize;
            dec.decode_ref(black_box(wire), |ev| {
                if let EventRef::Binary(b) = ev {
                    got += b.len();
                }
                true
            })
            .expect("decode");
            got
        });
    }

    // Split payload across odd-sized chunks (exercises non-zero mask_pos 1, 2, 3 in Decoder::append).
    {
        let size = 4096usize;
        let payload = make_binary(size);
        let mut wire = Vec::new();
        encode_frame_masked(Opcode::Binary, true, false, &payload, KEY, &mut wire);
        let mut dec = Decoder::new(Role::Server, 1 << 20, None);
        measure(
            "mask",
            "mask_dec_split_pos_4k",
            size,
            1,
            min_ms,
            flt,
            || {
                let mut got = 0usize;
                for piece in black_box(wire.as_slice()).chunks(503) {
                    dec.decode_ref(piece, |ev| {
                        if let EventRef::Binary(b) = ev {
                            got += b.len();
                        }
                        true
                    })
                    .expect("decode");
                }
                got
            },
        );
    }

    // -------------------------------------------------------------------------
    // 3. UTF-8 validation (unmasked pure UTF-8 + masked fused + multi-byte + incremental)
    // -------------------------------------------------------------------------
    for &(label, size) in &[
        ("utf8_cli_ascii_64", 64usize),
        ("utf8_cli_ascii_1k", 1024),
        ("utf8_cli_ascii_16k", 16 * 1024),
        ("utf8_cli_ascii_64k", 64 * 1024),
    ] {
        let payload = make_ascii(size);
        let mut wire = Vec::new();
        encode_frame(Opcode::Text, true, false, &payload, &mut wire);
        let mut dec = Decoder::new(Role::Client, 1 << 20, None);
        measure("utf8", label, size, 1, min_ms, flt, || {
            let mut got = 0usize;
            dec.decode_ref(black_box(&wire), |ev| {
                if let EventRef::Text(s) = ev {
                    got += s.len();
                    black_box(s.as_ptr());
                }
                true
            })
            .expect("decode");
            got
        });
    }

    for &(label, size) in &[
        ("utf8_cli_multibyte_64", 64usize),
        ("utf8_cli_multibyte_1k", 1024),
        ("utf8_cli_multibyte_16k", 16 * 1024),
        ("utf8_cli_multibyte_64k", 64 * 1024),
    ] {
        let payload = make_multibyte(size);
        let mut wire = Vec::new();
        encode_frame(Opcode::Text, true, false, &payload, &mut wire);
        let mut dec = Decoder::new(Role::Client, 1 << 20, None);
        measure("utf8", label, size, 1, min_ms, flt, || {
            let mut got = 0usize;
            dec.decode_ref(black_box(&wire), |ev| {
                if let EventRef::Text(s) = ev {
                    got += s.len();
                    black_box(s.as_ptr());
                }
                true
            })
            .expect("decode");
            got
        });
    }

    {
        let payload = make_mixed_utf8(4096);
        let mut wire = Vec::new();
        encode_frame(Opcode::Text, true, false, &payload, &mut wire);
        let mut dec = Decoder::new(Role::Client, 1 << 20, None);
        measure("utf8", "utf8_cli_mixed_4k", 4096, 1, min_ms, flt, || {
            let mut got = 0usize;
            dec.decode_ref(black_box(&wire), |ev| {
                if let EventRef::Text(s) = ev {
                    got += s.len();
                }
                true
            })
            .expect("decode");
            got
        });
    }

    // Masked server text frames (fused unmask + UTF-8).
    for &(label, size) in &[
        ("utf8_srv_ascii_64", 64usize),
        ("utf8_srv_ascii_125", 125),
        ("utf8_srv_ascii_1k", 1024),
        ("utf8_srv_ascii_16k", 16 * 1024),
        ("utf8_srv_ascii_64k", 64 * 1024),
    ] {
        let payload = make_ascii(size);
        let mut wire = Vec::new();
        encode_frame_masked(Opcode::Text, true, false, &payload, KEY, &mut wire);
        let mut dec = Decoder::new(Role::Server, 1 << 20, None);
        measure("utf8", label, size, 1, min_ms, flt, || {
            let mut got = 0usize;
            dec.decode_ref(black_box(&wire), |ev| {
                if let EventRef::Text(s) = ev {
                    got += s.len();
                    black_box(s.as_ptr());
                }
                true
            })
            .expect("decode");
            got
        });
    }

    // Batched 64 x 64B masked ASCII text frames (echo-ws-pipeline decode path).
    {
        let payload = make_ascii(64);
        let mut wire = Vec::new();
        for n in 0..64u8 {
            let k = [KEY[0] ^ n, KEY[1], KEY[2], KEY[3]];
            encode_frame_masked(Opcode::Text, true, false, &payload, k, &mut wire);
        }
        let mut dec = Decoder::new(Role::Server, 1 << 20, None);
        measure(
            "utf8",
            "utf8_srv_ascii_batch64_64b",
            64,
            64,
            min_ms,
            flt,
            || {
                let mut got = 0usize;
                dec.decode_ref(black_box(&wire), |ev| {
                    if let EventRef::Text(s) = ev {
                        got += s.len();
                    }
                    true
                })
                .expect("decode");
                got
            },
        );
    }

    for &(label, size) in &[
        ("utf8_srv_multibyte_64", 64usize),
        ("utf8_srv_multibyte_1k", 1024),
        ("utf8_srv_multibyte_16k", 16 * 1024),
        ("utf8_srv_multibyte_64k", 64 * 1024),
    ] {
        let payload = make_multibyte(size);
        let mut wire = Vec::new();
        encode_frame_masked(Opcode::Text, true, false, &payload, KEY, &mut wire);
        let mut dec = Decoder::new(Role::Server, 1 << 20, None);
        measure("utf8", label, size, 1, min_ms, flt, || {
            let mut got = 0usize;
            dec.decode_ref(black_box(&wire), |ev| {
                if let EventRef::Text(s) = ev {
                    got += s.len();
                    black_box(s.as_ptr());
                }
                true
            })
            .expect("decode");
            got
        });
    }

    // Incremental UTF-8: 8 x 4 KiB fragmented masked ASCII text.
    {
        let chunk = make_ascii(4096);
        let mut wire = Vec::new();
        for idx in 0..8usize {
            let op = if idx == 0 {
                Opcode::Text
            } else {
                Opcode::Continue
            };
            encode_frame_masked(op, idx == 7, false, &chunk, KEY, &mut wire);
        }
        let mut dec = Decoder::new(Role::Server, 1 << 20, None);
        measure(
            "utf8",
            "utf8_srv_frag_ascii_8x4k",
            8 * 4096,
            1,
            min_ms,
            flt,
            || {
                let mut got = 0usize;
                dec.decode_ref(black_box(&wire), |ev| {
                    if let EventRef::Text(s) = ev {
                        got += s.len();
                    }
                    true
                })
                .expect("decode");
                got
            },
        );
    }

    // Incremental UTF-8: multi-byte text fragmented mid-codepoint across 8 frames (~8 KiB).
    {
        let full = make_multibyte(8192);
        let mut wire = Vec::new();
        let cut = 1021usize; // not aligned to 2/3/4-byte codepoints
        let mut off = 0usize;
        let mut idx = 0usize;
        while off < full.len() {
            let end = (off + cut).min(full.len());
            let op = if idx == 0 {
                Opcode::Text
            } else {
                Opcode::Continue
            };
            encode_frame_masked(
                op,
                end == full.len(),
                false,
                &full[off..end],
                KEY,
                &mut wire,
            );
            off = end;
            idx += 1;
        }
        let mut dec = Decoder::new(Role::Server, 1 << 20, None);
        measure(
            "utf8",
            "utf8_srv_frag_multibyte_split",
            full.len(),
            1,
            min_ms,
            flt,
            || {
                let mut got = 0usize;
                dec.decode_ref(black_box(&wire), |ev| {
                    if let EventRef::Text(s) = ev {
                        got += s.len();
                    }
                    true
                })
                .expect("decode");
                got
            },
        );
    }

    // Invalid UTF-8 late in a 16 KiB frame (measures full-buffer rejection speed).
    {
        let mut payload = make_ascii(16 * 1024);
        payload[16 * 1024 - 2] = 0xff;
        let mut wire = Vec::new();
        encode_frame(Opcode::Text, true, false, &payload, &mut wire);
        measure(
            "utf8",
            "utf8_cli_invalid_late_16k",
            16 * 1024,
            1,
            min_ms,
            flt,
            || {
                let mut dec = Decoder::new(Role::Client, 1 << 20, None);
                let err = dec.decode_ref(black_box(&wire), |_| true).unwrap_err();
                usize::from(err.code)
            },
        );
    }
}

// =============================================================================
// End-to-end WebSocket echo sanity server & client
// =============================================================================

struct Echo;

impl WsHandler for Echo {
    fn on_message_ref(&mut self, ws: &WsSender, msg: MessageRef<'_>) {
        let _ = match msg {
            MessageRef::Text(t) => ws.send_text(t),
            MessageRef::Binary(b) => ws.send_binary(b),
        };
    }
}

fn run_echo_server(args: &[String]) {
    if args.len() < 3 {
        eprintln!("usage: echo-server <addr> <threads> <epoll|uring>");
        std::process::exit(2);
    }
    let addr: SocketAddr = args[0].parse().expect("addr");
    let threads: usize = args[1].parse().expect("threads");
    let backend = match args[2].as_str() {
        "epoll" => Backend::Epoll,
        "uring" => Backend::IoUring(Default::default()),
        other => panic!("unsupported backend: {other}"),
    };
    let opts = WsOptions::default();
    let app = Router::new().get("/ws", move |ctx: &mut Context| {
        ctx.upgrade_websocket(Echo, &opts);
    });
    let engine = Engine::builder()
        .listen(
            Listener::tcp(addr)
                .backend(backend)
                .scheduling(Scheduling::EventLoops)
                .threads(threads)
                .serve(serve(app)),
        )
        .build()
        .expect("build engine");
    println!("ready {:?}", engine.local_addrs());
    let _ = std::io::stdout().flush();
    engine.run().expect("run engine");
}

fn ws_upgrade(addr: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_nodelay(true).expect("nodelay");
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    s.set_write_timeout(Some(Duration::from_secs(10))).ok();
    let req = format!(
        "GET /ws HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    s.write_all(req.as_bytes()).expect("write upgrade");
    let mut buf = [0u8; 512];
    let mut n = 0usize;
    loop {
        let r = s.read(&mut buf[n..]).expect("read upgrade");
        assert!(r > 0, "eof during upgrade");
        n += r;
        if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    assert!(buf[..n].starts_with(b"HTTP/1.1 101"), "upgrade failed");
    s
}

fn run_echo_client(args: &[String]) {
    if args.len() < 7 {
        eprintln!(
            "usage: echo-client <addr> <conns> <pipeline> <text|utf8|binary> <msg_bytes> <secs> <threads>"
        );
        std::process::exit(2);
    }
    let addr: SocketAddr = args[0].parse().expect("addr");
    let conns: usize = args[1].parse().expect("conns");
    let pipeline: usize = args[2].parse().expect("pipeline");
    let kind = args[3].as_str();
    let msg_bytes: usize = args[4].parse().expect("msg_bytes");
    let secs: u64 = args[5].parse().expect("secs");
    let threads: usize = args[6].parse().expect("threads");

    let (op, payload) = match kind {
        "text" => (Opcode::Text, make_ascii(msg_bytes)),
        "utf8" => (Opcode::Text, make_multibyte(msg_bytes)),
        "binary" => (Opcode::Binary, make_binary(msg_bytes)),
        other => panic!("unknown kind: {other}"),
    };

    // Pre-build a pipeline batch of masked frames and compute expected unmasked reply length.
    let mut batch_tx = Vec::new();
    for p in 0..pipeline {
        let k = [KEY[0] ^ (p as u8), KEY[1], KEY[2], KEY[3]];
        encode_frame_masked(op, true, false, &payload, k, &mut batch_tx);
    }
    let reply_hdr_len = if msg_bytes < 126 {
        2
    } else if msg_bytes < 65_536 {
        4
    } else {
        10
    };
    let reply_batch_bytes = pipeline * (reply_hdr_len + msg_bytes);

    let batch_tx = Arc::new(batch_tx);
    let stop = Arc::new(AtomicBool::new(false));
    let count = Arc::new(AtomicBool::new(false));
    let total_msgs = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::with_capacity(threads);
    for t in 0..threads {
        let my_conns = conns / threads + usize::from(t < conns % threads);
        if my_conns == 0 {
            continue;
        }
        let batch_tx = Arc::clone(&batch_tx);
        let stop = Arc::clone(&stop);
        let count = Arc::clone(&count);
        let total_msgs = Arc::clone(&total_msgs);
        handles.push(thread::spawn(move || {
            let mut socks: Vec<TcpStream> = (0..my_conns).map(|_| ws_upgrade(addr)).collect();
            let mut rbuf = vec![0u8; reply_batch_bytes];
            let mut local = 0u64;
            while !stop.load(Ordering::Relaxed) {
                for s in &mut socks {
                    s.write_all(&batch_tx).expect("write batch");
                }
                for s in &mut socks {
                    s.read_exact(&mut rbuf).expect("read batch");
                }
                if count.load(Ordering::Relaxed) {
                    local += (my_conns * pipeline) as u64;
                }
            }
            total_msgs.fetch_add(local, Ordering::Relaxed);
        }));
    }

    // Warmup 0.5 s, then measure for `secs`.
    thread::sleep(Duration::from_millis(500));
    let t0 = Instant::now();
    count.store(true, Ordering::Release);
    thread::sleep(Duration::from_secs(secs));
    stop.store(true, Ordering::Release);
    let elapsed = t0.elapsed().as_secs_f64();
    for h in handles {
        h.join().expect("client worker");
    }
    let msgs = total_msgs.load(Ordering::Relaxed);
    let msgs_s = msgs as f64 / elapsed;
    let mib_s = (msgs as f64 * msg_bytes as f64) / (1024.0 * 1024.0) / elapsed;
    println!("echo\t{kind}\t{msg_bytes}\t{conns}\t{pipeline}\t{msgs_s:.0}\t{mib_s:.2}");
}
