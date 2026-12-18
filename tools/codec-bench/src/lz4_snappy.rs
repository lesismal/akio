//! `akio-lz4` and `akio-snappy` against `liblz4` (C via `lz4-sys`), `lz4_flex` (pure Rust) and
//! `snap` (reference Rust Snappy), on Kafka-sized batches and Silesia.
//!
//! Interactive tables (best of 3 rounds of >= `BENCH_MS` ms, default 300):
//!   codec-bench lz4|lz4-block|snappy|snappy-xerial FILE...
//!
//! Single-row mode (for resumable `quiet.sh` split runs on gpu51; 1 warm-up window of
//! `BENCH_WARMUP_MS` ms, default 50, then `BENCH_MS` ms timed, default 400):
//!   codec-bench row <lz4-frame|lz4-block|snappy-raw|snappy-xerial> <enc|dec-ref|dec-own> <akio|liblz4|lz4_flex|snap> FILE

use std::hint::black_box;
use std::io::{Read, Write};
use std::ptr;
use std::time::Instant;

const XERIAL_MAGIC: [u8; 8] = [0x82, b'S', b'N', b'A', b'P', b'P', b'Y', 0];
const XERIAL_VERSIONS: [u8; 8] = [0, 0, 0, 1, 0, 0, 0, 1];
const XERIAL_BLOCK: usize = 32 << 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Lz4Frame,
    Lz4Block,
    SnappyRaw,
    SnappyXerial,
}

impl Codec {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "lz4-frame" | "lz4" => Some(Self::Lz4Frame),
            "lz4-block" => Some(Self::Lz4Block),
            "snappy-raw" | "snappy" => Some(Self::SnappyRaw),
            "snappy-xerial" => Some(Self::SnappyXerial),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Lz4Frame => "lz4-frame",
            Self::Lz4Block => "lz4-block",
            Self::SnappyRaw => "snappy-raw",
            Self::SnappyXerial => "snappy-xerial",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tool {
    Akio,
    LibLz4,
    Lz4Flex,
    Snap,
}

impl Tool {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "akio" => Some(Self::Akio),
            "liblz4" => Some(Self::LibLz4),
            "lz4_flex" => Some(Self::Lz4Flex),
            "snap" => Some(Self::Snap),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Akio => "akio",
            Self::LibLz4 => "liblz4",
            Self::Lz4Flex => "lz4_flex",
            Self::Snap => "snap",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Enc,
    DecRef,
    DecOwn,
}

impl Op {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "enc" => Some(Self::Enc),
            "dec-ref" => Some(Self::DecRef),
            "dec-own" => Some(Self::DecOwn),
            _ => None,
        }
    }
}

struct CLz4FrameCtx {
    cctx: lz4_sys::LZ4FCompressionContext,
    dctx: lz4_sys::LZ4FDecompressionContext,
}

impl CLz4FrameCtx {
    fn new() -> Self {
        let mut cctx = lz4_sys::LZ4FCompressionContext(ptr::null_mut());
        let mut dctx = lz4_sys::LZ4FDecompressionContext(ptr::null_mut());
        // SAFETY: valid out-pointers and LZ4F_VERSION.
        let r1 = unsafe { lz4_sys::LZ4F_createCompressionContext(&mut cctx, lz4_sys::LZ4F_VERSION) };
        let r2 =
            unsafe { lz4_sys::LZ4F_createDecompressionContext(&mut dctx, lz4_sys::LZ4F_VERSION) };
        // SAFETY: `r1` and `r2` are LZ4F return codes.
        unsafe {
            assert_eq!(lz4_sys::LZ4F_isError(r1), 0, "LZ4F_createCompressionContext");
            assert_eq!(
                lz4_sys::LZ4F_isError(r2),
                0,
                "LZ4F_createDecompressionContext"
            );
        }
        Self { cctx, dctx }
    }

    fn prefs() -> lz4_sys::LZ4FPreferences {
        lz4_sys::LZ4FPreferences {
            frame_info: lz4_sys::LZ4FFrameInfo {
                block_size_id: lz4_sys::BlockSize::Max64KB,
                block_mode: lz4_sys::BlockMode::Independent,
                content_checksum_flag: lz4_sys::ContentChecksum::NoChecksum,
                frame_type: lz4_sys::FrameType::Frame,
                content_size: 0,
                dict_id: 0,
                block_checksum_flag: lz4_sys::BlockChecksum::NoBlockChecksum,
            },
            compression_level: 0,
            auto_flush: 1,
            favor_dec_speed: 0,
            reserved: [0; 3],
        }
    }

    fn compress(&mut self, src: &[u8]) -> Vec<u8> {
        let prefs = Self::prefs();
        let opts = lz4_sys::LZ4FCompressOptions {
            stable_src: 1,
            reserved: [0; 3],
        };
        // SAFETY: `prefs` is valid; +19 covers maxFHSize per lz4frame.c `LZ4F_compressFrameBound`.
        let bound = 19 + unsafe { lz4_sys::LZ4F_compressBound(src.len(), &prefs) };
        let mut out = Vec::with_capacity(bound);
        let dst_ptr = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        // SAFETY: `dst_ptr` has `bound` writable bytes; `src` is valid for `src.len()`.
        unsafe {
            let h = lz4_sys::LZ4F_compressBegin(self.cctx, dst_ptr, bound, &prefs);
            assert_eq!(lz4_sys::LZ4F_isError(h), 0, "LZ4F_compressBegin");
            let mut pos = h;
            if !src.is_empty() {
                let u = lz4_sys::LZ4F_compressUpdate(
                    self.cctx,
                    dst_ptr.add(pos),
                    bound - pos,
                    src.as_ptr(),
                    src.len(),
                    &opts,
                );
                assert_eq!(lz4_sys::LZ4F_isError(u), 0, "LZ4F_compressUpdate");
                pos += u;
            }
            let e = lz4_sys::LZ4F_compressEnd(
                self.cctx,
                dst_ptr.add(pos),
                bound - pos,
                &opts,
            );
            assert_eq!(lz4_sys::LZ4F_isError(e), 0, "LZ4F_compressEnd");
            pos += e;
            out.set_len(pos);
        }
        out
    }

    fn decompress(&mut self, src: &[u8], orig_len: usize) -> Vec<u8> {
        let opts = lz4_sys::LZ4FDecompressOptions {
            stable_dst: 1,
            reserved: [0; 3],
        };
        let mut out = Vec::with_capacity(orig_len);
        let dst_ptr = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        let mut src_pos = 0usize;
        let mut dst_pos = 0usize;
        loop {
            let mut src_n = src.len() - src_pos;
            let mut dst_n = orig_len - dst_pos;
            // SAFETY: `src_ptr` and `dst_ptr` remain within `src` and `out`'s `orig_len` capacity.
            let hint = unsafe {
                lz4_sys::LZ4F_decompress(
                    self.dctx,
                    dst_ptr.add(dst_pos),
                    &mut dst_n,
                    src.as_ptr().add(src_pos),
                    &mut src_n,
                    &opts,
                )
            };
            // SAFETY: `hint` is an LZ4F return code.
            assert_eq!(unsafe { lz4_sys::LZ4F_isError(hint) }, 0, "LZ4F_decompress");
            src_pos += src_n;
            dst_pos += dst_n;
            if hint == 0 {
                break;
            }
            assert!(
                src_n > 0 || dst_n > 0,
                "LZ4F_decompress stalled at {src_pos}/{}",
                src.len()
            );
        }
        assert_eq!(src_pos, src.len(), "trailing LZ4 frame bytes");
        assert_eq!(dst_pos, orig_len, "LZ4 frame length mismatch");
        // SAFETY: `dst_pos == orig_len` bytes were written by `LZ4F_decompress`.
        unsafe {
            out.set_len(dst_pos);
        }
        out
    }
}

impl Drop for CLz4FrameCtx {
    fn drop(&mut self) {
        // SAFETY: contexts were created by `LZ4F_create*Context`.
        unsafe {
            lz4_sys::LZ4F_freeCompressionContext(self.cctx);
            lz4_sys::LZ4F_freeDecompressionContext(self.dctx);
        }
    }
}

fn c_lz4_compress_block(src: &[u8]) -> Vec<u8> {
    let src_len = i32::try_from(src.len()).expect("input fits in i32");
    // SAFETY: pure bound calculation.
    let bound = unsafe { lz4_sys::LZ4_compressBound(src_len) };
    assert!(bound > 0, "LZ4_compressBound");
    let mut out = Vec::with_capacity(bound as usize);
    // SAFETY: `src` is valid for `src_len`, `out` has `bound` writable bytes.
    let n = unsafe {
        lz4_sys::LZ4_compress_default(
            src.as_ptr().cast(),
            out.spare_capacity_mut().as_mut_ptr().cast(),
            src_len,
            bound,
        )
    };
    assert!(n > 0, "LZ4_compress_default");
    // SAFETY: `n` bytes were written by `LZ4_compress_default`.
    unsafe {
        out.set_len(n as usize);
    }
    out
}

fn c_lz4_decompress_block(src: &[u8], orig_len: usize) -> Vec<u8> {
    let src_len = i32::try_from(src.len()).expect("compressed input fits in i32");
    let dst_cap = i32::try_from(orig_len).expect("orig_len fits in i32");
    let mut out = Vec::with_capacity(orig_len);
    // SAFETY: `src` is valid for `src_len`, `out` has `dst_cap` writable bytes.
    let n = unsafe {
        lz4_sys::LZ4_decompress_safe(
            src.as_ptr().cast(),
            out.spare_capacity_mut().as_mut_ptr().cast(),
            src_len,
            dst_cap,
        )
    };
    assert_eq!(n, dst_cap, "LZ4_decompress_safe");
    // SAFETY: `n == dst_cap == orig_len` bytes were written.
    unsafe {
        out.set_len(n as usize);
    }
    out
}

fn flex_frame_info() -> lz4_flex::frame::FrameInfo {
    let mut info = lz4_flex::frame::FrameInfo::new();
    info.block_size = lz4_flex::frame::BlockSize::Max64KB;
    info.block_mode = lz4_flex::frame::BlockMode::Independent;
    info
}

fn flex_compress_frame(src: &[u8]) -> Vec<u8> {
    let mut enc = lz4_flex::frame::FrameEncoder::with_frame_info(
        flex_frame_info(),
        Vec::with_capacity(src.len() + 64),
    );
    enc.write_all(src).expect("flex write_all");
    enc.finish().expect("flex finish")
}

fn flex_decompress_frame(src: &[u8], orig_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(orig_len);
    let mut dec = lz4_flex::frame::FrameDecoder::new(src);
    dec.read_to_end(&mut out).expect("flex FrameDecoder");
    assert_eq!(out.len(), orig_len);
    out
}

fn snap_compress_xerial(enc: &mut snap::raw::Encoder, src: &[u8]) -> Vec<u8> {
    let blocks = src.len().div_ceil(XERIAL_BLOCK);
    let mut out = Vec::with_capacity(16 + blocks * (4 + snap::raw::max_compress_len(XERIAL_BLOCK)));
    out.extend_from_slice(&XERIAL_MAGIC);
    out.extend_from_slice(&XERIAL_VERSIONS);
    for chunk in src.chunks(XERIAL_BLOCK) {
        let at = out.len();
        out.extend_from_slice(&[0; 4]);
        let max_len = snap::raw::max_compress_len(chunk.len());
        out.resize(at + 4 + max_len, 0);
        let n = enc
            .compress(chunk, &mut out[at + 4..])
            .expect("snap xerial compress");
        out.truncate(at + 4 + n);
        #[allow(clippy::cast_possible_truncation)]
        let len_be = (n as u32).to_be_bytes();
        out[at..at + 4].copy_from_slice(&len_be);
    }
    out
}

fn snap_decompress_xerial(dec: &mut snap::raw::Decoder, src: &[u8], orig_len: usize) -> Vec<u8> {
    let mut rest = &src[16..];
    let mut out = Vec::with_capacity(orig_len);
    while !rest.is_empty() {
        let n = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        let block = &rest[4..4 + n];
        let ulen = snap::raw::decompress_len(block).expect("snap block len");
        let start = out.len();
        out.resize(start + ulen, 0);
        let got = dec
            .decompress(block, &mut out[start..])
            .expect("snap block decompress");
        assert_eq!(got, ulen);
        rest = &rest[4 + n..];
    }
    assert_eq!(out.len(), orig_len);
    out
}

fn env_u(name: &str, default: u128) -> u128 {
    std::env::var(name)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

#[cfg(target_os = "linux")]
fn process_cpu_ns() -> u64 {
    let mut sum = 0u64;
    if let Ok(entries) = std::fs::read_dir("/proc/self/task") {
        for entry in entries.flatten() {
            if let Ok(s) = std::fs::read_to_string(entry.path().join("schedstat"))
                && let Some(first) = s.split_whitespace().next()
                && let Ok(ns) = first.parse::<u64>()
            {
                sum = sum.saturating_add(ns);
            }
        }
    }
    sum
}

#[cfg(not(target_os = "linux"))]
fn process_cpu_ns() -> u64 {
    0
}

fn load_one(path: &str) -> (String, Vec<u8>) {
    let name = std::path::Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string());
    (name, std::fs::read(path).expect("readable file"))
}

fn best_mbps(bytes: usize, min_ms: u128, mut f: impl FnMut()) -> f64 {
    f();
    let mut best = 0f64;
    for _ in 0..3 {
        let t = Instant::now();
        let mut n = 0u64;
        while t.elapsed().as_millis() < min_ms {
            f();
            n += 1;
        }
        best = best.max(bytes as f64 * n as f64 / t.elapsed().as_secs_f64() / 1e6);
    }
    best
}

fn timed_row(
    bytes: usize,
    warmup_ms: u128,
    min_ms: u128,
    mut f: impl FnMut(),
) -> (u64, f64, f64, f64) {
    let wt = Instant::now();
    f();
    while wt.elapsed().as_millis() < warmup_ms {
        f();
    }
    let cpu0 = process_cpu_ns();
    let t = Instant::now();
    let mut iters = 0u64;
    loop {
        f();
        iters += 1;
        if t.elapsed().as_millis() >= min_ms {
            break;
        }
    }
    let secs = t.elapsed().as_secs_f64();
    let cpu1 = process_cpu_ns();
    let total_bytes = bytes as u64 * iters;
    let mbps = total_bytes as f64 / secs / 1e6;
    let cpu_us_per_mb = if cpu1 > cpu0 && total_bytes > 0 {
        ((cpu1 - cpu0) as f64 / 1e3) / (total_bytes as f64 / 1e6)
    } else {
        0.0
    };
    (total_bytes, secs, mbps, cpu_us_per_mb)
}

fn verify_lz4_frame(data: &[u8], cctx: &mut CLz4FrameCtx) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let akio = akio_lz4::compress_frame(data);
    let liblz4 = cctx.compress(data);
    let flex = flex_compress_frame(data);
    assert_eq!(akio_lz4::decompress_frame(&akio, data.len()).unwrap(), data);
    assert_eq!(
        akio_lz4::decompress_frame(&liblz4, data.len()).unwrap(),
        data
    );
    assert_eq!(akio_lz4::decompress_frame(&flex, data.len()).unwrap(), data);
    assert_eq!(cctx.decompress(&akio, data.len()), data);
    assert_eq!(cctx.decompress(&liblz4, data.len()), data);
    assert_eq!(flex_decompress_frame(&akio, data.len()), data);
    assert_eq!(flex_decompress_frame(&liblz4, data.len()), data);
    (akio, liblz4, flex)
}

fn verify_lz4_block(data: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let akio = akio_lz4::compress_block(data);
    let liblz4 = c_lz4_compress_block(data);
    let flex = lz4_flex::block::compress(data);
    assert_eq!(akio_lz4::decompress_block(&akio, data.len()).unwrap(), data);
    assert_eq!(
        akio_lz4::decompress_block(&liblz4, data.len()).unwrap(),
        data
    );
    assert_eq!(akio_lz4::decompress_block(&flex, data.len()).unwrap(), data);
    assert_eq!(c_lz4_decompress_block(&akio, data.len()), data);
    assert_eq!(c_lz4_decompress_block(&liblz4, data.len()), data);
    assert_eq!(
        lz4_flex::block::decompress(&akio, data.len()).unwrap(),
        data
    );
    assert_eq!(
        lz4_flex::block::decompress(&liblz4, data.len()).unwrap(),
        data
    );
    (akio, liblz4, flex)
}

fn verify_snappy_raw(
    data: &[u8],
    enc: &mut snap::raw::Encoder,
    dec: &mut snap::raw::Decoder,
) -> (Vec<u8>, Vec<u8>) {
    let akio = akio_snappy::compress(data);
    let snap = enc.compress_vec(data).unwrap();
    assert_eq!(akio_snappy::decompress(&akio, data.len()).unwrap(), data);
    assert_eq!(akio_snappy::decompress(&snap, data.len()).unwrap(), data);
    assert_eq!(dec.decompress_vec(&akio).unwrap(), data);
    assert_eq!(dec.decompress_vec(&snap).unwrap(), data);
    (akio, snap)
}

fn verify_snappy_xerial(
    data: &[u8],
    enc: &mut snap::raw::Encoder,
    dec: &mut snap::raw::Decoder,
) -> (Vec<u8>, Vec<u8>) {
    let akio = akio_snappy::compress_xerial(data);
    let snap = snap_compress_xerial(enc, data);
    assert_eq!(akio_snappy::decompress_any(&akio, data.len()).unwrap(), data);
    assert_eq!(akio_snappy::decompress_any(&snap, data.len()).unwrap(), data);
    assert_eq!(snap_decompress_xerial(dec, &akio, data.len()), data);
    assert_eq!(snap_decompress_xerial(dec, &snap, data.len()), data);
    (akio, snap)
}

pub fn run_table(codec_name: &str, files: &[String]) {
    let codec = Codec::parse(codec_name).expect("unknown codec");
    let ms = env_u("BENCH_MS", 300);
    let mut cctx = CLz4FrameCtx::new();
    let mut s_enc = snap::raw::Encoder::new();
    let mut s_dec = snap::raw::Decoder::new();

    match codec {
        Codec::Lz4Frame | Codec::Lz4Block => {
            let what = if codec == Codec::Lz4Frame {
                "LZ4 frame (64 KiB independent, header checksum only; Kafka)"
            } else {
                "LZ4 raw block (Pulsar)"
            };
            println!(
                "{what}: akio-lz4 vs liblz4 (C, lz4-sys) vs lz4_flex (safe), MB/s of input"
            );
            println!(
                "{:<20} {:>10} {:>10} {:>10} {:>10} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8}",
                "file",
                "raw",
                "akio B",
                "c B",
                "flex B",
                "e-akio",
                "e-c",
                "e-flex",
                "d-akio",
                "d-c",
                "d-flex",
                "d-own",
            );
            for f in files {
                let (name, data) = load_one(f);
                let (akio_out, ref_out, flex_out) = if codec == Codec::Lz4Frame {
                    verify_lz4_frame(&data, &mut cctx)
                } else {
                    verify_lz4_block(&data)
                };
                let (ea, ec, ef, da, dc, df, down) = if codec == Codec::Lz4Frame {
                    (
                        best_mbps(data.len(), ms, || {
                            black_box(akio_lz4::compress_frame(black_box(&data)));
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(cctx.compress(black_box(&data)));
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(flex_compress_frame(black_box(&data)));
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(
                                akio_lz4::decompress_frame(black_box(&ref_out), data.len())
                                    .unwrap(),
                            );
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(cctx.decompress(black_box(&ref_out), data.len()));
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(flex_decompress_frame(black_box(&ref_out), data.len()));
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(
                                akio_lz4::decompress_frame(black_box(&akio_out), data.len())
                                    .unwrap(),
                            );
                        }),
                    )
                } else {
                    (
                        best_mbps(data.len(), ms, || {
                            black_box(akio_lz4::compress_block(black_box(&data)));
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(c_lz4_compress_block(black_box(&data)));
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(lz4_flex::block::compress(black_box(&data)));
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(
                                akio_lz4::decompress_block(black_box(&ref_out), data.len())
                                    .unwrap(),
                            );
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(c_lz4_decompress_block(black_box(&ref_out), data.len()));
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(
                                lz4_flex::block::decompress(black_box(&ref_out), data.len())
                                    .unwrap(),
                            );
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(
                                akio_lz4::decompress_block(black_box(&akio_out), data.len())
                                    .unwrap(),
                            );
                        }),
                    )
                };
                println!(
                    "{:<20} {:>10} {:>10} {:>10} {:>10} {:>8.1} {:>8.1} {:>8.1} {:>8.1} {:>8.1} {:>8.1} {:>8.1}",
                    name,
                    data.len(),
                    akio_out.len(),
                    ref_out.len(),
                    flex_out.len(),
                    ea,
                    ec,
                    ef,
                    da,
                    dc,
                    df,
                    down,
                );
            }
        }
        Codec::SnappyRaw | Codec::SnappyXerial => {
            let what = if codec == Codec::SnappyRaw {
                "Snappy raw (Pulsar)"
            } else {
                "Snappy xerial 32 KiB framing (Kafka; snap wrapped in 32 KiB xerial)"
            };
            println!("{what}: akio-snappy vs snap, MB/s of input");
            println!(
                "{:<20} {:>10} {:>10} {:>10} {:>9} {:>9} {:>9} {:>9} {:>9}",
                "file", "raw", "akio B", "snap B", "e-akio", "e-snap", "d-akio", "d-snap", "d-own",
            );
            for f in files {
                let (name, data) = load_one(f);
                let (akio_out, ref_out) = if codec == Codec::SnappyRaw {
                    verify_snappy_raw(&data, &mut s_enc, &mut s_dec)
                } else {
                    verify_snappy_xerial(&data, &mut s_enc, &mut s_dec)
                };
                let (ea, es, da, ds, down) = if codec == Codec::SnappyRaw {
                    (
                        best_mbps(data.len(), ms, || {
                            black_box(akio_snappy::compress(black_box(&data)));
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(s_enc.compress_vec(black_box(&data)).unwrap());
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(
                                akio_snappy::decompress(black_box(&ref_out), data.len()).unwrap(),
                            );
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(s_dec.decompress_vec(black_box(&ref_out)).unwrap());
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(
                                akio_snappy::decompress(black_box(&akio_out), data.len()).unwrap(),
                            );
                        }),
                    )
                } else {
                    (
                        best_mbps(data.len(), ms, || {
                            black_box(akio_snappy::compress_xerial(black_box(&data)));
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(snap_compress_xerial(&mut s_enc, black_box(&data)));
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(
                                akio_snappy::decompress_any(black_box(&ref_out), data.len())
                                    .unwrap(),
                            );
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(snap_decompress_xerial(
                                &mut s_dec,
                                black_box(&ref_out),
                                data.len(),
                            ));
                        }),
                        best_mbps(data.len(), ms, || {
                            black_box(
                                akio_snappy::decompress_any(black_box(&akio_out), data.len())
                                    .unwrap(),
                            );
                        }),
                    )
                };
                println!(
                    "{:<20} {:>10} {:>10} {:>10} {:>9.1} {:>9.1} {:>9.1} {:>9.1} {:>9.1}",
                    name,
                    data.len(),
                    akio_out.len(),
                    ref_out.len(),
                    ea,
                    es,
                    da,
                    ds,
                    down,
                );
            }
        }
    }
}

pub fn run_row(args: &[String]) {
    assert!(
        args.len() == 4,
        "usage: codec-bench row <codec> <enc|dec-ref|dec-own> <tool> <file>"
    );
    let codec = Codec::parse(&args[0]).expect("unknown codec");
    let op = Op::parse(&args[1]).expect("unknown op");
    let tool = Tool::parse(&args[2]).expect("unknown tool");
    let (file_name, data) = load_one(&args[3]);
    let warmup_ms = env_u("BENCH_WARMUP_MS", 50);
    let ms = env_u("BENCH_MS", 400);

    let mut cctx = CLz4FrameCtx::new();
    let mut s_enc = snap::raw::Encoder::new();
    let mut s_dec = snap::raw::Decoder::new();

    let (akio_out, ref_out, flex_out) = match codec {
        Codec::Lz4Frame => verify_lz4_frame(&data, &mut cctx),
        Codec::Lz4Block => verify_lz4_block(&data),
        Codec::SnappyRaw => {
            assert!(
                matches!(tool, Tool::Akio | Tool::Snap),
                "snappy-raw uses akio or snap"
            );
            let (a, s) = verify_snappy_raw(&data, &mut s_enc, &mut s_dec);
            (a, s, Vec::new())
        }
        Codec::SnappyXerial => {
            assert!(
                matches!(tool, Tool::Akio | Tool::Snap),
                "snappy-xerial uses akio or snap"
            );
            let (a, s) = verify_snappy_xerial(&data, &mut s_enc, &mut s_dec);
            (a, s, Vec::new())
        }
    };

    let own_stream = match tool {
        Tool::Akio => &akio_out,
        Tool::LibLz4 | Tool::Snap => &ref_out,
        Tool::Lz4Flex => &flex_out,
    };
    let comp_bytes = own_stream.len();
    let dec_input = match op {
        Op::Enc | Op::DecRef => &ref_out,
        Op::DecOwn => own_stream,
    };

    let (units, secs, mbps, cpu_us_per_mb) = match (codec, op, tool) {
        (Codec::Lz4Frame, Op::Enc, Tool::Akio) => timed_row(data.len(), warmup_ms, ms, || {
            black_box(akio_lz4::compress_frame(black_box(&data)));
        }),
        (Codec::Lz4Frame, Op::Enc, Tool::LibLz4) => timed_row(data.len(), warmup_ms, ms, || {
            black_box(cctx.compress(black_box(&data)));
        }),
        (Codec::Lz4Frame, Op::Enc, Tool::Lz4Flex) => timed_row(data.len(), warmup_ms, ms, || {
            black_box(flex_compress_frame(black_box(&data)));
        }),
        (Codec::Lz4Frame, Op::DecRef | Op::DecOwn, Tool::Akio) => {
            timed_row(data.len(), warmup_ms, ms, || {
                black_box(akio_lz4::decompress_frame(black_box(dec_input), data.len()).unwrap());
            })
        }
        (Codec::Lz4Frame, Op::DecRef | Op::DecOwn, Tool::LibLz4) => {
            timed_row(data.len(), warmup_ms, ms, || {
                black_box(cctx.decompress(black_box(dec_input), data.len()));
            })
        }
        (Codec::Lz4Frame, Op::DecRef | Op::DecOwn, Tool::Lz4Flex) => {
            timed_row(data.len(), warmup_ms, ms, || {
                black_box(flex_decompress_frame(black_box(dec_input), data.len()));
            })
        }

        (Codec::Lz4Block, Op::Enc, Tool::Akio) => timed_row(data.len(), warmup_ms, ms, || {
            black_box(akio_lz4::compress_block(black_box(&data)));
        }),
        (Codec::Lz4Block, Op::Enc, Tool::LibLz4) => timed_row(data.len(), warmup_ms, ms, || {
            black_box(c_lz4_compress_block(black_box(&data)));
        }),
        (Codec::Lz4Block, Op::Enc, Tool::Lz4Flex) => timed_row(data.len(), warmup_ms, ms, || {
            black_box(lz4_flex::block::compress(black_box(&data)));
        }),
        (Codec::Lz4Block, Op::DecRef | Op::DecOwn, Tool::Akio) => {
            timed_row(data.len(), warmup_ms, ms, || {
                black_box(akio_lz4::decompress_block(black_box(dec_input), data.len()).unwrap());
            })
        }
        (Codec::Lz4Block, Op::DecRef | Op::DecOwn, Tool::LibLz4) => {
            timed_row(data.len(), warmup_ms, ms, || {
                black_box(c_lz4_decompress_block(black_box(dec_input), data.len()));
            })
        }
        (Codec::Lz4Block, Op::DecRef | Op::DecOwn, Tool::Lz4Flex) => {
            timed_row(data.len(), warmup_ms, ms, || {
                black_box(lz4_flex::block::decompress(black_box(dec_input), data.len()).unwrap());
            })
        }

        (Codec::SnappyRaw, Op::Enc, Tool::Akio) => timed_row(data.len(), warmup_ms, ms, || {
            black_box(akio_snappy::compress(black_box(&data)));
        }),
        (Codec::SnappyRaw, Op::Enc, Tool::Snap) => timed_row(data.len(), warmup_ms, ms, || {
            black_box(s_enc.compress_vec(black_box(&data)).unwrap());
        }),
        (Codec::SnappyRaw, Op::DecRef | Op::DecOwn, Tool::Akio) => {
            timed_row(data.len(), warmup_ms, ms, || {
                black_box(akio_snappy::decompress(black_box(dec_input), data.len()).unwrap());
            })
        }
        (Codec::SnappyRaw, Op::DecRef | Op::DecOwn, Tool::Snap) => {
            timed_row(data.len(), warmup_ms, ms, || {
                black_box(s_dec.decompress_vec(black_box(dec_input)).unwrap());
            })
        }

        (Codec::SnappyXerial, Op::Enc, Tool::Akio) => timed_row(data.len(), warmup_ms, ms, || {
            black_box(akio_snappy::compress_xerial(black_box(&data)));
        }),
        (Codec::SnappyXerial, Op::Enc, Tool::Snap) => timed_row(data.len(), warmup_ms, ms, || {
            black_box(snap_compress_xerial(&mut s_enc, black_box(&data)));
        }),
        (Codec::SnappyXerial, Op::DecRef | Op::DecOwn, Tool::Akio) => {
            timed_row(data.len(), warmup_ms, ms, || {
                black_box(akio_snappy::decompress_any(black_box(dec_input), data.len()).unwrap());
            })
        }
        (Codec::SnappyXerial, Op::DecRef | Op::DecOwn, Tool::Snap) => {
            timed_row(data.len(), warmup_ms, ms, || {
                black_box(snap_decompress_xerial(
                    &mut s_dec,
                    black_box(dec_input),
                    data.len(),
                ));
            })
        }

        _ => panic!(
            "unsupported combination: {} / {}",
            codec.name(),
            tool.name()
        ),
    };

    let ratio = if data.is_empty() {
        1.0
    } else {
        comp_bytes as f64 / data.len() as f64
    };
    let op_str = match op {
        Op::Enc => "enc",
        Op::DecRef => "dec-ref",
        Op::DecOwn => "dec-own",
    };
    println!(
        "codec-bench codec={} op={} tool={} file={} units={} seconds={:.6} rate={:.3} cpu-us={:.3} raw-bytes={} comp-bytes={} ratio={:.6} errors=0",
        codec.name(),
        op_str,
        tool.name(),
        file_name,
        units,
        secs,
        mbps,
        cpu_us_per_mb,
        data.len(),
        comp_bytes,
        ratio,
    );
}
