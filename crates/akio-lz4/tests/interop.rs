//! Frames written by `lz4(1)` v1.11.1 (`tests/data`), interop with the CLI in both directions
//! when it is installed, round trips on varied data, and hostile input (truncation, bit flips,
//! bombs).

use std::io::Write;
use std::process::{Command, Stdio};

use akio_lz4::{
    Error, compress_block, compress_block_bound, compress_frame, decompress_block,
    decompress_frame, xxh32,
};

/// The input of every vector in `tests/data`: 2000 text lines, then 3000 bytes of an LCG
/// (incompressible, so stored blocks appear).
fn input() -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..2000 {
        out.extend_from_slice(
            format!(
                "line {i}: the quick brown fox {} jumps over {} lazy dogs\n",
                i * 7 % 13,
                i % 97
            )
            .as_bytes(),
        );
    }
    let mut x = 1u32;
    for _ in 0..3000 {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        out.push((x >> 24) as u8);
    }
    assert_eq!(out.len(), 116_141);
    out
}

fn data(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data")
            .join(name),
    )
    .expect("test vector")
}

#[test]
fn cli_frames() {
    let want = input();
    // `lz4 -1`: independent blocks (256 KiB: the CLI fits the size to the file), content
    // checksum.
    // `-BD -B4`: 64 KiB linked blocks. `-B5 -BX --content-size`: 256 KiB blocks with block
    // checksums and the content size. `-9 -B6 --no-frame-crc`: lz4's HC, no content checksum
    // (256 KiB blocks again: the file is smaller).
    for name in [
        "default.lz4",
        "linked64k.lz4",
        "checksums256k.lz4",
        "hc.lz4",
    ] {
        let f = data(name);
        assert_eq!(decompress_frame(&f, want.len()).unwrap(), want, "{name}");
        assert_eq!(
            decompress_frame(&f, want.len() - 1),
            Err(Error::TooLarge),
            "{name}"
        );
    }
    assert_eq!(decompress_frame(&data("hello.lz4"), 5).unwrap(), b"hello");
    assert_eq!(decompress_frame(&data("empty.lz4"), 0).unwrap(), b"");
}

#[test]
fn cli_frame_flags() {
    // The descriptors are what the options say (FLG, BD).
    assert_eq!(data("default.lz4")[4..6], [0x64, 0x50]);
    assert_eq!(data("linked64k.lz4")[4..6], [0x44, 0x40]);
    assert_eq!(data("checksums256k.lz4")[4..6], [0x7C, 0x50]);
    assert_eq!(data("hc.lz4")[4..6], [0x60, 0x50]);
}

#[test]
fn cli_hc_block_as_a_raw_block() {
    // The first block of the HC frame holds the whole input: a raw block from lz4's HC
    // compressor.
    let f = data("hc.lz4");
    let size = u32::from_le_bytes([f[7], f[8], f[9], f[10]]) as usize;
    assert_eq!(size & (1 << 31), 0);
    let block = &f[11..11 + size];
    let want = input();
    assert_eq!(decompress_block(block, want.len()).unwrap(), want);
    assert_eq!(
        decompress_block(block, want.len() - 1),
        Err(Error::TooLarge)
    );
}

#[test]
fn checksums_are_checked() {
    // Content checksum of `lz4 -1`: the last four bytes.
    let mut f = data("default.lz4");
    let n = f.len();
    f[n - 1] ^= 0x80;
    assert_eq!(decompress_frame(&f, 1 << 20), Err(Error::ContentChecksum));
    // A block checksum: the one after the first block.
    let mut f = data("checksums256k.lz4");
    let size = (u32::from_le_bytes([f[15], f[16], f[17], f[18]]) & !(1 << 31)) as usize;
    f[19 + size] ^= 1;
    assert_eq!(decompress_frame(&f, 1 << 20), Err(Error::BlockChecksum));
    // The content size (in the descriptor, so the header checksum is redone).
    let mut f = data("checksums256k.lz4");
    f[6] = f[6].wrapping_add(1);
    f[14] = (xxh32(&f[4..14], 0) >> 8) as u8;
    assert_eq!(decompress_frame(&f, 1 << 20), Err(Error::ContentSize));
    // A content size larger than the limit is refused before decoding.
    let mut f = data("checksums256k.lz4");
    f[6..14].copy_from_slice(&u64::MAX.to_le_bytes());
    f[14] = (xxh32(&f[4..14], 0) >> 8) as u8;
    assert_eq!(decompress_frame(&f, 1 << 20), Err(Error::TooLarge));
}

#[test]
fn concatenated_and_skippable_frames() {
    let mut f = data("hello.lz4");
    f.extend_from_slice(&[0x5A, 0x2A, 0x4D, 0x18, 3, 0, 0, 0, 1, 2, 3]);
    f.extend_from_slice(&compress_frame(b", world"));
    f.extend_from_slice(&data("empty.lz4"));
    assert_eq!(decompress_frame(&f, 12).unwrap(), b"hello, world");
    assert_eq!(decompress_frame(&f, 11), Err(Error::TooLarge));
    // A skippable frame cut short.
    assert_eq!(
        decompress_frame(&[0x50, 0x2A, 0x4D, 0x18, 3, 0, 0, 0, 1, 2], 10),
        Err(Error::Truncated)
    );
    // Only skippable frames: empty content.
    assert_eq!(
        decompress_frame(&[0x50, 0x2A, 0x4D, 0x18, 0, 0, 0, 0], 0).unwrap(),
        b""
    );
    assert_eq!(decompress_frame(b"", 10), Err(Error::Truncated));
}

#[test]
fn linked_blocks_reach_back_and_independent_ones_do_not() {
    // Two blocks, the second only a match into the first.
    let first = compress_block(b"abcdefgh-abcdefgh");
    let second = [0x05, 17, 0, 0x00]; // no literal; 9 bytes from 17 back; then no literal
    let mut f = vec![0x04, 0x22, 0x4D, 0x18, 0x40, 0x40];
    f.push((xxh32(&f[4..6], 0) >> 8) as u8);
    f.extend_from_slice(&(first.len() as u32).to_le_bytes());
    f.extend_from_slice(&first);
    f.extend_from_slice(&(second.len() as u32).to_le_bytes());
    f.extend_from_slice(&second);
    f.extend_from_slice(&[0; 4]);
    assert_eq!(
        decompress_frame(&f, 100).unwrap(),
        b"abcdefgh-abcdefghabcdefgh-"
    );
    // The same blocks marked independent.
    f[4] = 0x60;
    f[6] = (xxh32(&f[4..6], 0) >> 8) as u8;
    assert_eq!(decompress_frame(&f, 100), Err(Error::BadOffset));
}

#[test]
fn block_size_bounds() {
    // A stored block larger than the frame's 64 KiB block size.
    let mut f = vec![0x04, 0x22, 0x4D, 0x18, 0x60, 0x40];
    f.push((xxh32(&f[4..6], 0) >> 8) as u8);
    let head = f.clone();
    f.extend_from_slice(&((65_537u32) | (1 << 31)).to_le_bytes());
    f.extend_from_slice(&vec![0; 65_537]);
    f.extend_from_slice(&[0; 4]);
    assert_eq!(decompress_frame(&f, 1 << 20), Err(Error::BadBlockSize));
    // A compressed block that decodes past 64 KiB.
    let big = compress_block(&vec![1u8; 65_537]);
    let mut f = head;
    f.extend_from_slice(&(big.len() as u32).to_le_bytes());
    f.extend_from_slice(&big);
    f.extend_from_slice(&[0; 4]);
    assert_eq!(decompress_frame(&f, 1 << 20), Err(Error::BadBlockSize));
    // ... and is refused as too large first when the caller's limit is lower.
    assert_eq!(decompress_frame(&f, 1000), Err(Error::TooLarge));
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn samples() -> Vec<Vec<u8>> {
    let mut r = Rng(0x1234_5678);
    let mut v = vec![
        Vec::new(),
        vec![0],
        b"a".repeat(12),
        b"a".repeat(13),
        vec![0; 200_000],
        input(),
        input().repeat(3),
    ];
    // Random bytes, few symbols, and runs of repeats with random gaps.
    v.push((0..70_000).map(|_| r.next() as u8).collect());
    v.push(
        (0..150_000)
            .map(|_| b"ab"[(r.next() & 1) as usize])
            .collect(),
    );
    let mut m = Vec::new();
    while m.len() < 300_000 {
        if m.len() > 100 && r.next() % 3 == 0 {
            let off = 1 + (r.next() as usize % m.len().min(70_000));
            let len = 4 + r.next() as usize % 300;
            for _ in 0..len {
                m.push(m[m.len() - off]);
            }
        } else {
            m.push(r.next() as u8);
        }
    }
    v.push(m);
    for n in 0..40 {
        v.push((0..n).map(|_| (r.next() % 3) as u8).collect());
    }
    v
}

#[test]
fn round_trips() {
    for d in samples() {
        let f = compress_frame(&d);
        assert_eq!(
            decompress_frame(&f, d.len()).unwrap(),
            d,
            "frame of {}",
            d.len()
        );
        let b = compress_block(&d);
        assert!(b.len() <= compress_block_bound(d.len()));
        assert_eq!(
            decompress_block(&b, d.len()).unwrap(),
            d,
            "block of {}",
            d.len()
        );
    }
    // The text compresses about as well as `lz4 -1` does (25583 bytes).
    let f = compress_frame(&input());
    assert!(f.len() < 27_000, "{}", f.len());
}

#[test]
fn hostile_frames_never_panic() {
    let mut r = Rng(99);
    for name in [
        "default.lz4",
        "linked64k.lz4",
        "checksums256k.lz4",
        "hc.lz4",
    ] {
        let f = data(name);
        // Every truncation fails.
        for n in (0..f.len()).step_by(97).chain(f.len() - 8..f.len()) {
            assert!(
                decompress_frame(&f[..n], 1 << 20).is_err(),
                "{name} cut at {n}"
            );
        }
        // Bit flips fail or decode to something within the limit.
        for _ in 0..300 {
            let mut g = f.clone();
            let i = r.next() as usize % g.len();
            g[i] ^= 1 << (r.next() % 8);
            if let Ok(out) = decompress_frame(&g, 200_000) {
                assert!(out.len() <= 200_000);
            }
        }
    }
    // Random blocks never panic and never exceed the limit.
    for _ in 0..3000 {
        let n = r.next() as usize % 64;
        let b: Vec<u8> = (0..n).map(|_| r.next() as u8).collect();
        if let Ok(out) = decompress_block(&b, 4096) {
            assert!(out.len() <= 4096);
        }
    }
}

fn have_lz4() -> bool {
    match Command::new("lz4").arg("--version").output() {
        Ok(o) if o.status.success() => true,
        _ => {
            eprintln!("lz4(1) not found; skipped");
            false
        }
    }
}

fn lz4(args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut c = Command::new("lz4")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("lz4");
    let mut stdin = c.stdin.take().expect("stdin");
    let input = input.to_vec();
    let w = std::thread::spawn(move || stdin.write_all(&input));
    let o = c.wait_with_output().expect("lz4 output");
    w.join().expect("writer").expect("write");
    assert!(o.status.success(), "lz4 {args:?}");
    o.stdout
}

#[test]
fn cli_interop() {
    if !have_lz4() {
        return;
    }
    for d in samples() {
        // Ours, decoded by lz4(1).
        assert_eq!(
            lz4(&["-q", "-d", "-c"], &compress_frame(&d)),
            d,
            "lz4 -d of {}",
            d.len()
        );
        // lz4(1)'s, with every block option, decoded by us.
        for args in [
            &["-q", "-c", "-1"][..],
            &["-q", "-c", "-9", "-BD", "-B4"],
            &["-q", "-c", "-BX", "-B5"],
            &["-q", "-c", "--fast=5", "--no-frame-crc", "-B6"],
        ] {
            let f = lz4(args, &d);
            assert_eq!(
                decompress_frame(&f, d.len()).unwrap(),
                d,
                "lz4 {args:?} of {}",
                d.len()
            );
        }
    }
}
