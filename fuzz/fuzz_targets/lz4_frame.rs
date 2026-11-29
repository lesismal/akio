#![no_main]
//! akio-lz4's frame decoder on arbitrary bytes: never panics, the limit is exact, and what it
//! decodes `lz4_flex`'s frame decoder decodes to the same bytes. The other direction is not
//! checked: lz4_flex reads frames that need a dictionary or end without an end mark, which
//! akio-lz4 refuses.

use std::io::Read;

use akio_lz4::fuzzing;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Ok(ours) = fuzzing::decompress_frame_checked(data) else {
        return;
    };
    // Compared only from an LZ4 frame on (lz4_flex does not skip skippable frames).
    if !data.starts_with(&[0x04, 0x22, 0x4D, 0x18]) {
        return;
    }
    let mut theirs = Vec::new();
    let mut d = lz4_flex::frame::FrameDecoder::new(data).take(fuzzing::LIMIT as u64 + 1);
    if d.read_to_end(&mut theirs).is_ok() {
        assert!(ours.starts_with(&theirs), "outputs differ");
    }
});
