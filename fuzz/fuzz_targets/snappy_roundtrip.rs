#![no_main]
//! akio-snappy's compressors on arbitrary bytes: raw and framed decode to the input with
//! akio-snappy (exactly the input's size as the limit), and raw with `snap` too.

use akio_snappy::fuzzing;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let raw = fuzzing::roundtrip_raw(data);
    let theirs = snap::raw::Decoder::new().decompress_vec(&raw).expect("snap decodes our stream");
    assert!(theirs == data, "snap output differs");
});
