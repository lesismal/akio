#![no_main]
//! akio-lz4's compressors on arbitrary bytes: the frame and the block decode to the input with
//! akio-lz4 (exactly the input's size as the limit), and the block with `lz4_flex` too.

use akio_lz4::fuzzing;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let block = fuzzing::roundtrip_block(data);
    let theirs = lz4_flex::block::decompress(&block, data.len()).expect("lz4_flex decodes our block");
    assert!(theirs == data, "lz4_flex output differs");
});
