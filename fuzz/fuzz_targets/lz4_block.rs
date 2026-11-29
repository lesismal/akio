#![no_main]
//! akio-lz4's block decoder on arbitrary bytes: never panics, the limit is exact, and it
//! accepts what `lz4_flex`'s safe block decoder accepts (into an output of the same size),
//! with the same output.

use akio_lz4::{Error, fuzzing};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let ours = fuzzing::decompress_block_checked(data);
    let mut buf = vec![0u8; fuzzing::LIMIT];
    let theirs = lz4_flex::block::decompress_into(data, &mut buf).ok().map(|n| &buf[..n]);
    match (&ours, theirs) {
        (Ok(a), Some(b)) => assert!(a.as_slice() == b, "outputs differ"),
        (Ok(_), None) => panic!("akio-lz4 accepts what lz4_flex rejects"),
        (Err(Error::TooLarge), _) | (Err(_), None) => {}
        (Err(e), Some(_)) => panic!("lz4_flex accepts what akio-lz4 rejects ({e})"),
    }
});
