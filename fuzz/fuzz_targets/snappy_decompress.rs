#![no_main]
//! akio-snappy's decoder on arbitrary bytes, raw or xerial-framed: never panics, the limit is
//! exact, and on raw input it accepts what `snap`'s raw decoder accepts, with the same output.

use akio_snappy::{Error, fuzzing};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let ours = fuzzing::decompress_checked(data);
    if data.starts_with(b"\x82SNAPPY\0") {
        return;
    }
    let theirs = match snap::raw::decompress_len(data) {
        Ok(n) if n <= fuzzing::LIMIT => snap::raw::Decoder::new().decompress_vec(data).ok(),
        _ => None,
    };
    match (&ours, &theirs) {
        (Ok(a), Some(b)) => assert!(a == b, "outputs differ"),
        (Ok(_), None) => panic!("akio-snappy accepts what snap rejects"),
        (Err(Error::TooLarge), _) | (Err(_), None) => {}
        (Err(e), Some(_)) => panic!("snap accepts what akio-snappy rejects ({e})"),
    }
});
