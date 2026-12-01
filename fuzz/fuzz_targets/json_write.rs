#![no_main]

// akio-http's JSON writer (ADR-221): string escaping read back, integers against the standard
// library, the 8-byte escape test against the byte-wise one.

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    akio_http::fuzzing::json_write(data);
});
