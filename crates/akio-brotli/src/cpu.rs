//! CPU feature detection for the BMI2 copy of the command loop (ADR-246).

#[cfg(test)]
use std::cell::Cell;

/// Whether the command loop may take its BMI2 copy: the CPU has BMI2 (std caches the CPUID
/// result, so this is a load and a test) and, in unit tests, the portable copy is not forced.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn bmi2() -> bool {
    #[cfg(test)]
    if PORTABLE.with(Cell::get) {
        return false;
    }
    std::arch::is_x86_feature_detected!("bmi2")
}

#[cfg(test)]
thread_local! {
    static PORTABLE: Cell<bool> = const { Cell::new(false) };
}

/// Runs `f` with the portable copy forced, so that both copies are tested on BMI2 CPUs.
#[cfg(test)]
pub(crate) fn portable<R>(f: impl FnOnce() -> R) -> R {
    PORTABLE.with(|p| p.set(true));
    let r = f();
    PORTABLE.with(|p| p.set(false));
    r
}

#[cfg(test)]
mod tests {
    use crate::{Decompressor, Level, compress, decompress, decompress_large_window};

    /// Inputs that reach the command loop's paths: literals of each context mode, short and
    /// long copies, dictionary words, block switches (mixed data at high levels), and a large
    /// window.
    fn inputs() -> Vec<Vec<u8>> {
        let mut text = Vec::new();
        for i in 0..1500u32 {
            text.extend_from_slice(b"the quick brown fox jumps over the lazy dog ");
            text.extend_from_slice(i.to_string().as_bytes());
        }
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let noise: Vec<u8> = (0..30_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 56) as u8
            })
            .collect();
        let mut mixed = text.clone();
        mixed.extend_from_slice(&noise);
        mixed.extend(text.iter().rev());
        let utf8 = "日本語のテキストと English words, "
            .repeat(800)
            .into_bytes();
        vec![Vec::new(), b"a".to_vec(), text, noise, mixed, utf8]
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "large level-11 compression corpus is too slow under Miri"
    )]
    fn bmi2_and_portable_agree() {
        for data in inputs() {
            for level in [0, 1, 5, 11] {
                let c = compress(Level::new(level), &data);
                let fast = decompress(&c, data.len());
                let slow = super::portable(|| decompress(&c, data.len()));
                assert_eq!(fast.as_deref(), Ok(&data[..]), "level {level}");
                assert_eq!(slow.as_deref(), Ok(&data[..]), "level {level}");
                // A byte short of the output: both stop with the same error.
                if !data.is_empty() {
                    let fast = decompress(&c, data.len() - 1);
                    let slow = super::portable(|| decompress(&c, data.len() - 1));
                    assert_eq!(fast, slow);
                }
                // Truncated and corrupted streams fail (or not) the same way.
                for cut in [c.len() / 2, c.len().saturating_sub(1)] {
                    let fast = decompress(&c[..cut], data.len());
                    let slow = super::portable(|| decompress(&c[..cut], data.len()));
                    assert_eq!(fast, slow);
                }
                let mut bad = c.clone();
                if let Some(b) = bad.get_mut(c.len() / 3) {
                    *b ^= 0x10;
                }
                let fast = decompress(&bad, data.len() * 2 + 64);
                let slow = super::portable(|| decompress(&bad, data.len() * 2 + 64));
                assert_eq!(fast, slow);
                // The streaming decoder, fed in small pieces.
                let streamed = |c: &[u8]| -> Result<Vec<u8>, crate::Error> {
                    let mut d = Decompressor::new();
                    let mut out = Vec::new();
                    let mut done = false;
                    for piece in c.chunks(97) {
                        let mut piece = piece;
                        while !piece.is_empty() {
                            let p = d.decompress_vec(piece, &mut out, data.len() + 1)?;
                            piece = &piece[p.consumed..];
                            done = p.done;
                            assert!(p.consumed > 0 || done);
                            if done {
                                break;
                            }
                        }
                    }
                    assert!(done);
                    Ok(out)
                };
                assert_eq!(streamed(&c).as_deref(), Ok(&data[..]));
                assert_eq!(super::portable(|| streamed(&c)).as_deref(), Ok(&data[..]));
            }
        }
        let big = inputs().swap_remove(4);
        let c = compress(Level::new(5), &big);
        assert_eq!(
            decompress_large_window(&c, big.len()).as_deref(),
            Ok(&big[..])
        );
    }
}
