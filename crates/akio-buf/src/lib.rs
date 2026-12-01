#![deny(unsafe_code)]
//! Size-class buffer pool and shared read-only buffers.
//!
//! * [`get`] / [`put`] use a small **thread-local** cache of `Vec<u8>`s grouped by size class, so
//!   the hot path takes no lock. Buffers freed on another thread simply join that thread's cache,
//!   which is fine for the producer/consumer split of send queues. Each thread keeps at most 64
//!   buffers of a class, and the classes of 16 KiB and more share one budget for the whole
//!   process, 8 MiB (ADR-190 and its update): with work stealing every worker frees the buffers
//!   of every connection, so what the caches hold together must not grow with the threads that
//!   fill them; one budget for all lets the thread that sends a burst of large pieces take them
//!   back, where a few per thread made it allocate (and fault in) most of them each time.
//! * [`SharedBuf`] is a cheaply clonable, immutable buffer for broadcast (`send_shared`).
//! * `slab` (`#[doc(hidden)]`, backend-facing): receive slabs viewed through disjoint owned
//!   handles, so a received datagram reaches a protocol layer without a copy (ADR-024).
//! * `text` (`#[doc(hidden)]`, for akio-http): recognises a `&str` passed as
//!   `impl Into<String>`, so akio-http can copy it into a buffer it reuses instead of making a
//!   new `String` (ADR-081).
//! * `scan` (`#[doc(hidden)]`, for akio-ws): byte-class scans of the HTTP/1 head parser, SSE2 and
//!   AVX2 on x86_64 (ADR-225).
//!
//! `slab`, `text` and `scan` hold the crate's only `unsafe`.
//!
//! Guide: [Architecture: memory and buffers](https://lesismal.github.io/akio/en/architecture.html#5-memory-and-buffers)
//! (中文: [架构：内存与缓冲区](https://lesismal.github.io/akio/zh-CN/architecture.html)).
#![warn(clippy::unwrap_used)]

use std::{
    cell::RefCell,
    ops::Deref,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

#[doc(hidden)]
pub mod scan;
#[doc(hidden)]
pub mod slab;
#[doc(hidden)]
pub mod text;

/// Capacities handed out by the pool, ascending.
pub const CLASSES: [usize; 5] = [512, 4 << 10, 16 << 10, 64 << 10, 256 << 10];
/// Buffers a thread keeps of one size class at most.
const MAX_CACHED_PER_CLASS: usize = 64;
/// The first class counted in the process-wide budget: 16 KiB and up (ADR-190 update).
const FIRST_LARGE: usize = 2;
/// Bytes of the large classes cached by all threads together at most (ADR-190 update, akit
/// A303): 8 MiB, however many threads free buffers.
const MAX_CACHED_LARGE_BYTES: usize = 8 << 20;
/// Bytes of the large classes cached by all threads now.
static CACHED_LARGE: AtomicUsize = AtomicUsize::new(0);

struct Pool {
    free: [Vec<Vec<u8>>; CLASSES.len()],
}

impl Drop for Pool {
    /// A thread's large buffers leave the budget with it.
    fn drop(&mut self) {
        let bytes: usize = (FIRST_LARGE..CLASSES.len())
            .map(|i| self.free[i].len() * CLASSES[i])
            .sum();
        CACHED_LARGE.fetch_sub(bytes, Ordering::Relaxed);
    }
}

thread_local! {
    static POOL: RefCell<Pool> = const { RefCell::new(Pool { free: [const { Vec::new() }; CLASSES.len()] }) };
}

fn class_for_len(n: usize) -> Option<usize> {
    CLASSES.iter().position(|&c| n <= c)
}

/// An empty `Vec<u8>` with capacity of at least `min_cap`. Requests above the largest class are
/// allocated exactly and are not pooled.
pub fn get(min_cap: usize) -> Vec<u8> {
    match class_for_len(min_cap) {
        Some(i) => POOL
            .try_with(|p| p.borrow_mut().free[i].pop())
            .ok()
            .flatten()
            .inspect(|_| {
                if i >= FIRST_LARGE {
                    CACHED_LARGE.fetch_sub(CLASSES[i], Ordering::Relaxed);
                }
            })
            .unwrap_or_else(|| Vec::with_capacity(CLASSES[i])),
        None => Vec::with_capacity(min_cap),
    }
}

/// Returns a buffer to the thread's cache if it is exactly a class size and the cache has room
/// for it (64 buffers of a class per thread, and for 16 KiB and up, room in the process's
/// 8 MiB); otherwise drops it.
pub fn put(mut v: Vec<u8>) {
    if let Some(i) = CLASSES.iter().position(|&c| c == v.capacity()) {
        v.clear();
        let _ = POOL.try_with(|p| {
            let mut p = p.borrow_mut();
            if p.free[i].len() >= MAX_CACHED_PER_CLASS {
                return;
            }
            if i >= FIRST_LARGE {
                let c = CLASSES[i];
                if CACHED_LARGE.fetch_add(c, Ordering::Relaxed) + c > MAX_CACHED_LARGE_BYTES {
                    CACHED_LARGE.fetch_sub(c, Ordering::Relaxed);
                    return;
                }
            }
            p.free[i].push(v);
        });
    }
}

/// An immutable, reference-counted byte buffer. Cloning is an atomic increment.
#[derive(Clone, Debug, Default)]
pub struct SharedBuf(Arc<[u8]>);

impl SharedBuf {
    /// Copies `data` into a new shared buffer.
    pub fn copy_from(data: &[u8]) -> Self {
        SharedBuf(Arc::from(data))
    }
}

impl From<Vec<u8>> for SharedBuf {
    fn from(v: Vec<u8>) -> Self {
        SharedBuf(Arc::from(v))
    }
}

impl Deref for SharedBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for SharedBuf {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_rounds_up_to_class_and_reuses() {
        let a = get(100);
        assert_eq!(a.capacity(), 512);
        let ptr = a.as_ptr();
        put(a);
        let b = get(300);
        assert_eq!(b.as_ptr(), ptr, "buffer was recycled");
        assert!(b.is_empty());
    }

    #[test]
    fn oversized_and_foreign_buffers_are_not_pooled() {
        let big = get(1 << 20);
        assert_eq!(big.capacity(), 1 << 20);
        put(big); // dropped
        put(Vec::with_capacity(777)); // dropped
        assert_eq!(get(1 << 20).capacity(), 1 << 20);
    }

    #[test]
    fn cache_is_bounded() {
        for _ in 0..(MAX_CACHED_PER_CLASS + 10) {
            put(Vec::with_capacity(512));
        }
        let n = POOL.with(|p| p.borrow().free[0].len());
        assert_eq!(n, MAX_CACHED_PER_CLASS);
    }

    /// Buffers freed on threads that never take them (workers writing what another produced,
    /// akit A303) fill the caches up to the process's budget for the large classes, however
    /// many threads free them; a thread's cache leaves the budget when the thread ends.
    #[test]
    fn large_classes_are_bounded_across_threads() {
        let (filled, done) = std::sync::mpsc::channel();
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let filled = filled.clone();
                std::thread::spawn(move || {
                    for &c in &CLASSES[FIRST_LARGE..] {
                        for _ in 0..(MAX_CACHED_PER_CLASS + 10) {
                            put(Vec::with_capacity(c));
                        }
                    }
                    let kept: Vec<usize> =
                        POOL.with(|p| p.borrow().free.iter().map(Vec::len).collect());
                    filled.send(kept).unwrap();
                    // The cache (and its share of the budget) lives until the test has looked.
                    std::thread::park();
                })
            })
            .collect();
        let mut bytes = 0;
        for _ in 0..threads.len() {
            let kept = done.recv().unwrap();
            assert!(kept.iter().all(|&n| n <= MAX_CACHED_PER_CLASS), "{kept:?}");
            bytes += kept.iter().zip(CLASSES).map(|(n, c)| n * c).sum::<usize>();
        }
        // Eight threads each freeing 74 buffers of every large class kept 8 MiB in all.
        assert!(bytes <= MAX_CACHED_LARGE_BYTES, "{bytes}");
        assert!(
            bytes + CLASSES[CLASSES.len() - 1] > MAX_CACHED_LARGE_BYTES,
            "{bytes}"
        );
        assert_eq!(CACHED_LARGE.load(Ordering::Relaxed), bytes);
        for t in threads {
            t.thread().unpark();
            t.join().unwrap();
        }
        assert_eq!(CACHED_LARGE.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn shared_buf_clones_share_storage() {
        let a = SharedBuf::from(vec![1, 2, 3]);
        let b = a.clone();
        assert_eq!(&*a, &*b);
        assert_eq!(a.as_ptr(), b.as_ptr());
    }
}
