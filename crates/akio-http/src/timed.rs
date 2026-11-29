//! A deadline on a request answered later (akit A296, ADR-195): a [`Suspended`] or
//! [`Detached`] request is handed to the code that finishes it, and to a timer that answers it
//! if that code is too slow; whichever comes first gets it.
//!
//! [`Suspended`]: crate::Suspended
//! [`Detached`]: crate::Detached

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::timer::{self, Key};

/// A request ([`Suspended`](crate::Suspended), [`Detached`](crate::Detached)) under a deadline:
/// made by [`Suspended::deadline`](crate::Suspended::deadline) or
/// [`Detached::deadline`](crate::Detached::deadline). [`take`](Self::take) it to answer it;
/// once the deadline has passed its expiry callback has it, and `take` gives `None`.
///
/// Dropping a `Deadline` without taking the request leaves it to the expiry callback, at the
/// deadline. The timer is akio-http's own timer thread (the one its client and server
/// timeouts use): setting and cancelling one takes no lock shared with other threads, and a
/// cancelled timer lets go of what it holds within 10 ms.
pub struct Deadline<T: Send + 'static> {
    slot: Arc<Mutex<Option<T>>>,
    key: Key,
}

impl<T: Send + 'static> std::fmt::Debug for Deadline<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Deadline")
            .field("expired", &self.expired())
            .finish_non_exhaustive()
    }
}

impl<T: Send + 'static> Deadline<T> {
    pub(crate) fn new(v: T, after: Duration, on_expiry: impl FnOnce(T) + Send + 'static) -> Self {
        let slot = Arc::new(Mutex::new(Some(v)));
        let timed = slot.clone();
        let key = timer::after(after, move || {
            let v = timed.lock().unwrap_or_else(PoisonError::into_inner).take();
            if let Some(v) = v {
                on_expiry(v);
            }
        });
        Deadline { slot, key }
    }

    /// The request, and its timer cancelled; `None` when the deadline passed first (its expiry
    /// callback has it).
    pub fn take(self) -> Option<T> {
        let v = self
            .slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if v.is_some() {
            timer::cancel(self.key);
        }
        v
    }

    /// Whether the deadline has passed (the expiry callback has the request, or had it).
    pub fn expired(&self) -> bool {
        self.slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none()
    }
}
