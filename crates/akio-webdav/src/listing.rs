//! A large `PROPFIND` multistatus, written a piece at a time.
//!
//! Past [`STREAM_MIN`] resources the answer is not built whole: its pieces, about [`PIECE`]
//! bytes each, are written to a streamed response (chunked on HTTP/1.1) from the pool, and the
//! writing waits, off the pool, while more than [`BEHIND`] bytes are queued for the client. A
//! request's memory is then a piece and the resources' list, not the whole multistatus (6.9 MB
//! for 10,000 files), and a slow client holds no worker. Each piece reads its properties under
//! the request's regions, taken for that piece alone, so a slow client does not hold writers
//! back either.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use akio_http::{BodyStream, Detached, Headers, Request, Response};

use crate::dav::{Call, Find, Inner};
use crate::fs::Metadata;
use crate::path::DavPath;
use crate::run::Runner;

/// Resources past which a multistatus is streamed; up to it, it is answered whole, with its
/// length.
pub(crate) const STREAM_MIN: usize = 256;
/// The bytes written at a time.
const PIECE: usize = 64 << 10;
/// Queued bytes past which the writing waits for the client.
const BEHIND: usize = 256 << 10;

/// What a request is answered with.
pub(crate) enum Answer {
    Whole(Response),
    /// A multistatus to write a piece at a time.
    List(Box<Listing>),
}

impl From<Response> for Answer {
    fn from(r: Response) -> Self {
        Answer::Whole(r)
    }
}

/// A `PROPFIND`'s resources, and how far its multistatus is written.
pub(crate) struct Listing {
    pub(crate) req: Arc<Request>,
    path: DavPath,
    user: Option<String>,
    version: Option<u32>,
    label: Option<String>,
    tokens: Vec<String>,
    foreign: bool,
    pub(crate) find: Find,
    pub(crate) found: Vec<(DavPath, Metadata)>,
    /// The next of `found` to write.
    pub(crate) next: usize,
    /// More than the bound: a 507 for the target ends the multistatus.
    pub(crate) cut: bool,
    /// The head is written.
    pub(crate) begun: bool,
    pub(crate) now: Instant,
}

impl Listing {
    pub(crate) fn new(
        call: &Call<'_>,
        find: Find,
        found: Vec<(DavPath, Metadata)>,
        cut: bool,
    ) -> Listing {
        Listing {
            req: Arc::new(call.req.clone()),
            path: call.path.clone(),
            user: call.user.clone(),
            version: call.version,
            label: call.label.clone(),
            tokens: call.tokens.clone(),
            foreign: call.foreign,
            find,
            found,
            next: 0,
            cut,
            begun: false,
            now: Instant::now(),
        }
    }

    /// The request's call again, for a piece.
    pub(crate) fn call<'a>(&self, req: &'a Request) -> Call<'a> {
        Call {
            req,
            path: self.path.clone(),
            user: self.user.clone(),
            version: self.version,
            tokens: self.tokens.clone(),
            foreign: self.foreign,
            label: self.label.clone(),
        }
    }
}

/// Streams `list` to `d`'s client, its pieces written by jobs on `run`.
pub(crate) fn stream(inner: Arc<Inner>, list: Box<Listing>, d: Detached, run: Runner) {
    let mut h = Headers::new();
    h.set("content-type", "application/xml; charset=utf-8");
    let Some(out) = d.stream_response(207, h) else {
        return;
    };
    pump(Writer {
        inner,
        list,
        out: Arc::new(Mutex::new(Some(out))),
        run,
        buf: String::new(),
    });
}

struct Writer {
    inner: Arc<Inner>,
    list: Box<Listing>,
    /// Shared with the drain's callback (a `BodyStream` is not `Sync`); `None` once finished.
    out: Arc<Mutex<Option<BodyStream>>>,
    run: Runner,
    buf: String,
}

/// Writes pieces until the multistatus ends, the client goes, or it is behind (then again once
/// it has caught up, on `run`).
fn pump(mut w: Writer) {
    loop {
        w.buf.clear();
        let done = w.inner.list_more(&mut w.list, &mut w.buf, PIECE);
        let shared = w.out.clone();
        let mut out = shared.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(s) = out.as_ref() else { return };
        if s.write(w.buf.as_bytes()).is_err() {
            // Gone: the stream, dropped unfinished, ends the request.
            out.take();
            return;
        }
        if done {
            if let Some(s) = out.take() {
                s.finish();
            }
            return;
        }
        if w.run.waits() && s.queued_bytes() >= BEHIND {
            let run = w.run.clone();
            // On the I/O thread once the client has taken what is queued (or gone): the next
            // piece is written on the pool. A pool that refuses it cuts the answer short.
            s.on_drain(move || {
                let _ = run.resume(move || pump(w));
            });
            return;
        }
    }
}
