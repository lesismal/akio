//! Requests made in process, answered by a [`Service`] (akit A306, ADR-194): a request that
//! did not come off a connection (a call relayed over a WebSocket, a test, a command line) runs
//! through the same handlers as one read from the network, and its response comes back to a
//! callback whole.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::context::Service;
use crate::message::{Headers, Request, Response};
use crate::transport::{BodySink, ConnSink, SharedSink};

/// Runs a job on a logical pool for [`serve_local_with`]: `Err(job)` hands it back unrun.
/// `ConnInner::execute` of the connection the request came over fits.
pub type LocalPool = Arc<dyn Fn(akio_core::Job) -> Result<(), akio_core::Job> + Send + Sync>;

type Reply = Box<dyn FnOnce(Response) + Send>;

/// Runs `service` for `req`, a request made in process rather than read off a connection, and
/// calls `reply` once with its response (akit A306, ADR-194).
///
/// The handler runs on the calling thread as for a request read whole: `ctx.body()` is
/// `req.body`, [`Request::peer`] and [`Request::local`] are what the caller set (the
/// unspecified address unless set), [`Context::connection`](crate::Context::connection) is
/// `None`. Its response reaches `reply` whether it answers at once or detaches and answers
/// later from any thread; a handler that neither responds nor detaches is answered `500`, and
/// a [`Detached`](crate::Detached) dropped unanswered answers `500` too. A streamed response
/// ([`Context::stream_response`](crate::Context::stream_response)) is gathered and handed over
/// whole once finished, its trailers in [`Response::trailers`]; a file body
/// ([`Response::file`]) is read into [`Response::body`] on the thread that responds. A service
/// that takes its body as a stream ([`BodyMode::Stream`](crate::BodyMode::Stream)) gets
/// `req.body` as one chunk, then its end.
///
/// There is no logical pool: [`Context::detach_to_pool`](crate::Context::detach_to_pool)
/// answers `503`. [`serve_local_with`] gives one. No connection's limits apply (body size,
/// timeouts); the caller bounds what it hands in.
pub fn serve_local<S: Service + ?Sized>(
    service: &S,
    req: Request,
    reply: impl FnOnce(Response) + Send + 'static,
) {
    serve_local_with(service, req, None, reply);
}

/// [`serve_local`] with a logical pool for the handlers that detach to one.
pub fn serve_local_with<S: Service + ?Sized>(
    service: &S,
    mut req: Request,
    pool: Option<LocalPool>,
    reply: impl FnOnce(Response) + Send + 'static,
) {
    let sink = SharedSink::new(LocalSink {
        reply: Arc::new(Mutex::new(Some(Box::new(reply)))),
        pool,
        streamed: AtomicBool::new(false),
    });
    if service.streams_bodies() && service.body_mode(&req) == crate::BodyMode::Stream {
        let body = std::mem::take(&mut req.body);
        let mut started = crate::transport::start_conn(service, req, &sink, 0);
        if !body.is_empty() {
            started.body(&body);
        }
        started.end(&Headers::new());
    } else {
        crate::transport::dispatch_conn(service, req, &sink, 0);
    }
}

/// Answers through the caller's callback, once.
struct LocalSink {
    reply: Arc<Mutex<Option<Reply>>>,
    pool: Option<LocalPool>,
    /// A streamed response started: its [`Gather`] answers, even after this sink is gone.
    streamed: AtomicBool,
}

/// Hands `resp` to the callback in `slot`, once; a file body read into the body first.
fn deliver(slot: &Mutex<Option<Reply>>, mut resp: Response) {
    let Some(f) = slot.lock().unwrap_or_else(PoisonError::into_inner).take() else {
        return;
    };
    if let Some(fb) = resp.file.take() {
        let mut buf = vec![0; usize::try_from(fb.len).unwrap_or(usize::MAX)];
        match read_at(&fb.file, &mut buf, fb.offset) {
            Ok(()) => resp.body = buf,
            Err(e) => resp = Response::text(500, format!("reading the response's file: {e}")),
        }
    } else if let Some(shared) = resp.shared.take() {
        resp.body = shared.to_vec();
    }
    resp.streaming = false;
    f(resp);
}

#[cfg(unix)]
fn read_at(f: &std::fs::File, buf: &mut [u8], off: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(f, buf, off)
}

#[cfg(windows)]
fn read_at(f: &std::fs::File, mut buf: &mut [u8], mut off: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match f.seek_read(buf, off)? {
            0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            n => {
                buf = &mut buf[n..];
                off += n as u64;
            }
        }
    }
    Ok(())
}

impl ConnSink for LocalSink {
    fn send(&self, _tag: u64, resp: Response) {
        deliver(&self.reply, resp);
    }

    fn start_stream(&self, _tag: u64, resp: Response) -> Option<Box<dyn BodySink>> {
        self.streamed.store(true, Ordering::Release);
        Some(Box::new(Gather {
            head: Mutex::new(Some(resp)),
            body: Mutex::new(Vec::new()),
            reply: self.reply.clone(),
        }))
    }

    fn execute(&self, job: akio_core::Job) -> Result<(), akio_core::Job> {
        match &self.pool {
            Some(p) => p(job),
            None => Err(job),
        }
    }
}

/// A streamed response, gathered until it is finished.
struct Gather {
    head: Mutex<Option<Response>>,
    body: Mutex<Vec<u8>>,
    reply: Arc<Mutex<Option<Reply>>>,
}

impl BodySink for Gather {
    fn write(&self, data: &[u8]) -> akio_core::Result<()> {
        self.body
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(data);
        Ok(())
    }

    fn queued_bytes(&self) -> usize {
        0
    }

    fn finish(self: Box<Self>, trailers: Option<Headers>) {
        let head = self
            .head
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(mut resp) = head {
            resp.body =
                std::mem::take(&mut *self.body.lock().unwrap_or_else(PoisonError::into_inner));
            resp.headers.remove("Content-Length");
            resp.headers.remove("Transfer-Encoding");
            if trailers.as_ref().is_some_and(|t| !t.is_empty()) {
                resp.trailers = trailers;
            }
            deliver(&self.reply, resp);
        }
    }

    fn reset(self: Box<Self>) {
        // Given up unfinished: what was gathered is not a response.
        deliver(
            &self.reply,
            Response::text(500, "the response was given up unfinished"),
        );
    }
}

impl Drop for Gather {
    fn drop(&mut self) {
        // Dropped without `finish` (a `BodyStream` dropped): the caller still hears once.
        if self
            .head
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
        {
            deliver(
                &self.reply,
                Response::text(500, "the response was given up unfinished"),
            );
        }
    }
}

impl Drop for LocalSink {
    fn drop(&mut self) {
        // Every way to answer is gone (a `Detached` dropped unanswered, say): answer 500.
        if *self.streamed.get_mut() {
            return;
        }
        deliver(&self.reply, Response::text(500, "handler did not respond"));
    }
}
