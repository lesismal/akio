//! `PUT` bodies streamed into the file system.
//!
//! The request is checked first, on the logical pool, while its body may already be coming
//! in. The body's chunks are queued as they arrive on the I/O thread, and a job on the
//! logical pool writes them to a [`FileWriter`](crate::FileWriter); only one job runs at a
//! time, and none waits for data (a chunk that arrives with no job running starts one). When
//! more than [`HIGH`] bytes are queued the connection's reads are held, and they resume once
//! the queue is under [`LOW`]. Once the body has ended, the request is checked again and the
//! writer committed: the file is replaced whole, or not at all.

use std::collections::VecDeque;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use akio_http::{BodyEvent, BodyReads, Context, Deadline, Detached, Request, Response};

use crate::dav::{Inner, Refusal, io_status, refuse, status};
use crate::fs::FileWriter;
use crate::path::DavPath;
use crate::run::{Runner, busy};

/// Queued bytes past which the client's reads are held.
const HIGH: usize = 4 << 20;
/// Queued bytes under which they resume.
const LOW: usize = 1 << 20;

enum Sink {
    /// Not yet checked: chunks queue.
    Pending,
    /// The file system's writer.
    Writer(Box<dyn FileWriter>),
    /// The file system has no writer: the body is gathered here.
    Memory(Vec<u8>),
    /// Taken by the job that is writing.
    Busy,
}

struct State {
    queue: VecDeque<Vec<u8>>,
    queued: usize,
    held: bool,
    ended: bool,
    /// Answered (an error, or the end): later chunks are dropped.
    done: bool,
    running: bool,
    sink: Sink,
    detached: Option<Detached>,
    /// The request while it waits for a worker of a given pool, answered 503 past the wait.
    waiting: Option<Deadline<Detached>>,
    /// The body's bytes taken by the writer.
    written: u64,
    /// The path written, once the request was checked and a writer made: `on_put` is told
    /// when the upload ends, once (`reported`).
    target: Option<DavPath>,
    reported: bool,
}

struct Upload {
    inner: Arc<Inner>,
    run: Runner,
    reads: Option<BodyReads>,
    req: Request,
    user: Option<String>,
    peer: Option<IpAddr>,
    st: Mutex<State>,
}

/// Takes over a `PUT`: its body comes as a stream (`BodyMode::Stream`).
pub(crate) fn start(
    inner: Arc<Inner>,
    ctx: &mut Context,
    user: Option<String>,
    peer: Option<IpAddr>,
) {
    let meta = inner.extensions
        && (ctx.req().query_param("version").is_some()
            || DavPath::parse(ctx.req().path(), &inner.prefix)
                .is_ok_and(|p| crate::res::is_meta(&p)));
    if meta {
        // A working resource (or a version, refused): its body gathered, then answered on
        // the pool. Gathered before the request is checked, so bounded first.
        if !ctx.limit_body(inner.memory_put_limit()) {
            return;
        }
        let mut req = ctx.req().clone();
        let mut buf = Vec::new();
        ctx.on_body(move |ctx, ev| match ev {
            BodyEvent::Chunk(c) => buf.extend_from_slice(c),
            BodyEvent::End(_) => {
                req.body = std::mem::take(&mut buf);
                crate::dav::dispatch(inner.clone(), ctx, Some(req.clone()), user.clone(), peer);
            }
            BodyEvent::TooLarge => {}
        });
        return;
    }
    let run = match (&inner.pool, ctx.executor()) {
        (Some(g), _) => Some(Runner::Pool(g.pool.clone())),
        (None, Some(e)) => Some(Runner::Exec(e)),
        (None, None) => None,
    };
    let Some(run) = run else {
        // No pool to write from (a request served in process without one): gather the body
        // and answer when it has ended. Gathered before the request is checked, so bounded
        // first.
        if !ctx.limit_body(inner.memory_put_limit()) {
            return;
        }
        let mut req = ctx.req().clone();
        let mut buf = Vec::new();
        ctx.on_body(move |ctx, ev| match ev {
            BodyEvent::Chunk(c) => buf.extend_from_slice(c),
            BodyEvent::End(_) => {
                req.body = std::mem::take(&mut buf);
                let r = inner.handle(&req, user.clone(), peer);
                ctx.respond(r);
            }
            BodyEvent::TooLarge => {}
        });
        return;
    };
    if let Some(max) = inner.max_put {
        if !ctx.limit_body(max) {
            return;
        }
    }
    let reads = ctx.body_reads();
    let up = Arc::new(Upload {
        inner,
        run,
        reads,
        req: ctx.req().clone(),
        user,
        peer,
        st: Mutex::new(State {
            queue: VecDeque::new(),
            queued: 0,
            held: false,
            ended: false,
            done: false,
            running: true,
            sink: Sink::Pending,
            detached: None,
            waiting: None,
            written: 0,
            target: None,
            reported: false,
        }),
    });
    {
        let up = up.clone();
        ctx.on_body(move |_ctx, ev| up.event(ev));
    }
    let Some(d) = ctx.detach() else { return };
    let wait = up.inner.pool.as_ref().map(|g| g.wait);
    match wait {
        Some(wait) => {
            // Answered 503 if no worker takes the upload up within the wait.
            let late = up.clone();
            let dl = d.deadline(wait, move |d| {
                late.state().done = true;
                if let Some(f) = &late.inner.on_refused {
                    f();
                }
                d.respond(busy());
            });
            up.state().waiting = Some(dl);
        }
        None => up.state().detached = Some(d),
    }
    let job = up.clone();
    if up.run.start(move || job.prepare()).is_err() {
        if let Some(f) = &up.inner.on_refused {
            f();
        }
        up.fail(busy());
    }
}

impl Upload {
    fn state(&self) -> MutexGuard<'_, State> {
        self.st
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn respond(&self, st: &mut State, resp: Response) {
        st.done = true;
        st.queue.clear();
        st.queued = 0;
        st.sink = Sink::Pending;
        if st.held {
            st.held = false;
            if let Some(r) = &self.reads {
                r.hold(false);
            }
        }
        if let Some(d) = st.detached.take() {
            d.respond(resp);
        } else if let Some(d) = st.waiting.take().and_then(Deadline::take) {
            d.respond(resp);
        }
    }

    /// Tells `on_put` how the upload ended, once, when it got as far as writing.
    fn report(&self, st: &mut State, err: Option<&io::Error>) {
        if st.reported {
            return;
        }
        let (Some(hook), Some(path)) = (&self.inner.on_put, &st.target) else {
            return;
        };
        st.reported = true;
        hook(path, st.written, err);
    }

    fn fail(&self, resp: Response) {
        let mut st = self.state();
        self.respond(&mut st, resp);
    }

    /// A body event, on the I/O thread.
    fn event(self: &Arc<Self>, ev: BodyEvent<'_>) {
        let mut st = self.state();
        if st.done {
            return;
        }
        match ev {
            BodyEvent::Chunk(c) => {
                st.queued += c.len();
                st.queue.push_back(c.to_vec());
                if st.queued > HIGH && !st.held {
                    st.held = true;
                    if let Some(r) = &self.reads {
                        r.hold(true);
                    }
                }
            }
            BodyEvent::End(_) => st.ended = true,
            BodyEvent::TooLarge => {
                let e =
                    io::Error::new(io::ErrorKind::FileTooLarge, "the body passed max_put_bytes");
                self.report(&mut st, Some(&e));
                self.respond(&mut st, status(413));
                return;
            }
        }
        if !st.running && !matches!(st.sink, Sink::Pending) {
            st.running = true;
            drop(st);
            // The next step of an upload admitted already (`prepare` was its new work), so the
            // resumed lane: one drain job queued or running at a time (`running`).
            let job = self.clone();
            if self.run.resume(move || job.drain()).is_err() {
                let mut st = self.state();
                st.running = false;
                let e = io::Error::other("the pool refused the upload's next write");
                self.report(&mut st, Some(&e));
                self.respond(&mut st, busy());
            }
        }
    }

    /// Checks the request; on the pool.
    fn prepare(self: Arc<Self>) {
        {
            // Taken up: the wait's deadline no longer answers it.
            let mut st = self.state();
            if let Some(dl) = st.waiting.take() {
                match dl.take() {
                    Some(d) => st.detached = Some(d),
                    None => {
                        st.done = true;
                        st.running = false;
                        return;
                    }
                }
            }
            if st.done {
                st.running = false;
                return;
            }
        }
        let inner = &self.inner;
        let checked = (|| -> Result<(Sink, DavPath), Refusal> {
            let mut call = inner.begin(&self.req, self.user.clone(), self.peer)?;
            let _held = inner.regions.take(inner.regions_for(&call));
            if let Some(h) = self.req.headers.get("if") {
                (call.tokens, call.foreign) =
                    inner.if_tokens(&self.req, h, &call.path, call.user.as_deref())?;
            }
            if call.version.is_some() {
                return Err(refuse(405));
            }
            inner.put_prepare(&call)?;
            let sink = match inner.fs.create_writer(&call.path) {
                Ok(Some(w)) => Sink::Writer(w),
                Ok(None) => Sink::Memory(Vec::new()),
                Err(e) => return Err(refuse(io_status(&e))),
            };
            Ok((sink, call.path))
        })();
        match checked {
            Err(r) => {
                let mut st = self.state();
                st.running = false;
                self.respond(&mut st, *r);
            }
            Ok((sink, path)) => {
                {
                    let mut st = self.state();
                    st.target = Some(path);
                    if st.done {
                        st.running = false;
                        return;
                    }
                    st.sink = sink;
                }
                self.drain();
            }
        }
    }

    /// Writes what is queued; on the pool, one job at a time.
    fn drain(self: Arc<Self>) {
        loop {
            let mut st = self.state();
            if st.done {
                st.running = false;
                return;
            }
            if let Some(chunk) = st.queue.pop_front() {
                st.queued -= chunk.len();
                if st.held && st.queued < LOW {
                    st.held = false;
                    if let Some(r) = &self.reads {
                        r.hold(false);
                    }
                }
                let mut sink = std::mem::replace(&mut st.sink, Sink::Busy);
                drop(st);
                let res = match &mut sink {
                    Sink::Writer(w) => w.write(&chunk),
                    Sink::Memory(m) => {
                        if (m.len() + chunk.len()) as u64 > self.inner.memory_put_limit() {
                            Err(io::Error::new(
                                io::ErrorKind::FileTooLarge,
                                "the body passed the bound of a PUT gathered in memory",
                            ))
                        } else {
                            m.extend_from_slice(&chunk);
                            Ok(())
                        }
                    }
                    Sink::Pending | Sink::Busy => Ok(()),
                };
                let mut st = self.state();
                if let Err(e) = res {
                    st.running = false;
                    self.report(&mut st, Some(&e));
                    self.respond(&mut st, status(io_status(&e)));
                    return;
                }
                st.written = st.written.saturating_add(chunk.len() as u64);
                if !st.done {
                    st.sink = sink;
                }
                continue;
            }
            if st.ended {
                let sink = std::mem::replace(&mut st.sink, Sink::Busy);
                drop(st);
                let (resp, err) = self.finish(sink);
                let mut st = self.state();
                st.running = false;
                self.report(&mut st, err.as_ref());
                self.respond(&mut st, resp);
                return;
            }
            st.running = false;
            return;
        }
    }

    /// The body is in: check again, commit, answer.
    /// The answer, and the error the upload ended with, if any, for `on_put`.
    fn finish(&self, sink: Sink) -> (Response, Option<io::Error>) {
        let refused = |r: Refusal| {
            let e = io::Error::other(format!("refused when the body had come: {}", r.status));
            (*r, Some(e))
        };
        let inner = &self.inner;
        let mut call = match inner.begin(&self.req, self.user.clone(), self.peer) {
            Ok(c) => c,
            Err(r) => return refused(r),
        };
        let held = inner.regions.take(inner.regions_for(&call));
        if let Some(h) = self.req.headers.get("if") {
            (call.tokens, call.foreign) =
                match inner.if_tokens(&self.req, h, &call.path, call.user.as_deref()) {
                    Ok(t) => t,
                    Err(r) => return refused(r),
                };
        }
        // What changed while the body came in decides now (a lock taken meanwhile, say).
        let existed = match inner.put_prepare(&call) {
            Ok(e) => e,
            Err(r) => return refused(r),
        };
        let res = match sink {
            Sink::Writer(w) => w.commit(),
            Sink::Memory(m) => inner.fs.write(&call.path, &m),
            Sink::Pending | Sink::Busy => Ok(()),
        };
        if let Err(e) = res {
            return (status(io_status(&e)), Some(e));
        }
        let r = inner.put_finish(&call, existed);
        drop(held);
        inner.save();
        (r, None)
    }
}

impl Drop for Upload {
    /// An upload let go before it ended (the client went mid-body): `on_put` hears of it.
    fn drop(&mut self) {
        let st = self
            .st
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.reported || st.target.is_none() {
            return;
        }
        let (Some(hook), Some(path)) = (&self.inner.on_put, &st.target) else {
            return;
        };
        st.reported = true;
        let e = io::Error::new(io::ErrorKind::UnexpectedEof, "the request body did not end");
        hook(path, st.written, Some(&e));
    }
}
