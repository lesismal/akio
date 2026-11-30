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
use std::sync::{Arc, Mutex, MutexGuard};

use akio_http::{BodyEvent, BodyReads, Context, Detached, Executor, Request, Response};

use crate::dav::{Inner, Refusal, io_status, refuse, status};
use crate::fs::FileWriter;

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
}

struct Upload {
    inner: Arc<Inner>,
    exec: Executor,
    reads: Option<BodyReads>,
    req: Request,
    st: Mutex<State>,
}

/// Takes over a `PUT`: its body comes as a stream (`BodyMode::Stream`).
pub(crate) fn start(inner: Arc<Inner>, ctx: &mut Context) {
    let meta = ctx.req().query_param("version").is_some()
        || crate::path::DavPath::parse(ctx.req().path(), &inner.prefix)
            .is_ok_and(|p| crate::res::is_meta(&p));
    if meta {
        // A working resource (or a version, refused): its body gathered, then answered on
        // the pool.
        let mut req = ctx.req().clone();
        let mut buf = Vec::new();
        ctx.on_body(move |ctx, ev| match ev {
            BodyEvent::Chunk(c) => buf.extend_from_slice(c),
            BodyEvent::End(_) => {
                req.body = std::mem::take(&mut buf);
                let (inner, req) = (inner.clone(), req.clone());
                if ctx.executor().is_some() {
                    let _queued = ctx.detach_to_pool(move |d| d.respond(inner.handle(&req)));
                } else {
                    let r = inner.handle(&req);
                    ctx.respond(r);
                }
            }
            BodyEvent::TooLarge => {}
        });
        return;
    }
    let Some(exec) = ctx.executor() else {
        // No pool to write from (a request served in process without one): gather the body
        // and answer when it has ended.
        let mut req = ctx.req().clone();
        let mut buf = Vec::new();
        ctx.on_body(move |ctx, ev| match ev {
            BodyEvent::Chunk(c) => buf.extend_from_slice(c),
            BodyEvent::End(_) => {
                req.body = std::mem::take(&mut buf);
                let r = inner.handle(&req);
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
        exec,
        reads,
        req: ctx.req().clone(),
        st: Mutex::new(State {
            queue: VecDeque::new(),
            queued: 0,
            held: false,
            ended: false,
            done: false,
            running: true,
            sink: Sink::Pending,
            detached: None,
        }),
    });
    {
        let up = up.clone();
        ctx.on_body(move |_ctx, ev| up.event(ev));
    }
    let Some(d) = ctx.detach() else { return };
    up.state().detached = Some(d);
    let job = up.clone();
    if up.exec.execute(move || job.prepare()).is_err() {
        up.fail(status(503));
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
        }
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
            if self.exec.resume(Box::new(move || job.drain())).is_err() {
                self.fail(status(503));
            }
        }
    }

    /// Checks the request; on the pool.
    fn prepare(self: Arc<Self>) {
        let inner = &self.inner;
        let checked = (|| -> Result<Sink, Refusal> {
            let mut call = inner.begin(&self.req)?;
            let _held = inner.regions.take(inner.regions_for(&call));
            if let Some(h) = self.req.headers.get("if") {
                call.tokens = inner.if_tokens(&self.req, h, &call.path)?;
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
            Ok(sink)
        })();
        match checked {
            Err(r) => self.fail(*r),
            Ok(sink) => {
                {
                    let mut st = self.state();
                    if st.done {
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
                        m.extend_from_slice(&chunk);
                        Ok(())
                    }
                    Sink::Pending | Sink::Busy => Ok(()),
                };
                let mut st = self.state();
                if let Err(e) = res {
                    st.running = false;
                    self.respond(&mut st, status(io_status(&e)));
                    return;
                }
                if !st.done {
                    st.sink = sink;
                }
                continue;
            }
            if st.ended {
                let sink = std::mem::replace(&mut st.sink, Sink::Busy);
                drop(st);
                let resp = self.finish(sink);
                let mut st = self.state();
                st.running = false;
                self.respond(&mut st, resp);
                return;
            }
            st.running = false;
            return;
        }
    }

    /// The body is in: check again, commit, answer.
    fn finish(&self, sink: Sink) -> Response {
        let inner = &self.inner;
        let mut call = match inner.begin(&self.req) {
            Ok(c) => c,
            Err(r) => return *r,
        };
        let held = inner.regions.take(inner.regions_for(&call));
        if let Some(h) = self.req.headers.get("if") {
            call.tokens = match inner.if_tokens(&self.req, h, &call.path) {
                Ok(t) => t,
                Err(r) => return *r,
            };
        }
        // What changed while the body came in decides now (a lock taken meanwhile, say).
        let existed = match inner.put_prepare(&call) {
            Ok(e) => e,
            Err(r) => return *r,
        };
        let res = match sink {
            Sink::Writer(w) => w.commit(),
            Sink::Memory(m) => inner.fs.write(&call.path, &m),
            Sink::Pending | Sink::Busy => Ok(()),
        };
        if let Err(e) = res {
            return status(io_status(&e));
        }
        let r = inner.put_finish(&call, existed);
        drop(held);
        inner.save();
        r
    }
}
