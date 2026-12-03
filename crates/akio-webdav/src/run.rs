//! Where a request's file system work runs: the engine's logical pool (the default), or a
//! pool given with [`WebDav::pool`](crate::WebDav::pool), bounded in threads and queue, with
//! a wait past which a request not yet taken up is answered 503 with `Retry-After`.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use akio_http::{Deadline, Detached, Executor, Response};
use akio_pool::Pool;

/// A pool given to the server, and how long a request may wait for it.
#[derive(Clone)]
pub(crate) struct Given {
    pub(crate) pool: Arc<Pool>,
    pub(crate) wait: Duration,
}

/// Where one request's jobs go.
#[derive(Clone)]
pub(crate) enum Runner {
    /// The engine's logical pool, for the request's connection.
    Exec(Executor),
    /// A pool of the server's.
    Pool(Arc<Pool>),
    /// No pool: on the calling thread (a request served in process without one).
    Here,
}

impl Runner {
    /// Queues a request's first job: `Err` when the pool has no room.
    pub(crate) fn start(&self, job: impl FnOnce() + Send + 'static) -> Result<(), ()> {
        match self {
            Runner::Exec(e) => e.execute(job).map_err(drop),
            Runner::Pool(p) => p.try_execute(Box::new(job)).map_err(drop),
            Runner::Here => {
                job();
                Ok(())
            }
        }
    }

    /// Queues a later job of a request already taken up.
    pub(crate) fn resume(&self, job: impl FnOnce() + Send + 'static) -> Result<(), ()> {
        match self {
            Runner::Exec(e) => e.resume(Box::new(job)).map_err(drop),
            Runner::Pool(p) => p.resume(Box::new(job)).map_err(drop),
            Runner::Here => {
                job();
                Ok(())
            }
        }
    }

    /// Whether a job may wait for the client: not on the calling thread, which may be the
    /// connection's own (its writes would then wait for nothing).
    pub(crate) fn waits(&self) -> bool {
        !matches!(self, Runner::Here)
    }
}

/// 503 with `Retry-After: 1`, for a request the pool could not take up in time, or a lock store
/// out of reach, as fib's `webdav.Handler` answers: the client tries again soon, when the
/// queue or the store may have room.
pub(crate) fn busy() -> Response {
    Response::new(503).header("retry-after", "1")
}

/// A detached request waiting for a worker of `given.pool`: answered `busy` past the wait.
type Waiting = Arc<Mutex<Option<Deadline<Detached>>>>;

/// Runs `work` with `d` on `given.pool`. A full queue answers 503 at once, and a request not
/// taken up within `given.wait` is answered 503 then (`refused` is told of both).
pub(crate) fn on_pool(
    given: &Given,
    d: Detached,
    refused: Option<Arc<dyn Fn() + Send + Sync>>,
    work: impl FnOnce(Detached) + Send + 'static,
) {
    let wait = given.wait;
    let late = refused.clone();
    let dl = d.deadline(wait, move |d| {
        if let Some(f) = &late {
            f();
        }
        d.respond(busy());
    });
    let cell: Waiting = Arc::new(Mutex::new(Some(dl)));
    let job_cell = cell.clone();
    let job = move || {
        let dl = job_cell
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(d) = dl.and_then(Deadline::take) {
            work(d);
        }
    };
    if given.pool.try_execute(Box::new(job)).is_err() {
        let dl = cell.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(d) = dl.and_then(Deadline::take) {
            if let Some(f) = &refused {
                f();
            }
            d.respond(busy());
        }
    }
}
