use std::{
    cell::Cell,
    io::{self, Read},
    net::{SocketAddr, TcpListener, TcpStream},
    os::fd::AsRawFd,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use akio_core::{
    Config, ConnInfo, ConnInner, DynAcceptor, DynHandler, Error, IdleCheck, IdleRule, LoopLink,
    LoopStats, Pool, Task,
    telemetry::{LoopCmd, log_or_stderr},
};
use akio_sys::{Event, Poller, Waker};
use akio_timer::{TimerId, Wheel};

const WAKER: u64 = 0;
/// Poll tokens with this bit set are listening sockets; the rest is the listener's index in its
/// group (connection ids never reach this bit).
const LISTEN_BIT: u64 = 1 << 62;
const FIRST_CONN: u64 = 16;
const MAX_ACCEPT_PER_EVENT: usize = 64;
const MAX_READS_PER_EVENT: usize = 16;
/// `EIO`: what a read returns on a kernel TLS socket when a control record is next.
#[cfg(target_os = "linux")]
const EIO: i32 = 5;
/// After `accept` fails (EMFILE, ENFILE, ENOBUFS...), the listener is left alone this long.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(FIRST_CONN);
const CONN_ID_BLOCK: u64 = 4096;
static NEXT_LOOP_UID: AtomicUsize = AtomicUsize::new(1);

thread_local! {
    /// Uid of the loop running on this thread (0 = not a loop thread).
    static CURRENT_LOOP: Cell<usize> = const { Cell::new(0) };
    static LOCAL_CONN_ID: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
}

#[inline]
fn next_conn_id() -> u64 {
    LOCAL_CONN_ID
        .try_with(|c| {
            let (mut next, mut end) = c.get();
            if next == end {
                next = NEXT_CONN_ID.fetch_add(CONN_ID_BLOCK, Ordering::Relaxed);
                end = next + CONN_ID_BLOCK;
            }
            c.set((next + 1, end));
            next
        })
        .unwrap_or_else(|_| NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed))
}

/// Whether the calling thread runs an I/O loop of this backend.
pub(crate) fn on_loop_thread() -> bool {
    CURRENT_LOOP.with(Cell::get) != 0
}

/// Marks the calling thread as the loop of `shared` (posts from it need no wake-up).
pub(crate) fn set_current_loop(shared: &LoopShared) {
    CURRENT_LOOP.with(|c| c.set(shared.uid));
}

pub(crate) enum Cmd {
    Wake(u64),
    /// The connection's own idle timeout changed (`LoopLink::retime_conn`, ADR-155).
    Retime(u64),
    Close(u64, Option<io::Error>),
    Task(u64, Task),
    Shutdown,
    /// From the engine's telemetry hub (connection table, live-settings reload).
    Core(LoopCmd),
    /// UDP only: a client connection with its own connected socket.
    DialUdp {
        sock: std::net::UdpSocket,
        acceptor: Arc<dyn DynAcceptor>,
    },
    /// UDP only: an unconnected socket bound at run time (`Engine::bind_udp`), served like a
    /// listener socket under poll token `id`.
    BindUdp {
        id: u64,
        sock: Arc<std::net::UdpSocket>,
        acceptor: Arc<dyn DynAcceptor>,
        /// Takes the socket's ICMP errors (`Engine::bind_udp_icmp`; Linux `IP_RECVERR`).
        icmp: Option<akio_core::IcmpHandler>,
        /// The socket's accept filter (ADR-178), swapped through its `UdpBinding`.
        filter: Arc<akio_core::FilterCell>,
    },
    /// UDP only: closes the socket bound under `id` and its connections.
    Unbind(u64),
    /// UDP only: the socket bound under `id` takes no new peers; its peers get `on_shutdown`
    /// now, and the socket closes once they are gone or at `drain` from now (ADR-155).
    DrainBind {
        id: u64,
        drain: Duration,
    },
    /// UDP only: a peer of the server socket opened from this side.
    OpenPeer {
        peer: SocketAddr,
        acceptor: Arc<dyn DynAcceptor>,
        on_error: Box<dyn FnOnce(io::Error) + Send>,
    },
    /// Accept-time balancing (ADR-105): a connection another loop of the group accepted, to be
    /// served here. Counted in this loop's `LoopStats::load` until it arrives.
    Adopt {
        stream: TcpStream,
        peer: SocketAddr,
        acceptor: Arc<dyn DynAcceptor>,
        /// The listener it came from (ADR-130).
        lid: usize,
    },
    Dial {
        stream: TcpStream,
        addr: SocketAddr,
        acceptor: Arc<dyn DynAcceptor>,
        on_error: Box<dyn FnOnce(io::Error) + Send>,
        /// A Unix-domain socket (ADR-120): its addresses are `UNIX_ADDR`.
        unix: bool,
        /// The dial's own connect timeout (`DialOptions`, ADR-154); `None`: the engine's.
        timeout: Option<Duration>,
    },
    /// A listener joins the group (ADR-130): what accepting on its sockets needs. Its sockets
    /// follow as `AddListener`.
    Listen {
        lid: usize,
        ear: Arc<Ear>,
    },
    /// Accept on listening socket `.0` from now on (a new listener's, one passed on by thread
    /// resizing, ADR-028, or given back to a loop the group grew again).
    AddListener(Sock, TcpListener),
    /// Thread resizing: if this loop holds socket `sock`, hand it back to its home loop
    /// through the roster (active loop `sock.idx % active`, the loop the group just grew).
    /// Not to a loop named when this was posted: that one may have retired and exited since
    /// (the group shrank again), and a socket posted to an exited loop was dropped, resetting
    /// the connections queued on it.
    GiveListener {
        sock: Sock,
    },
    /// Thread resizing: stop taking new connections, hand the listening sockets to the active
    /// loops (those of `SO_REUSEPORT` listeners; the others are clones of one socket the other
    /// loops hold too and are just closed), exit once the connections are gone.
    Retire,
    /// Thread resizing: a retiring loop becomes active again.
    Revive,
    /// A listener was removed (ADR-099): listener `lid`, or with `None` every listener of the
    /// group. Close its listening sockets for good; with `drain`, shut its connections down
    /// now and close the rest after it; with `exit` (`lid == None` only), end the thread once
    /// no connection is left.
    StopListening {
        lid: Option<usize>,
        drain: Option<Duration>,
        exit: bool,
        /// Dropped once the loop's listening sockets are closed (`Group::await_unlisted`).
        done: Option<akio_core::CountdownToken>,
    },
}

/// A listening socket of a group: socket `idx` of listener `lid` (ADR-130). With
/// `SO_REUSEPORT` (Linux) a listener has one socket per loop index and `idx` is it; its clones
/// elsewhere all have `idx` 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sock {
    pub(crate) lid: usize,
    pub(crate) idx: usize,
}

impl Sock {
    /// Its poll token.
    fn token(self) -> u64 {
        LISTEN_BIT | ((self.lid as u64) << 32) | (self.idx as u64 & 0xffff_ffff)
    }

    fn of_token(t: u64) -> Sock {
        let t = t & !LISTEN_BIT;
        Sock {
            lid: (t >> 32) as usize,
            idx: (t & 0xffff_ffff) as usize,
        }
    }
}

/// One listener of a group (ADR-130): what a loop needs to accept on its sockets.
pub(crate) struct Ear {
    pub(crate) acceptor: Arc<dyn DynAcceptor>,
    pub(crate) filter: Arc<akio_core::FilterCell>,
    /// A Unix-domain listener (ADR-121): its connections are accepted without an address and
    /// get `UNIX_ADDR` for both.
    pub(crate) unix: bool,
    /// One `SO_REUSEPORT` socket per loop index (Linux): each has a home loop and is handed on
    /// when its loop retires. Otherwise the loops hold clones of one socket, and a retiring
    /// loop just closes its own.
    pub(crate) reuseport: bool,
    /// Its address (`ConnInfo::owner.listener` of its connections).
    pub(crate) addr: SocketAddr,
    /// Its sockets have `TCP_NODELAY`, which the connections they accept inherit (ADR-219).
    pub(crate) nodelay: bool,
    /// Removed by `Group::remove_listener` / `stop_listening`: set synchronously, before the
    /// `StopListening` command is posted, so a socket handed to a loop afterwards (or an
    /// `AddListener` still queued for a loop that is not running) is closed instead of accepted.
    pub(crate) removed: AtomicBool,
}

/// No listener: a dialed connection's `LoopConn::lid`.
const NO_LISTENER: usize = usize::MAX;

/// A loop's view of one listener of its group.
struct LoopEar {
    ear: Arc<Ear>,
    filter: akio_core::FilterView,
    /// Removed (`Cmd::StopListening`): sockets handed here later are closed.
    unlisted: bool,
    /// The drain deadline of its removal: its connections still open then are closed.
    kill: Option<Instant>,
}

impl LoopEar {
    fn new(ear: Arc<Ear>) -> LoopEar {
        LoopEar {
            filter: akio_core::FilterView::new(ear.filter.clone()),
            ear,
            unlisted: false,
            kill: None,
        }
    }
}

/// `LoopShared::state`: taking new connections.
const ACTIVE: u8 = 0;
/// Retired by a smaller thread count; exits once its connections are gone.
const RETIRING: u8 = 1;
/// Exited (or committed to exit) after retiring; a larger thread count starts a new loop.
const EXITED: u8 = 2;

/// The active loops of a group (ADR-028): where dials and handed-over listening sockets go.
/// Written only by `set_threads` (under the group's lock); read on the control path (dials,
/// listener handover), never per event.
pub(crate) struct Roster {
    active: RwLock<Vec<Arc<LoopShared>>>,
    rr: AtomicUsize,
    /// Accept-time balancing (ADR-105, `Group::set_balance`).
    balance: AtomicBool,
}

impl Roster {
    pub(crate) fn new() -> Roster {
        Roster {
            active: RwLock::new(Vec::new()),
            rr: AtomicUsize::new(0),
            balance: AtomicBool::new(false),
        }
    }

    pub(crate) fn set_balance(&self, on: bool) {
        self.balance.store(on, Ordering::Relaxed);
    }

    /// Accept-time balancing (ADR-105): the active loop a connection just accepted by `me`
    /// should go to instead, if `me` holds more than its share (`akio_core::balance`). The
    /// target's load already counts the connection when this returns.
    fn hand_off(&self, me: &LoopShared, cmd: Cmd) -> Result<(), Cmd> {
        if !self.balance.load(Ordering::Relaxed) {
            return Err(cmd);
        }
        let g = self.active.read().unwrap_or_else(|p| p.into_inner());
        let Some(t) = akio_core::balance::pick(&me.stats, &g, |l| &l.stats) else {
            return Err(cmd);
        };
        t.stats.handoff_begin();
        // Posted under the read lock, as `post_next` does: a loop that `set_threads` retires
        // right after gets the connection before its `Retire` and passes it on. Posted after
        // the lock was let go, it could reach a loop that had retired and exited meanwhile,
        // and be dropped there (a reset connection).
        t.post(cmd);
        Ok(())
    }

    /// Passes on a handed-over connection that reached a loop which is leaving: to the next
    /// active loop, or closes it when there is none.
    fn hand_on(&self, cmd: Cmd) {
        let g = self.active.read().unwrap_or_else(|p| p.into_inner());
        if g.is_empty() {
            return;
        }
        let t = &g[self.rr.fetch_add(1, Ordering::Relaxed) % g.len()];
        t.stats.handoff_begin();
        t.post(cmd);
    }

    pub(crate) fn set(&self, v: Vec<Arc<LoopShared>>) {
        *self.active.write().unwrap_or_else(|p| p.into_inner()) = v;
    }

    /// Posts `cmd` to the next active loop in turn. The read lock is held while posting, so a
    /// loop that `set_threads` retires right after receives the command before its `Retire`.
    /// `Err(cmd)` when no loop is active.
    pub(crate) fn post_next(&self, cmd: Cmd) -> Result<(), Cmd> {
        let g = self.active.read().unwrap_or_else(|p| p.into_inner());
        if g.is_empty() {
            return Err(cmd);
        }
        let i = self.rr.fetch_add(1, Ordering::Relaxed) % g.len();
        g[i].post(cmd);
        Ok(())
    }

    /// Where `SO_REUSEPORT` socket `sock` belongs (its home is active loop `idx % active`), if
    /// that is not `me`: then it is posted there and `None` returned. A socket that went to the
    /// wrong loop while the group was being resized (handed on by a retiring loop after the
    /// group had grown again, say) thus ends up at home. Clones of one socket have no home.
    fn route(
        &self,
        sock: Sock,
        l: TcpListener,
        me: &LoopShared,
        reuseport: bool,
    ) -> Option<TcpListener> {
        if !reuseport {
            return Some(l);
        }
        let g = self.active.read().unwrap_or_else(|p| p.into_inner());
        match g.get(sock.idx % g.len().max(1)) {
            Some(home) if home.uid != me.uid => {
                home.post(Cmd::AddListener(sock, l));
                None
            }
            _ => Some(l),
        }
    }

    /// Hands listening socket `sock` to an active loop (spread by index).
    fn forward_listener(&self, sock: Sock, l: TcpListener) {
        let g = self.active.read().unwrap_or_else(|p| p.into_inner());
        if !g.is_empty() {
            g[sock.idx % g.len()].post(Cmd::AddListener(sock, l));
        }
        // No active loop: the group is gone or shutting down, and the socket closes.
    }
}

/// The part of a loop other threads can reach: its command queue and waker.
pub(crate) struct LoopShared {
    uid: usize,
    /// `ACTIVE`, `RETIRING` or `EXITED` (thread resizing).
    state: AtomicU8,
    waker: Waker,
    cmds: Mutex<Vec<Cmd>>,
    /// Lock-free emptiness hint set under `cmds` on push and cleared under `cmds` on drain.
    has_cmds: AtomicBool,
    wake_pending: AtomicBool,
    /// The loop posted to itself since its last drain (written and read on the loop's thread
    /// only): it drains again before it blocks.
    self_posted: AtomicBool,
    pool: Arc<Pool>,
    pub(crate) stats: Arc<LoopStats>,
}

impl LoopShared {
    /// A loop's shared half, registered with `cfg`'s telemetry hub.
    pub(crate) fn new(
        poller: &Poller,
        pool: Arc<Pool>,
        cfg: &Config,
        meta: akio_core::LoopMeta,
    ) -> io::Result<Arc<LoopShared>> {
        Self::with_stats(poller, pool, cfg, Arc::new(LoopStats::new(meta)))
    }

    /// As `new`, reusing the counters of a loop that exited (a group growing again).
    pub(crate) fn with_stats(
        poller: &Poller,
        pool: Arc<Pool>,
        cfg: &Config,
        stats: Arc<LoopStats>,
    ) -> io::Result<Arc<LoopShared>> {
        let sh = Arc::new(LoopShared {
            uid: NEXT_LOOP_UID.fetch_add(1, Ordering::Relaxed),
            state: AtomicU8::new(ACTIVE),
            waker: Waker::new(poller, WAKER)?,
            cmds: Mutex::new(Vec::new()),
            has_cmds: AtomicBool::new(false),
            wake_pending: AtomicBool::new(false),
            self_posted: AtomicBool::new(false),
            pool,
            stats,
        });
        let weak = Arc::downgrade(&sh);
        cfg.telemetry.register_loop(
            sh.stats.clone(),
            Box::new(move |c| {
                if let Some(sh) = weak.upgrade() {
                    sh.post(Cmd::Core(c));
                }
            }),
        );
        Ok(sh)
    }

    pub(crate) fn post(&self, cmd: Cmd) {
        {
            let mut q = self.cmds.lock().unwrap_or_else(|p| p.into_inner());
            q.push(cmd);
            self.has_cmds.store(true, Ordering::SeqCst);
        }
        if CURRENT_LOOP.with(Cell::get) == self.uid {
            // From the loop's own thread no wakeup is needed, but the post may come after the
            // loop's drain (a callback run from its timers posting for another connection):
            // the loop drains again before it blocks, or the command would wait for whatever
            // wakes it next, on an idle loop never.
            self.self_posted.store(true, Ordering::Relaxed);
        } else if !self.wake_pending.swap(true, Ordering::SeqCst) {
            self.waker.wake();
        }
    }

    /// Posts `cmd` only while the loop's thread is running, checked under the command lock: a
    /// thread that exits takes (and drops) what is queued, and a command posted after that
    /// would sit in the queue forever (with any countdown token in it). If the loop is not
    /// running the command, including a token it holds, is dropped here.
    pub(crate) fn post_if_running(&self, cmd: Cmd) {
        let mut q = self.cmds.lock().unwrap_or_else(|p| p.into_inner());
        if !self.stats.running() {
            return;
        }
        q.push(cmd);
        self.has_cmds.store(true, Ordering::SeqCst);
        drop(q);
        if CURRENT_LOOP.with(Cell::get) == self.uid {
            self.self_posted.store(true, Ordering::Relaxed);
        } else if !self.wake_pending.swap(true, Ordering::SeqCst) {
            self.waker.wake();
        }
    }

    /// Drops queued `AddListener` commands for listener `lid` (or all of them) of a loop whose
    /// thread is not running: their sockets close now instead of when a later start would
    /// process the commands (and accept queued connections first).
    pub(crate) fn drop_unstarted_listeners(&self, lid: Option<usize>) {
        self.cmds.lock().unwrap_or_else(|p| p.into_inner()).retain(
            |cmd| !matches!(cmd, Cmd::AddListener(sock, _) if lid.is_none_or(|l| sock.lid == l)),
        );
    }

    pub(crate) fn waker(&self) -> &Waker {
        &self.waker
    }

    /// Group side: the loop is being retired (its `Retire` command follows).
    pub(crate) fn mark_retiring(&self) {
        self.state.store(RETIRING, Ordering::Release);
    }

    /// Group side: makes a retiring loop active again; false if it already exited (or
    /// committed to), in which case a new loop takes its place.
    pub(crate) fn try_revive(&self) -> bool {
        self.state
            .compare_exchange(RETIRING, ACTIVE, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Loop side: commits a retiring loop to exiting; false if the group revived it meanwhile.
    fn try_exit(&self) -> bool {
        self.state
            .compare_exchange(RETIRING, EXITED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub(crate) fn take(&self) -> Vec<Cmd> {
        self.wake_pending.store(false, Ordering::SeqCst);
        self.self_posted.store(false, Ordering::Relaxed);
        let mut q = self.cmds.lock().unwrap_or_else(|p| p.into_inner());
        self.has_cmds.store(false, Ordering::Relaxed);
        std::mem::take(&mut *q)
    }

    /// Swaps the queued commands into `batch` (which must be empty), leaving `batch`'s
    /// allocation behind for the next posts: the loop and its posters trade two vectors back
    /// and forth instead of allocating one after every drain.
    pub(crate) fn take_into(&self, batch: &mut Vec<Cmd>) {
        debug_assert!(batch.is_empty());
        if !self.has_cmds.load(Ordering::Acquire) {
            if !self.wake_pending.load(Ordering::Acquire) {
                return;
            }
            // A waker can fire after the command that triggered it was already drained; clear
            // `wake_pending` before re-checking `has_cmds` (SeqCst pair with `post`'s
            // `has_cmds.store` -> `wake_pending.swap`) so future posters still wake the loop.
            self.wake_pending.store(false, Ordering::SeqCst);
            if !self.has_cmds.load(Ordering::SeqCst) {
                return;
            }
        }
        self.wake_pending.store(false, Ordering::SeqCst);
        self.self_posted.store(false, Ordering::Relaxed);
        let mut q = self.cmds.lock().unwrap_or_else(|p| p.into_inner());
        self.has_cmds.store(false, Ordering::Relaxed);
        std::mem::swap(&mut *q, batch);
    }

    /// Loop side: commands are queued since the last drain (either self-posted or from peers).
    pub(crate) fn has_cmds(&self) -> bool {
        self.has_cmds.load(Ordering::Acquire) || self.self_posted.load(Ordering::Relaxed)
    }
}

/// Command batches above this capacity are not kept for reuse after a burst.
pub(crate) const MAX_SPARE_CMDS: usize = 1024;

impl LoopLink for LoopShared {
    fn wake_conn(&self, id: u64) {
        self.post(Cmd::Wake(id));
    }
    fn close_conn(&self, id: u64, err: Option<io::Error>) {
        self.post(Cmd::Close(id, err));
    }
    fn post_task(&self, id: u64, task: Task) {
        self.post(Cmd::Task(id, task));
    }
    fn pool(&self) -> Option<&Pool> {
        Some(&self.pool)
    }
    fn stats(&self) -> Option<Arc<LoopStats>> {
        Some(self.stats.clone())
    }
    fn retime_conn(&self, id: u64) -> bool {
        self.post(Cmd::Retime(id));
        true
    }
}

/// Backend name for metrics labels.
pub(crate) const BACKEND: &str = if cfg!(target_os = "linux") {
    "epoll"
} else {
    "kqueue"
};

/// A queued-bytes count as `LoopConn::q_hint` keeps it: 4 bytes (`u32::MAX` = none), a count
/// past `u32::MAX - 1` saturating (it is only compared with the write watermarks) (ADR-233).
#[derive(Clone, Copy)]
struct QHint(u32);

impl QHint {
    const NONE: QHint = QHint(u32::MAX);

    fn some(q: usize) -> QHint {
        QHint(u32::try_from(q).unwrap_or(u32::MAX - 1).min(u32::MAX - 1))
    }

    fn take(&mut self) -> Option<usize> {
        let v = self.0;
        self.0 = u32::MAX;
        (v != u32::MAX).then_some(v as usize)
    }
}

/// `LoopConn::lid` sentinel for a dialed connection (`NO_LISTENER`).
const LID_NONE: u16 = u16::MAX;
/// `LoopConn::lid` sentinel when a listener index exceeds `u16::MAX - 2` (stored in `Loop::overflow_lids`).
const LID_OVERFLOW: u16 = u16::MAX - 1;

const F_REG_READ: u16 = 1 << 0;
const F_REG_WRITE: u16 = 1 << 1;
/// Reads paused by backpressure (queue above the high watermark).
const F_BP: u16 = 1 << 2;
/// Peer sent EOF; we are only draining output.
const F_EOF: u16 = 1 << 3;
/// Taken off the poller after a hang-up while it was not reading (`on_event`): until it
/// reads or writes again, when `refresh` adds it back.
const F_PARKED: u16 = 1 << 4;
/// Has a per-connection `IdleRule` in `Loop::own_idle` (ADR-155).
const F_OWN_IDLE: u16 = 1 << 5;
/// Has a pending write-timeout check in `Loop::write_timers`.
const F_WRITE_TIMER: u16 = 1 << 6;
/// Has a pending handshake deadline in `Loop::hs_timers`.
const F_HS_TIMER: u16 = 1 << 7;
/// Acceptor is stored in `Loop::extra_acceptors` (dialed or unregistered listener).
const F_EXTRA_ACCEPTOR: u16 = 1 << 8;

struct LoopConn {
    inner: Arc<ConnInner>,
    handler: Box<dyn DynHandler>,
    /// Wheel tick of the last inbound data (idle timeout).
    last_active: u64,
    idle_timer: Option<TimerId>,
    /// Wheel tick when it opened, and bytes read (connection table).
    opened: u64,
    bytes_in: u64,
    /// Bytes queued as the last `uncork_flush` / `flush_queue` reported them, for the next
    /// `refresh` (saves it a lock); taken by it.
    q_hint: QHint,
    /// Listener index (`0..LID_OVERFLOW`), `LID_OVERFLOW`, or `LID_NONE` when dialed.
    lid: u16,
    /// Bitflags (`F_*`).
    flags: u16,
}

impl LoopConn {
    #[inline]
    fn has(&self, bit: u16) -> bool {
        self.flags & bit != 0
    }

    #[inline]
    fn set(&mut self, bit: u16, on: bool) {
        if on {
            self.flags |= bit;
        } else {
            self.flags &= !bit;
        }
    }
}

enum Slot {
    Conn(LoopConn),
    Connecting {
        stream: TcpStream,
        acceptor: Arc<dyn DynAcceptor>,
        on_error: Option<Box<dyn FnOnce(io::Error) + Send>>,
        unix: bool,
    },
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(
    size_of::<LoopConn>() == 64 && size_of::<Slot>() == 64,
    "epoll LoopConn and Slot must fit in one 64-byte cache line"
);

pub(crate) struct Loop {
    poller: Poller,
    shared: Arc<LoopShared>,
    /// Listening sockets this loop accepts on (usually one per listener of the group; a loop
    /// also takes over those of retired loops until the group grows again).
    listeners: Vec<(Sock, TcpListener)>,
    /// The listeners of the group, by `lid` (ADR-130; none in a client-only group).
    ears: Vec<Option<LoopEar>>,
    /// The group's active loops (thread resizing).
    roster: Arc<Roster>,
    /// The backlog the listening sockets were last `listen`ed with.
    backlog: i32,
    slots: akio_core::IdMap<Slot>,
    /// Cold per-connection state kept out of `LoopConn` so each slot stays 64 B (ADR-233):
    /// each map is touched only when its presence bit in `LoopConn::flags` is set.
    own_idle: akio_core::IdMap<IdleRule>,
    write_timers: akio_core::IdMap<(TimerId, u64)>,
    hs_timers: akio_core::IdMap<TimerId>,
    extra_acceptors: akio_core::IdMap<Arc<dyn DynAcceptor>>,
    overflow_lids: akio_core::IdMap<usize>,
    /// The loop's read buffer, empty until its first read (as ADR-210 does it
    /// for work-stealing workers): a loop that never reads (a client-only group's spare, a loop
    /// of a group that got no connections) holds none.
    scratch: Vec<u8>,
    /// The live `read_buffer` size the buffer is allocated with.
    read_buffer: usize,
    cfg: Arc<Config>,
    draining: Option<Instant>,
    /// Retired by a smaller thread count: no new connections; exits once its own are closed.
    retiring: bool,
    /// While retiring: when the connections still open are shut down gracefully
    /// (`Config::retire_timeout`), and, once they were, when the rest is closed.
    retire_at: Option<Instant>,
    retire_kill: Option<Instant>,
    /// The listening sockets are out of the poller until then, after a failed `accept`.
    accept_paused_until: Option<Instant>,
    /// Every listener of the group was removed (`Cmd::StopListening` with no `lid`): with
    /// `unlisted_exit` the thread ends once no connection is left, and at `unlisted_kill` (the
    /// drain deadline) the connections still open are closed and the dials aborted. (One
    /// listener's removal has its deadline in its `LoopEar`.)
    unlisted_exit: bool,
    unlisted_kill: Option<Instant>,
    /// Idle-timeout timers (connection ids); empty unless `Config::idle_timeout` is set.
    wheel: Wheel<u64>,
    epoch: Instant,
    /// When the current batch of events started, or the last timed callback ended: the start of
    /// the next callback and the "now" of idle accounting, so a request costs one clock read
    /// instead of three. (A timed `on_data` therefore includes the `read` just before it.)
    clock: Instant,
    /// The command vector traded with `shared` (see `LoopShared::take_into`).
    spare_cmds: Vec<Cmd>,
}

/// Marks a wheel entry as a write-timeout check (connection ids never reach bit 63).
const WRITE_TIMER: u64 = 1 << 63;
/// Timer ids with this bit set are connect deadlines of pending dials (`Config::connect_timeout`).
const CONNECT_TIMER: u64 = 1 << 62;
/// Timer ids with this bit set are handshake deadlines (`Transport::handshake_timeout`).
const HANDSHAKE_TIMER: u64 = 1 << 61;
/// Within one poll batch, due loop timers are checked after every this many events (ADR-216).
const TIMER_CHECK_EVENTS: usize = 64;

fn panic_error() -> Error {
    Error::Io(io::Error::other("handler panicked"))
}

/// Calls a dial's `on_error` without letting its panic unwind the I/O loop thread.
fn call_on_error(f: Box<dyn FnOnce(io::Error) + Send>, e: io::Error) {
    if catch_unwind(AssertUnwindSafe(move || f(e))).is_err() {
        log_or_stderr(
            akio_log::Level::Error,
            format_args!("a dial on_error callback panicked; the loop goes on"),
        );
    }
}

impl Loop {
    pub(crate) fn new(
        poller: Poller,
        shared: Arc<LoopShared>,
        listeners: Vec<(Sock, TcpListener)>,
        ears: Vec<Option<Arc<Ear>>>,
        roster: Arc<Roster>,
        cfg: Arc<Config>,
    ) -> io::Result<Loop> {
        for (sock, l) in &listeners {
            l.set_nonblocking(true)?;
            poller.add(l.as_raw_fd(), sock.token(), true, false)?;
        }
        let live = cfg.telemetry.live();
        Ok(Loop {
            poller,
            shared,
            listeners,
            ears: ears.into_iter().map(|e| e.map(LoopEar::new)).collect(),
            roster,
            backlog: live.backlog(),
            slots: Default::default(),
            own_idle: Default::default(),
            write_timers: Default::default(),
            hs_timers: Default::default(),
            extra_acceptors: Default::default(),
            overflow_lids: Default::default(),
            scratch: Vec::new(),
            read_buffer: live.read_buffer(),
            cfg,
            draining: None,
            retiring: false,
            retire_at: None,
            retire_kill: None,
            accept_paused_until: None,
            unlisted_exit: false,
            unlisted_kill: None,
            wheel: Wheel::new(0),
            epoch: Instant::now(),
            clock: Instant::now(),
            spare_cmds: Vec::new(),
        })
    }

    pub(crate) fn run(&mut self) {
        akio_core::timer::install();
        self.run_inner();
        akio_core::timer::uninstall();
        self.shared.stats.set_running(false);
        self.shared.stats.set_retiring(false);
        // Pending telemetry requests are dropped, which answers them (as "nothing"). A loop
        // that retired passes on what must not be lost (the roster no longer names it, so
        // nothing new should arrive; this covers a command already on its way).
        for cmd in self.shared.take() {
            match cmd {
                Cmd::AddListener(sock, l) => self.roster.forward_listener(sock, l),
                c @ Cmd::Adopt { .. } => {
                    self.shared.stats.handoff_done();
                    self.roster.hand_on(c);
                }
                c @ Cmd::Dial { .. } => {
                    if let Err(Cmd::Dial { on_error, .. }) = self.roster.post_next(c) {
                        call_on_error(
                            on_error,
                            io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "engine shutting down",
                            ),
                        );
                    }
                }
                _ => {}
            }
        }
    }

    fn run_inner(&mut self) {
        CURRENT_LOOP.with(|c| c.set(self.shared.uid));
        let mut events: Vec<Event> = Vec::with_capacity(1024);
        loop {
            // Commands posted to itself after the last drain (by callbacks run from timers,
            // retiring or draining): handled before blocking, since nothing would wake it.
            if self.shared.has_cmds() {
                self.drain_cmds();
            }
            let mut timeout = (self.draining.is_some()
                || self.retire_at.is_some()
                || self.retire_kill.is_some()
                || self.unlisted_kill.is_some()
                || self.ears.iter().flatten().any(|e| e.kill.is_some()))
            .then_some(Duration::from_millis(50));
            if let Some(next) = self.wheel.next_deadline() {
                // Round up: waking a hair late is fine, spinning on a not-yet-due tick is not.
                let wait = Duration::from_millis(next.saturating_sub(self.clock_tick()) + 1);
                timeout = Some(timeout.map_or(wait, |t| t.min(wait)));
            }
            if let Some(t) = self.accept_paused_until {
                let left = t.saturating_duration_since(Instant::now()) + Duration::from_millis(1);
                timeout = Some(timeout.map_or(left, |x| x.min(left)));
            }
            let timeout = akio_core::timer::poll_timeout(timeout);
            events.clear();
            if let Err(e) = self.poller.wait(&mut events, timeout) {
                log_or_stderr(akio_log::Level::Error, format_args!("poller error: {e}"));
                break;
            }
            self.shared.stats.iterations.add_local(1);
            self.shared.stats.events.add_local(events.len() as u64);
            self.clock = Instant::now();
            for (i, ev) in events.iter().enumerate() {
                match ev.token {
                    WAKER => self.shared.waker.drain(),
                    t if t & LISTEN_BIT != 0 => self.accept(Sock::of_token(t)),
                    id => self.on_event(id, *ev),
                }
                // A large batch takes milliseconds: loop timers due meanwhile run within it,
                // every `TIMER_CHECK_EVENTS` events, as a work-stealing worker runs them between
                // jobs (ADR-216). What they send is drained at once, not after the batch.
                if (i + 1) % TIMER_CHECK_EVENTS == 0
                    && i + 1 < events.len()
                    && akio_core::timer::fire_budget(64).0 > 0
                {
                    self.drain_cmds();
                }
            }
            // Loop timers (ADR-103) before the commands: what they send posts wakes here.
            // Budgeted so large synchronized timer waves interleave with non-blocking polls.
            akio_core::timer::fire_budget(64);
            self.drain_cmds();
            self.fire_timers();
            self.resume_accept();
            if self.retiring && self.retire_step() {
                break;
            }
            if self.draining.is_none() && self.unlisting() && self.unlisted_step() {
                break;
            }
            if let Some(deadline) = self.draining {
                if self.slots.is_empty() {
                    break;
                }
                if Instant::now() >= deadline {
                    let ids: Vec<u64> = self.slots.keys().copied().collect();
                    for id in ids {
                        self.finalize(id, None);
                    }
                    break;
                }
            }
        }
    }

    // ---- callbacks ------------------------------------------------------------------------

    /// Accounts a callback (and reports it if it ran longer than the slow-callback threshold).
    fn check_slow(&self, kind: &'static str, id: u64, started: Option<Instant>) {
        self.cfg
            .telemetry
            .callback_done(&self.shared.stats, kind, id, started);
    }

    fn timing(&self) -> Option<Instant> {
        self.cfg.telemetry.timing()
    }

    /// Runs a `spawn_blocking` completion on the connection's handler.
    fn on_task(&mut self, id: u64, task: Task) {
        let t0 = self.timing();
        let mut failed = None;
        {
            let Some(Slot::Conn(lc)) = self.slots.get_mut(&id) else {
                return; // connection closed meanwhile: the completion is dropped
            };
            lc.inner.set_corked(true);
            if catch_unwind(AssertUnwindSafe(|| lc.handler.run_task(task))).is_err() {
                failed = Some(panic_error());
            } else {
                match lc.inner.uncork_flush() {
                    Ok(q) => lc.q_hint = QHint::some(q),
                    Err(e) => failed = Some(Error::Io(e)),
                }
            }
        }
        self.check_slow("spawn_blocking completion", id, t0);
        match failed {
            Some(e) => self.finalize(id, Some(e)),
            None => self.refresh(id),
        }
    }

    // ---- timers ---------------------------------------------------------------------------

    fn tick(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    #[inline]
    fn clock_tick(&self) -> u64 {
        self.clock.saturating_duration_since(self.epoch).as_millis() as u64
    }

    fn arm_idle(&mut self, id: u64, at: u64) -> Option<TimerId> {
        if self.cfg.telemetry.live().idle_ms() == 0 {
            return None;
        }
        if self.wheel.is_empty() {
            // The wheel's clock stops while it is empty; catch it up so the next `advance`
            // does not replay the idle period tick by tick.
            self.wheel.advance(self.tick(), drop);
        }
        Some(self.wheel.schedule(at, id))
    }

    #[inline]
    fn conn_lid(&self, id: u64, lc: &LoopConn) -> usize {
        match lc.lid {
            LID_NONE => NO_LISTENER,
            LID_OVERFLOW => self.overflow_lids.get(&id).copied().unwrap_or(NO_LISTENER),
            l => usize::from(l),
        }
    }

    fn conn_acceptor(&self, id: u64, lc: &LoopConn) -> Option<Arc<dyn DynAcceptor>> {
        if lc.has(F_EXTRA_ACCEPTOR) {
            self.extra_acceptors.get(&id).cloned()
        } else {
            let lid = self.conn_lid(id, lc);
            self.ears
                .get(lid)
                .and_then(Option::as_ref)
                .map(|e| e.ear.acceptor.clone())
        }
    }

    /// Arms the write-timeout check of a connection that has output queued (if the timeout is
    /// set and no check is pending). `now` comes from the cached loop clock.
    fn arm_write(&mut self, id: u64) {
        let Some(wt) = self.cfg.telemetry.live().write_timeout() else {
            return;
        };
        let now = self.clock.saturating_duration_since(self.epoch).as_millis() as u64;
        let Some(Slot::Conn(lc)) = self.slots.get_mut(&id) else {
            return;
        };
        if lc.has(F_WRITE_TIMER) {
            return;
        }
        if self.wheel.is_empty() {
            self.wheel.advance(now, drop);
        }
        let mark = lc.inner.debug_state().0;
        let at = now + (wt.as_millis() as u64).max(1);
        let t = self.wheel.schedule(at, id | WRITE_TIMER);
        self.write_timers.insert(id, (t, mark));
        lc.set(F_WRITE_TIMER, true);
    }

    /// Arms the connect deadline of a pending dial: its own `timeout` (`DialOptions`, ADR-154),
    /// else `connect_timeout` if set. The timer is not cancelled when the dial completes: the
    /// connection then lives under a new id, and a stale deadline finds no pending dial.
    fn arm_connect(&mut self, id: u64, timeout: Option<Duration>) {
        let Some(ct) = timeout.or(self.cfg.connect_timeout) else {
            return;
        };
        let ct = ct.min(akio_core::timer::MAX_DELAY); // a deadline that cannot overflow
        let now = self.tick();
        if self.wheel.is_empty() {
            self.wheel.advance(now, drop);
        }
        let at = now + (ct.as_millis() as u64).max(1);
        self.wheel.schedule(at, id | CONNECT_TIMER);
    }

    /// Arms the handshake deadline of a connection whose transport is negotiating and has a
    /// `handshake_timeout`.
    fn arm_handshake(&mut self, id: u64) {
        let Some(Slot::Conn(lc)) = self.slots.get(&id) else {
            return;
        };
        let Some(d) = lc.inner.handshake_timeout() else {
            return;
        };
        let now = self.tick();
        if self.wheel.is_empty() {
            self.wheel.advance(now, drop);
        }
        let at = now + (d.as_millis() as u64).max(1);
        let t = self.wheel.schedule(at, id | HANDSHAKE_TIMER);
        if let Some(Slot::Conn(lc)) = self.slots.get_mut(&id) {
            self.hs_timers.insert(id, t);
            lc.set(F_HS_TIMER, true);
        }
    }

    /// A handshake deadline is due: close the connection if its transport is still negotiating.
    fn on_handshake_timer(&mut self, id: u64) {
        let Some(Slot::Conn(lc)) = self.slots.get_mut(&id) else {
            return;
        };
        if lc.has(F_HS_TIMER) {
            lc.set(F_HS_TIMER, false);
            self.hs_timers.remove(&id);
        }
        if lc.inner.transport_handshaking() {
            lc.inner.note_transport_error();
            let e = io::Error::new(io::ErrorKind::TimedOut, "handshake timeout");
            self.finalize(id, Some(Error::Io(e)));
        }
    }

    /// A dial's connect deadline is due: abandon it if it is still pending.
    fn on_connect_timer(&mut self, id: u64) {
        if !matches!(self.slots.get(&id), Some(Slot::Connecting { .. })) {
            return;
        }
        let Some(Slot::Connecting {
            stream, on_error, ..
        }) = self.slots.remove(&id)
        else {
            return;
        };
        self.poller.delete(stream.as_raw_fd());
        if let Some(f) = on_error {
            call_on_error(
                f,
                io::Error::new(io::ErrorKind::TimedOut, "connect timeout"),
            );
        }
    }

    /// A write-timeout check is due: close the connection if output is still queued and nothing
    /// was written since the last check, else check again later.
    fn on_write_timer(&mut self, id: u64, now: u64) {
        let wt = self.cfg.telemetry.live().write_timeout();
        let Some(Slot::Conn(lc)) = self.slots.get_mut(&id) else {
            return;
        };
        lc.set(F_WRITE_TIMER, false);
        let mark = self.write_timers.remove(&id).map_or(0, |(_, m)| m);
        // Turned off at run time (`Live::set_write_timeout`): no more checks until it is set
        // again and a write arms one.
        let Some(wt) = wt else {
            return;
        };
        let (sent, pending, ..) = lc.inner.debug_state();
        if pending == 0 {
            return; // drained: the next blocked write arms a new check
        }
        if sent != mark {
            let at = now + (wt.as_millis() as u64).max(1);
            let t = self.wheel.schedule(at, id | WRITE_TIMER);
            self.write_timers.insert(id, (t, sent));
            lc.set(F_WRITE_TIMER, true);
            return;
        }
        self.shared.stats.write_timeouts.add_local(1);
        let e = io::Error::new(io::ErrorKind::TimedOut, "write timeout");
        self.finalize(id, Some(Error::Io(e)));
    }

    fn fire_timers(&mut self) {
        let Some(next) = self.wheel.next_deadline() else {
            return;
        };
        let now = self.clock_tick();
        if now < next {
            return;
        }
        let idle = self.cfg.telemetry.live().idle_ms();
        let mut due = Vec::new();
        self.wheel.advance(now, |id| due.push(id));
        for id in due {
            if id & CONNECT_TIMER != 0 {
                self.on_connect_timer(id & !CONNECT_TIMER);
                continue;
            }
            if id & HANDSHAKE_TIMER != 0 {
                self.on_handshake_timer(id & !HANDSHAKE_TIMER);
                continue;
            }
            if id & WRITE_TIMER != 0 {
                self.on_write_timer(id & !WRITE_TIMER, now);
                continue;
            }
            let Some(Slot::Conn(lc)) = self.slots.get_mut(&id) else {
                continue;
            };
            lc.idle_timer = None;
            let check = if lc.has(F_OWN_IDLE) {
                if let Some(rule) = self.own_idle.get_mut(&id) {
                    rule.check(idle, &mut lc.last_active, now, &lc.inner)
                } else {
                    let mut rule = IdleRule::ENGINE;
                    rule.check(idle, &mut lc.last_active, now, &lc.inner)
                }
            } else {
                let mut rule = IdleRule::ENGINE;
                rule.check(idle, &mut lc.last_active, now, &lc.inner)
            };
            match check {
                // Disabled at runtime (or for this connection): the timer is just dropped.
                IdleCheck::Off => {}
                IdleCheck::Expired => {
                    self.shared.stats.idle_timeouts.add_local(1);
                    let e = io::Error::new(io::ErrorKind::TimedOut, "idle timeout");
                    self.finalize(id, Some(Error::Io(e)));
                }
                // Traffic since this timer was set: sleep until the new expiry.
                IdleCheck::At(at) => lc.idle_timer = Some(self.wheel.schedule(at, id)),
            }
        }
    }

    /// Connection `id` set an idle timeout of its own (ADR-155): re-arms its timer from its
    /// last activity.
    fn retime(&mut self, id: u64) {
        let engine = self.cfg.telemetry.live().idle_ms();
        let now = self.tick();
        let Some(Slot::Conn(lc)) = self.slots.get_mut(&id) else {
            return;
        };
        let rule = IdleRule::of(&lc.inner);
        if rule.is_engine() {
            if lc.has(F_OWN_IDLE) {
                lc.set(F_OWN_IDLE, false);
                self.own_idle.remove(&id);
            }
        } else {
            lc.set(F_OWN_IDLE, true);
            self.own_idle.insert(id, rule);
        }
        if let Some(t) = lc.idle_timer.take() {
            self.wheel.cancel(t);
        }
        if let Some(at) = rule.first_check(engine, lc.last_active, now) {
            if self.wheel.is_empty() {
                self.wheel.advance(now, drop);
            }
            lc.idle_timer = Some(self.wheel.schedule(at, id));
        }
    }

    // ---- commands -------------------------------------------------------------------------

    fn drain_cmds(&mut self) {
        let mut batch = std::mem::take(&mut self.spare_cmds);
        loop {
            self.shared.take_into(&mut batch);
            if batch.is_empty() {
                break;
            }
            // The deepest batch, and one past the line to the pressure watcher.
            self.shared.stats.cmd_batch(batch.len());
            for cmd in batch.drain(..) {
                self.on_cmd(cmd);
            }
        }
        if batch.capacity() <= MAX_SPARE_CMDS {
            self.spare_cmds = batch;
        }
    }

    fn on_cmd(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Wake(id) => self.on_wake(id),
            Cmd::Retime(id) => self.retime(id),
            Cmd::Close(id, err) => self.finalize(id, err.map(Error::Io)),
            Cmd::Task(id, task) => self.on_task(id, task),
            Cmd::Shutdown => self.begin_shutdown(),
            Cmd::Core(c) => self.on_core(c),
            // Only UDP loops are sent these.
            Cmd::DialUdp { .. } | Cmd::BindUdp { .. } | Cmd::Unbind(_) | Cmd::DrainBind { .. } => {}
            Cmd::OpenPeer { on_error, .. } => call_on_error(
                on_error,
                io::Error::new(io::ErrorKind::Unsupported, "not a UDP listener"),
            ),
            Cmd::Adopt {
                stream,
                peer,
                acceptor,
                lid,
            } => {
                self.shared.stats.handoff_done();
                if self.draining.is_some() {
                    // Handed over while the engine began shutting down: close it.
                } else if self.retiring {
                    self.roster.hand_on(Cmd::Adopt {
                        stream,
                        peer,
                        acceptor,
                        lid,
                    });
                } else {
                    // Accepted as on its first loop (ADR-219).
                    let ready = self
                        .ears
                        .get(lid)
                        .and_then(Option::as_ref)
                        .is_some_and(|e| e.ear.nodelay);
                    self.open(stream, peer, acceptor, false, None, lid, ready);
                }
            }
            Cmd::Dial {
                stream,
                addr,
                acceptor,
                on_error,
                unix,
                timeout,
            } => self.begin_dial(stream, addr, acceptor, on_error, unix, timeout),
            Cmd::Listen { lid, ear } => {
                if self.ears.len() <= lid {
                    self.ears.resize_with(lid + 1, || None);
                }
                self.ears[lid] = Some(LoopEar::new(ear));
            }
            Cmd::AddListener(sock, l) => self.add_listener(sock, l),
            Cmd::GiveListener { sock } => {
                if let Some(pos) = self.listeners.iter().position(|(s, _)| *s == sock) {
                    let (_, l) = self.listeners.swap_remove(pos);
                    self.poller.delete(l.as_raw_fd());
                    self.roster.forward_listener(sock, l);
                }
            }
            Cmd::Retire => self.retire(),
            Cmd::Revive => {
                self.retiring = false;
                self.retire_at = None;
                self.retire_kill = None;
                self.shared.stats.set_retiring(false);
            }
            Cmd::StopListening {
                lid,
                drain,
                exit,
                done,
            } => {
                self.stop_listening(lid, drain, exit);
                drop(done);
            }
        }
    }

    // ---- removing a listener (ADR-099, ADR-130) -----------------------------------------------

    /// Listener `lid` (with `None`, every listener of the group) was removed: its listening
    /// sockets close now; the connections stay (see `Cmd::StopListening`).
    fn stop_listening(&mut self, lid: Option<usize>, drain: Option<Duration>, exit: bool) {
        if self.draining.is_some() {
            return; // the engine is shutting down anyway
        }
        let of = |s: &Sock| lid.is_none_or(|l| s.lid == l);
        let (gone, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.listeners)
            .into_iter()
            .partition(|(s, _)| of(s));
        self.listeners = keep;
        for (_, l) in gone {
            self.poller.delete(l.as_raw_fd()); // and dropping it closes it
        }
        let at = drain.map(|d| Instant::now() + d);
        for (i, e) in self.ears.iter_mut().enumerate() {
            if let Some(e) = e.as_mut().filter(|_| lid.is_none_or(|l| l == i)) {
                e.unlisted = true;
                if let (Some(at), Some(_)) = (at, lid) {
                    e.kill = Some(e.kill.map_or(at, |t| t.min(at)));
                }
            }
        }
        if lid.is_none() {
            self.unlisted_exit |= exit;
            self.accept_paused_until = None;
            if let Some(at) = at {
                self.unlisted_kill = Some(self.unlisted_kill.map_or(at, |t| t.min(at)));
            }
        }
        if drain.is_some() {
            self.notify_shutdown(lid);
        }
    }

    /// Whether a removal is still at work here: a drain deadline to apply, or the thread to end
    /// once its connections are gone.
    fn unlisting(&self) -> bool {
        self.unlisted_exit
            || self.unlisted_kill.is_some()
            || self.ears.iter().flatten().any(|e| e.kill.is_some())
    }

    /// Once per iteration while a removal is at work: closes what is left at a drain deadline,
    /// and ends the thread (true) once no connection is left, if it may.
    fn unlisted_step(&mut self) -> bool {
        let now = Instant::now();
        if self.unlisted_kill.is_some_and(|t| now >= t) {
            self.unlisted_kill = None;
            let ids: Vec<u64> = self.slots.keys().copied().collect();
            for id in ids {
                match self.slots.get(&id) {
                    Some(Slot::Conn(_)) => self.finalize(id, None),
                    _ => self.abort_dial(id, "listener shut down"),
                }
            }
        }
        let due: Vec<usize> = self
            .ears
            .iter_mut()
            .enumerate()
            .filter_map(|(i, e)| {
                let e = e.as_mut()?;
                e.kill.is_some_and(|t| now >= t).then(|| {
                    e.kill = None;
                    i
                })
            })
            .collect();
        for lid in due {
            let ids: Vec<u64> = self
                .slots
                .iter()
                .filter_map(|(id, s)| {
                    matches!(s, Slot::Conn(lc) if self.conn_lid(*id, lc) == lid).then_some(*id)
                })
                .collect();
            for id in ids {
                self.finalize(id, None);
            }
        }
        self.unlisted_exit && self.slots.is_empty()
    }

    // ---- thread resizing (ADR-028) ----------------------------------------------------------

    /// Starts accepting on socket `sock` (a new listener's, passed on by a retiring loop, or
    /// given back to a loop the group grew again), or passes it on if this loop is retiring
    /// itself.
    fn add_listener(&mut self, sock: Sock, l: TcpListener) {
        let reuseport = match self.ears.get(sock.lid).and_then(Option::as_ref) {
            Some(e)
                if !e.unlisted
                    && !e.ear.removed.load(Ordering::Acquire)
                    && self.draining.is_none() =>
            {
                e.ear.reuseport
            }
            _ => return, // shutting down, removed, or unknown: the socket closes
        };
        if self.retiring {
            if reuseport {
                self.roster.forward_listener(sock, l);
            }
            return;
        }
        let Some(l) = self.roster.route(sock, l, &self.shared, reuseport) else {
            return;
        };
        if l.set_nonblocking(true).is_err() {
            return;
        }
        if self.accept_paused_until.is_none() {
            if let Err(e) = self.poller.add(l.as_raw_fd(), sock.token(), true, false) {
                log_or_stderr(
                    akio_log::Level::Warn,
                    format_args!("adding a listening socket: {e}; passing it on"),
                );
                if reuseport {
                    self.roster.forward_listener(sock, l);
                }
                return;
            }
        }
        let backlog = self.cfg.telemetry.live().backlog();
        if backlog != self.backlog {
            let _ = akio_sys::set_backlog(&l, backlog);
        }
        self.listeners.push((sock, l));
        // Connections may have queued while the socket was on its way.
        self.accept(sock);
    }

    /// This loop leaves the group's active set: the `SO_REUSEPORT` listening sockets go to the
    /// active loops (they keep listening throughout, so queued connections wait instead of
    /// being reset), clones of a shared socket close; its connections stay here until they
    /// close.
    fn retire(&mut self) {
        if self.draining.is_some() {
            return;
        }
        self.retiring = true;
        self.shared.stats.set_retiring(true);
        let now = Instant::now();
        self.retire_at = self.cfg.telemetry.live().retire_timeout().map(|d| now + d);
        self.retire_kill = None;
        for (sock, l) in std::mem::take(&mut self.listeners) {
            self.poller.delete(l.as_raw_fd());
            let reuseport = self
                .ears
                .get(sock.lid)
                .and_then(Option::as_ref)
                .is_some_and(|e| e.ear.reuseport);
            if reuseport {
                self.roster.forward_listener(sock, l);
            }
        }
    }

    /// Once per iteration while retiring: applies `retire_timeout`, and exits (true) when no
    /// connection is left and the group did not revive the loop meanwhile.
    fn retire_step(&mut self) -> bool {
        let now = Instant::now();
        if self.retire_at.is_some_and(|t| now >= t) {
            self.retire_at = None;
            self.retire_kill = Some(now + self.cfg.telemetry.live().shutdown_timeout());
            self.notify_shutdown(None);
        }
        if self.retire_kill.is_some_and(|t| now >= t) {
            self.retire_kill = None;
            let ids: Vec<u64> = self.slots.keys().copied().collect();
            for id in ids {
                match self.slots.get(&id) {
                    Some(Slot::Conn(_)) => self.finalize(id, None),
                    _ => self.abort_dial(id, "I/O thread retired"),
                }
            }
        }
        self.slots.is_empty() && self.shared.try_exit()
    }

    /// Removes a pending dial and reports `why` to its caller.
    fn abort_dial(&mut self, id: u64, why: &str) {
        if let Some(Slot::Connecting {
            stream, on_error, ..
        }) = self.slots.remove(&id)
        {
            self.poller.delete(stream.as_raw_fd());
            if let Some(f) = on_error {
                call_on_error(
                    f,
                    io::Error::new(io::ErrorKind::ConnectionAborted, why.to_owned()),
                );
            }
        }
    }

    fn on_core(&mut self, c: LoopCmd) {
        match c {
            LoopCmd::Inspect(reply) => {
                let now = self.tick();
                let infos = self
                    .slots
                    .iter()
                    .filter_map(|(id, s)| match s {
                        Slot::Conn(lc) => Some(self.info(*id, lc, now)),
                        Slot::Connecting { .. } => None,
                    })
                    .collect();
                if catch_unwind(AssertUnwindSafe(move || reply(infos))).is_err() {
                    log_or_stderr(
                        akio_log::Level::Error,
                        format_args!("a telemetry reply callback panicked; the loop goes on"),
                    );
                }
            }
            LoopCmd::Reload => self.on_reload(),
        }
    }

    fn info(&self, id: u64, lc: &LoopConn, now: u64) -> ConnInfo {
        let mut ci = ConnInfo::new(id, &lc.inner, self.shared.stats.meta().clone());
        // A shared group's threads serve several listeners (ADR-130): name the connection's.
        if let Some(e) = self
            .ears
            .get(self.conn_lid(id, lc))
            .and_then(Option::as_ref)
        {
            ci.owner.listener = Some(e.ear.addr);
        }
        ci.age = Duration::from_millis(now.saturating_sub(lc.opened));
        ci.idle = Duration::from_millis(now.saturating_sub(lc.last_active));
        ci.bytes_in = lc.bytes_in;
        ci.backpressure = lc.has(F_BP);
        ci
    }

    /// Live settings changed: re-arm idle timers for the new timeout and re-evaluate
    /// backpressure against the new watermark.
    fn on_reload(&mut self) {
        let live = self.cfg.telemetry.live();
        // Between two batches of events no `on_data` borrows the buffer: open connections read
        // into the new one from their next read on.
        let rb = live.read_buffer();
        self.read_buffer = rb;
        if !self.scratch.is_empty() && rb != self.scratch.len() {
            self.scratch = vec![0; rb];
        }
        let backlog = live.backlog();
        if backlog != self.backlog {
            self.backlog = backlog;
            for (_, l) in &self.listeners {
                if let Err(e) = akio_sys::set_backlog(l, backlog) {
                    log_or_stderr(
                        akio_log::Level::Warn,
                        format_args!("listen({backlog}) on a live socket: {e}"),
                    );
                }
            }
        }
        let idle = live.idle_ms();
        let ids: Vec<u64> = self.slots.keys().copied().collect();
        let now = self.tick();
        if self.wheel.is_empty() {
            self.wheel.advance(now, drop);
        }
        for &id in &ids {
            if let Some(Slot::Conn(lc)) = self.slots.get_mut(&id) {
                if let Some(t) = lc.idle_timer.take() {
                    self.wheel.cancel(t);
                }
                let rule = if lc.has(F_OWN_IDLE) {
                    self.own_idle.get(&id).copied().unwrap_or(IdleRule::ENGINE)
                } else {
                    IdleRule::ENGINE
                };
                if let Some(at) = rule.first_check(idle, lc.last_active, now) {
                    lc.idle_timer = Some(self.wheel.schedule(at, id));
                }
            }
        }
        for id in ids {
            self.refresh(id);
        }
    }

    fn begin_shutdown(&mut self) {
        if self.draining.is_some() {
            return;
        }
        self.draining = Some(Instant::now() + self.cfg.telemetry.live().shutdown_timeout());
        for (_, l) in std::mem::take(&mut self.listeners) {
            self.poller.delete(l.as_raw_fd());
        }
        self.notify_shutdown(None);
    }

    /// Runs `on_shutdown` for every connection and aborts pending dials (engine shutdown, or a
    /// retiring thread's `retire_timeout`); with `only`, for the connections of that listener
    /// alone (its removal, ADR-130).
    fn notify_shutdown(&mut self, only: Option<usize>) {
        let ids: Vec<u64> = self.slots.keys().copied().collect();
        for id in ids {
            let target = match self.slots.get(&id) {
                Some(Slot::Conn(lc)) if only.is_none_or(|l| l == self.conn_lid(id, lc)) => self
                    .conn_acceptor(id, lc)
                    .map(|acc| (acc, lc.inner.clone())),
                Some(Slot::Connecting { .. }) if only.is_none() => {
                    self.abort_dial(id, "engine shutting down");
                    None
                }
                _ => None,
            };
            if let Some((acc, inner)) = target {
                if catch_unwind(AssertUnwindSafe(|| acc.on_shutdown(&inner))).is_err() {
                    self.finalize(id, Some(panic_error()));
                }
            }
        }
    }

    // ---- accept / dial --------------------------------------------------------------------

    fn accept(&mut self, sock: Sock) {
        let Some(pos) = self.listeners.iter().position(|(s, _)| *s == sock) else {
            return;
        };
        for _ in 0..MAX_ACCEPT_PER_EVENT {
            let Some((_, l)) = self.listeners.get(pos) else {
                return;
            };
            let Some(ear) = self.ears.get_mut(sock.lid).and_then(Option::as_mut) else {
                return;
            };
            let unix = ear.ear.unix;
            let accepted = if unix {
                akio_sys::accept_stream(l).map(|s| (s, akio_core::UNIX_ADDR))
            } else {
                akio_sys::accept_tcp(l)
            };
            let ready = ear.ear.nodelay;
            match accepted {
                Ok((stream, peer)) => {
                    if !ear.filter.allows(&peer) {
                        self.shared.stats.filtered.add_local(1);
                        akio_log::debug!(target: "akio", peer:% = peer; "connection refused by the accept filter");
                        continue; // dropping the stream closes it
                    }
                    let acceptor = ear.ear.acceptor.clone();
                    let unix_local = unix.then_some(akio_core::UNIX_ADDR);
                    // Accept-time balancing (ADR-105): a loop holding more than its share
                    // hands the connection over before reading from it. A Unix-domain
                    // connection (ADR-121) stays: `Adopt` opens with TCP addresses.
                    let (stream, peer, acceptor) = if unix {
                        (stream, peer, acceptor)
                    } else {
                        let adopt = Cmd::Adopt {
                            stream,
                            peer,
                            acceptor,
                            lid: sock.lid,
                        };
                        match self.roster.hand_off(&self.shared, adopt) {
                            Ok(()) => continue,
                            Err(Cmd::Adopt {
                                stream,
                                peer,
                                acceptor,
                                ..
                            }) => (stream, peer, acceptor),
                            Err(_) => unreachable!("hand_off gives back what it was given"),
                        }
                    };
                    self.open(stream, peer, acceptor, false, unix_local, sock.lid, ready);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    // e.g. EMFILE. The pending connection stays queued (on Linux) and the
                    // listener stays readable: polling it again right away would spin, so take
                    // it out of the poller for a moment (closing connections frees descriptors).
                    self.shared.stats.accept_errors.add_local(1);
                    log_or_stderr(
                        akio_log::Level::Warn,
                        format_args!("accept: {e}; pausing accepts for {ACCEPT_BACKOFF:?}"),
                    );
                    for (_, l) in &self.listeners {
                        self.poller.delete(l.as_raw_fd());
                    }
                    self.accept_paused_until = Some(Instant::now() + ACCEPT_BACKOFF);
                    return;
                }
            }
        }
    }

    /// Puts the listener back into the poller once an accept backoff is over.
    fn resume_accept(&mut self) {
        let Some(t) = self.accept_paused_until else {
            return;
        };
        if Instant::now() < t {
            return;
        }
        self.accept_paused_until = None;
        for (sock, l) in &self.listeners {
            if let Err(e) = self.poller.add(l.as_raw_fd(), sock.token(), true, false) {
                log_or_stderr(
                    akio_log::Level::Warn,
                    format_args!("re-arming the listener: {e}"),
                );
                for (_, l) in &self.listeners {
                    self.poller.delete(l.as_raw_fd());
                }
                self.accept_paused_until = Some(Instant::now() + ACCEPT_BACKOFF);
                break;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn open(
        &mut self,
        stream: TcpStream,
        peer: SocketAddr,
        acceptor: Arc<dyn DynAcceptor>,
        dialed: bool,
        // The local address of a Unix-domain socket, which has none of its own (ADR-120).
        unix_local: Option<SocketAddr>,
        // The listener it was accepted on (`NO_LISTENER` when dialed).
        lid: usize,
        // Accepted non-blocking from a listener with `TCP_NODELAY`, which it inherited: no
        // per-connection setup (ADR-219).
        ready: bool,
    ) {
        if !ready && stream.set_nonblocking(true).is_err() {
            return;
        }
        let local = match unix_local {
            Some(l) => l,
            None => {
                if !ready {
                    let _ = stream.set_nodelay(true);
                }
                let Ok(l) = stream.local_addr() else {
                    return;
                };
                l
            }
        };
        let tel = self.cfg.telemetry.clone();
        if !tel.conn_opened(!dialed) {
            self.shared.stats.rejected.add_local(1);
            akio_log::debug!(target: "akio", peer:% = peer; "connection refused: max_connections reached");
            return; // dropping the stream closes it
        }
        let id = next_conn_id();
        let fd = stream.as_raw_fd();
        let inner = ConnInner::new(
            id,
            stream,
            local,
            peer,
            self.shared.clone(),
            self.cfg.clone(),
        );
        // Reads happen only here, between flushes: a transport may move its read direction
        // into the kernel (kernel TLS).
        inner.set_rx_offload_ok(true);
        let Ok(handler) = catch_unwind(AssertUnwindSafe(|| acceptor.on_open(&inner))) else {
            inner.mark_closed();
            tel.conn_closed(!dialed);
            return;
        };
        if self.poller.add(fd, id, true, false).is_err() {
            inner.mark_closed();
            tel.conn_closed(!dialed);
            return;
        }
        let st = &self.shared.stats;
        if dialed { &st.dialed } else { &st.accepted }.add_local(1);
        akio_log::trace!(target: "akio", conn_id = id, peer:% = peer, local:% = local, dialed = dialed; "connection opened");
        let now = self.tick();
        let idle = self.cfg.telemetry.live().idle_ms();
        let idle_timer = self.arm_idle(id, now + idle);
        let mut flags = F_REG_READ;
        let lid_u16 = if lid == NO_LISTENER {
            LID_NONE
        } else if lid < usize::from(LID_OVERFLOW) {
            lid as u16
        } else {
            self.overflow_lids.insert(id, lid);
            LID_OVERFLOW
        };
        if lid == NO_LISTENER || self.ears.get(lid).and_then(Option::as_ref).is_none() {
            self.extra_acceptors.insert(id, acceptor);
            flags |= F_EXTRA_ACCEPTOR;
        }
        self.slots.insert(
            id,
            Slot::Conn(LoopConn {
                inner,
                handler,
                last_active: now,
                idle_timer,
                opened: now,
                bytes_in: 0,
                q_hint: QHint::NONE,
                lid: lid_u16,
                flags,
            }),
        );
        self.arm_handshake(id);
        // `on_open` may already have queued output or closed the connection.
        self.on_wake(id);
    }

    fn begin_dial(
        &mut self,
        stream: TcpStream,
        _addr: SocketAddr,
        acceptor: Arc<dyn DynAcceptor>,
        on_error: Box<dyn FnOnce(io::Error) + Send>,
        unix: bool,
        timeout: Option<Duration>,
    ) {
        if self.draining.is_some() {
            return call_on_error(
                on_error,
                io::Error::new(io::ErrorKind::ConnectionAborted, "engine shutting down"),
            );
        }
        let id = next_conn_id();
        if let Err(e) = self.poller.add(stream.as_raw_fd(), id, false, true) {
            return call_on_error(on_error, e);
        }
        self.slots.insert(
            id,
            Slot::Connecting {
                stream,
                acceptor,
                on_error: Some(on_error),
                unix,
            },
        );
        self.arm_connect(id, timeout);
    }

    fn finish_connect(&mut self, id: u64) {
        let Some(Slot::Connecting {
            stream,
            acceptor,
            on_error,
            unix,
        }) = self.slots.remove(&id)
        else {
            return;
        };
        self.poller.delete(stream.as_raw_fd());
        let result = match stream.take_error() {
            Ok(None) if unix => Ok((akio_core::UNIX_ADDR, akio_core::UNIX_ADDR)),
            Ok(None) => stream
                .peer_addr()
                .and_then(|p| stream.local_addr().map(|l| (l, p))),
            Ok(Some(e)) | Err(e) => Err(e),
        };
        match result {
            Ok((local, peer)) => {
                // `open` re-registers the stream under a fresh id.
                self.open(
                    stream,
                    peer,
                    acceptor,
                    true,
                    unix.then_some(local),
                    NO_LISTENER,
                    false,
                );
            }
            Err(e) => {
                if let Some(f) = on_error {
                    call_on_error(f, e);
                }
            }
        }
    }

    // ---- events ---------------------------------------------------------------------------

    fn on_event(&mut self, id: u64, ev: Event) {
        if matches!(self.slots.get(&id), Some(Slot::Connecting { .. })) {
            if ev.writable || ev.readable {
                self.finish_connect(id);
            }
            return;
        }
        // The peer's end of stream came before this event (a half-open connection: no read
        // interest). A hang-up or error now means it can take nothing more either, and a
        // level-triggered poller would report it again and again: close.
        let half_open = matches!(self.slots.get(&id), Some(Slot::Conn(lc)) if lc.has(F_EOF));
        if ev.writable {
            self.on_wake(id);
        }
        if ev.readable {
            self.on_readable(id);
        }
        if half_open && ev.hup {
            self.hung_up(id);
        } else if ev.hup {
            self.hung_up_unread(id);
        }
    }

    /// A hang-up or error on a connection that is not reading (reads held by the handler or
    /// the ordered-response cap, or paused by backpressure). The poller reports it whatever
    /// the interest, and level-triggered again on every wait: left alone the loop would spin
    /// until the reads resume. An error (a reset) closes the connection now; a plain hang-up
    /// takes it off the poller, so what it received stays readable once its reads resume.
    #[cold]
    fn hung_up_unread(&mut self, id: u64) {
        let Some(Slot::Conn(lc)) = self.slots.get_mut(&id) else {
            return;
        };
        if lc.has(F_REG_READ | F_EOF | F_PARKED) || !lc.inner.is_open() {
            return;
        }
        if let Some(e) = lc.inner.stream().take_error().ok().flatten() {
            self.finalize(id, Some(Error::Io(e)));
            return;
        }
        self.poller.delete(lc.inner.stream().as_raw_fd());
        lc.set(F_PARKED, true);
        lc.set(F_REG_READ | F_REG_WRITE, false);
    }

    /// A half-open connection ([`on_event`](Self::on_event)) hung up or errored.
    #[cold]
    fn hung_up(&mut self, id: u64) {
        let Some(Slot::Conn(lc)) = self.slots.get(&id) else {
            return;
        };
        let err = lc.inner.stream().take_error().ok().flatten().map(Error::Io);
        self.finalize(id, err);
    }

    /// Flushes output, applies `close_after_send`, and refreshes interest.
    fn on_wake(&mut self, id: u64) {
        let Some(Slot::Conn(lc)) = self.slots.get_mut(&id) else {
            return;
        };
        match lc.inner.flush_queue() {
            Err(e) => self.finalize(id, Some(Error::Io(e))),
            Ok(empty) => {
                if empty && lc.inner.close_after_send_requested() {
                    self.finalize(id, None);
                } else {
                    lc.q_hint = if empty { QHint::some(0) } else { QHint::NONE };
                    self.refresh(id);
                }
            }
        }
    }

    fn on_readable(&mut self, id: u64) {
        enum Done {
            No,
            Eof,
            Err(io::Error),
            Panic,
        }
        let mut done = Done::No;
        let high = self.cfg.telemetry.live().write_high_watermark();
        let now = self.clock.saturating_duration_since(self.epoch).as_millis() as u64;
        let timed = self.cfg.telemetry.timing_enabled();
        {
            let Some(Slot::Conn(lc)) = self.slots.get_mut(&id) else {
                return;
            };
            if lc.has(F_EOF) || !lc.has(F_REG_READ) || !lc.inner.is_open() {
                return;
            }
            // A hold taken from another thread is only posted here (its wake is handled after
            // this batch of events): the read interest is still armed, but the hold is in force
            // from the moment `hold_reads` returned. Drop the interest now; the release's wake
            // re-arms it, and the poller then reports what arrived meanwhile.
            if lc.inner.read_held() {
                self.refresh(id);
                return;
            }
            if self.scratch.is_empty() {
                self.scratch = vec![0; self.read_buffer];
            }
            for _ in 0..MAX_READS_PER_EVENT {
                let r = match lc.inner.stream().read(&mut self.scratch) {
                    // Kernel TLS: a control record is next (an alert, a post-handshake
                    // message); it is read with its content type and handled by the transport.
                    #[cfg(target_os = "linux")]
                    Err(e) if e.raw_os_error() == Some(EIO) && lc.inner.kernel_rx() => {
                        match lc.inner.kernel_read_record(&mut self.scratch) {
                            Ok(akio_core::KernelRead::Data(n)) => Ok(n),
                            Ok(akio_core::KernelRead::Control) => {
                                if let Err(e) = lc.inner.uncork_flush() {
                                    done = Done::Err(e);
                                    break;
                                }
                                continue;
                            }
                            Err(e) => Err(e),
                        }
                    }
                    r => r,
                };
                match r {
                    Ok(0) => {
                        done = Done::Eof;
                        break;
                    }
                    Ok(n) => {
                        lc.last_active = now;
                        lc.bytes_in += n as u64;
                        let st = &self.shared.stats;
                        st.reads.add_local(1);
                        st.bytes_in.add_local(n as u64);
                        lc.inner.set_corked(true);
                        let r = catch_unwind(AssertUnwindSafe(|| {
                            lc.handler.on_data(&self.scratch[..n]);
                        }));
                        if timed {
                            self.clock = self
                                .cfg
                                .telemetry
                                .callback_done_at(st, "on_data", id, self.clock);
                        } else {
                            st.callbacks.add_local(1);
                        }
                        if r.is_err() {
                            done = Done::Panic;
                            break;
                        }
                        let q = match lc.inner.uncork_flush() {
                            Ok(q) => q,
                            Err(e) => {
                                done = Done::Err(e);
                                break;
                            }
                        };
                        lc.q_hint = QHint::some(q);
                        // Stop early on a short read (socket drained), or if the handler asked to
                        // stop reading / close / the queue got long.
                        if n < self.scratch.len()
                            || !lc.inner.is_open()
                            || lc.inner.read_held()
                            || (q >= high && lc.inner.write_backpressure())
                        {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        done = Done::Err(e);
                        break;
                    }
                }
            }
            if matches!(done, Done::Eof) {
                lc.set(F_EOF, true);
                // Peer is done sending: the handler decides what follows (by default: finish
                // writing what we owe, then close; a relay passes the end of stream on).
                lc.inner.note_peer_eof();
                let (h, inner) = (&mut lc.handler, &lc.inner);
                if catch_unwind(AssertUnwindSafe(|| h.on_eof(inner))).is_err() {
                    done = Done::Panic;
                }
            }
        }
        match done {
            Done::No => self.refresh(id),
            Done::Eof => self.on_wake(id),
            Done::Err(e) => self.finalize(id, Some(Error::Io(e))),
            Done::Panic => self.finalize(id, Some(panic_error())),
        }
    }

    /// Recomputes the poller interest of a connection from its queue and flags.
    fn refresh(&mut self, id: u64) {
        let high = self.cfg.telemetry.live().write_high_watermark();
        let Some(Slot::Conn(lc)) = self.slots.get_mut(&id) else {
            return;
        };
        // The count the last flush on this thread reported, if nothing ran since: output
        // queued by another thread meanwhile either went out directly or woke the loop.
        let q = match lc.q_hint.take() {
            Some(q) => q,
            None => lc.inner.queued_bytes(),
        };
        if q >= high && lc.inner.write_backpressure() {
            if !lc.has(F_BP) {
                self.shared.stats.backpressure.add_local(1);
            }
            lc.set(F_BP, true);
        } else if q <= high / 4 || !lc.inner.write_backpressure() {
            lc.set(F_BP, false);
        }
        let read = !lc.inner.read_held() && !lc.has(F_BP | F_EOF);
        let write = q > 0;
        let arm = write && !lc.has(F_WRITE_TIMER) && self.cfg.telemetry.live().write_ms() != 0;
        if (read, write) != (lc.has(F_REG_READ), lc.has(F_REG_WRITE)) {
            lc.set(F_REG_READ, read);
            lc.set(F_REG_WRITE, write);
            let fd = lc.inner.stream().as_raw_fd();
            let r = if lc.has(F_PARKED) {
                // Off the poller since a hang-up (`hung_up_unread`): back on it now.
                lc.set(F_PARKED, false);
                self.poller.add(fd, id, read, write)
            } else {
                self.poller.modify(fd, id, read, write)
            };
            if let Err(e) = r {
                self.finalize(id, Some(Error::Io(e)));
                return;
            }
        }
        if arm {
            self.arm_write(id);
        }
    }

    /// Removes a connection and runs `on_close` exactly once.
    fn finalize(&mut self, id: u64, err: Option<Error>) {
        let Some(Slot::Conn(mut lc)) = self.slots.remove(&id) else {
            // A dialing slot being closed by id is not possible: ids are not exposed before open.
            return;
        };
        if let Some(t) = lc.idle_timer.take() {
            self.wheel.cancel(t);
        }
        if lc.has(F_WRITE_TIMER) {
            if let Some((t, _)) = self.write_timers.remove(&id) {
                self.wheel.cancel(t);
            }
        }
        if lc.has(F_HS_TIMER) {
            if let Some(t) = self.hs_timers.remove(&id) {
                self.wheel.cancel(t);
            }
        }
        if lc.has(F_OWN_IDLE) {
            self.own_idle.remove(&id);
        }
        if lc.has(F_EXTRA_ACCEPTOR) {
            self.extra_acceptors.remove(&id);
        }
        if lc.lid == LID_OVERFLOW {
            self.overflow_lids.remove(&id);
        }
        self.poller.delete(lc.inner.stream().as_raw_fd());
        lc.inner.mark_closed();
        let _ = lc.inner.stream().shutdown(std::net::Shutdown::Both);
        let t0 = self.timing();
        if akio_log::log_enabled!(target: "akio", akio_log::Level::Trace) {
            akio_log::trace!(target: "akio", conn_id = id, peer:% = lc.inner.peer_addr(), error:? = err; "connection closed");
        }
        let _ = catch_unwind(AssertUnwindSafe(|| lc.handler.on_close(err)));
        self.check_slow("on_close", id, t0);
        self.shared.stats.closed.add_local(1);
        self.cfg.telemetry.conn_closed(lc.lid != LID_NONE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panicking_dial_on_error_is_contained() {
        let r = catch_unwind(AssertUnwindSafe(|| {
            call_on_error(
                Box::new(|_| panic!("callback panic")),
                io::Error::other("dial failed"),
            );
        }));
        assert!(r.is_ok(), "the callback panic must not unwind the loop");
    }

    #[test]
    fn take_into_clears_stale_wake_pending() {
        let poller = Poller::new().unwrap();
        let pool = Pool::new(akio_core::PoolConfig::default());
        let cfg = Config::default();
        let meta = akio_core::LoopMeta::new("test", None, 0);
        let sh = LoopShared::new(&poller, pool, &cfg, meta).unwrap();

        // Simulate a poster preempted between unlocking `cmds` and setting `wake_pending`:
        // the loop drains `cmds` (clearing `has_cmds`), then the poster sets `wake_pending`
        // and triggers the waker. The loop's next `take_into` sees `has_cmds == false` and
        // must still clear `wake_pending` so subsequent posts wake the poller.
        sh.wake_pending.store(true, Ordering::Release);
        let mut batch = Vec::new();
        sh.take_into(&mut batch);
        assert!(batch.is_empty());
        assert!(
            !sh.wake_pending.load(Ordering::Acquire),
            "take_into left wake_pending wedged at true"
        );
    }
}
