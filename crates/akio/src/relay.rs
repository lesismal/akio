//! Relaying between two connections, paced both ways (ADR-191): akio-core's [`Relay`] and
//! [`Pending`], with a ready handler for the dialed side ([`Peer`]) and [`dial`], which connects
//! it.
//!
//! A TCP relay (a SOCKS or L4 proxy) then needs one line in its client handler's `on_data`, one
//! in its `on_eof` (to pass a half-close on, ADR-191 phase 3) and one in its `on_close`:
//!
//! ```no_run
//! use std::sync::Arc;
//! use akio::relay::{self, Pending, RelayConfig};
//! use akio::{Conn, Engine, EngineRef, Handler};
//!
//! struct Client {
//!     pending: Arc<Pending>,
//! }
//!
//! impl Handler for Client {
//!     fn on_data(&mut self, _c: &Conn<Self>, data: &[u8]) {
//!         self.pending.forward(data); // kept until the upstream opens, then relayed
//!     }
//!     fn on_eof(&mut self, _c: &Conn<Self>) {
//!         self.pending.eof(); // the upstream's send direction is shut; its replies still come
//!     }
//!     fn on_close(&mut self, _c: &Conn<Self>, _err: Option<akio::Error>) {
//!         self.pending.closed();
//!     }
//! }
//!
//! fn on_open(engine: &EngineRef, c: &Conn<Client>) -> Client {
//!     let pending = Pending::of(c, RelayConfig::default());
//!     if let Some(e) = engine.get() {
//!         let to = "127.0.0.1:9000".parse().unwrap();
//!         relay::dial(&e, to, Default::default(), pending.clone(), |_err| {});
//!     }
//!     Client { pending }
//! }
//! ```

use std::{io, net::SocketAddr, sync::Arc};

pub use akio_core::relay::{End, Pending, Relay, RelayConfig};

use crate::{Acceptor, Conn, DialOptions, Engine, Error, Handler};

/// The handler of a relay's dialed side (End::B): what it reads goes to the other side, its end
/// of stream is passed on to the other side ([`Relay::eof`], unless
/// [`RelayConfig::half_close`] is off), and its close closes the other side once what it
/// relayed there is written. Made by [`dial`].
#[derive(Debug)]
pub struct Peer {
    relay: Option<Arc<Relay>>,
}

impl Peer {
    /// The relay, once open (`None` when the other side was gone or settled before).
    pub fn relay(&self) -> Option<&Arc<Relay>> {
        self.relay.as_ref()
    }
}

impl Handler for Peer {
    fn on_data(&mut self, _c: &Conn<Self>, data: &[u8]) {
        if let Some(r) = &self.relay {
            r.forward(End::B, data);
        }
    }

    fn on_eof(&mut self, c: &Conn<Self>) {
        match &self.relay {
            Some(r) => r.eof(End::B),
            None => c.close_after_send(),
        }
    }

    fn on_close(&mut self, _c: &Conn<Self>, err: Option<Error>) {
        if let Some(r) = &self.relay {
            r.closed(End::B, err.as_ref());
        }
    }
}

/// Opens the relay of a [`Pending`] side with the connection [`dial`] made.
struct PeerAcceptor {
    pending: Arc<Pending>,
}

impl Acceptor for PeerAcceptor {
    type Handler = Peer;

    fn on_open(&self, c: &Conn<Peer>) -> Peer {
        let relay = self.pending.open(c.inner());
        if relay.is_none() {
            c.close(); // the other side went (or settled) while we dialed
        }
        Peer { relay }
    }

    // The engine shuts down: the dialed side ends once what was relayed to it is written; its
    // close closes the other side after what it relayed back.
    fn on_shutdown(&self, c: &Conn<Peer>) {
        c.close_after_send();
    }
}

/// Dials `addr` for `pending`'s side, and opens the relay once connected
/// ([`Pending::open`]); the dialed connection is served by [`Peer`]. When the dial fails,
/// `on_error` runs first (to queue a failure reply on the waiting side, say), then
/// [`Pending::fail`] closes the waiting side once that is written.
pub fn dial(
    engine: &Engine,
    addr: SocketAddr,
    opts: DialOptions,
    pending: Arc<Pending>,
    on_error: impl FnOnce(io::Error) + Send + 'static,
) {
    let p = pending.clone();
    engine.dial_with(addr, opts, PeerAcceptor { pending }, move |e| {
        on_error(e);
        p.fail();
    });
}
