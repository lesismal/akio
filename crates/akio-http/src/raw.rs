//! Taking a connection over as a plain byte stream after an HTTP request (`CONNECT` tunnels,
//! custom upgrades).

use std::{net::SocketAddr, sync::Arc};

use akio_core::{ConnInner, Result};

/// A connection handed over by [`Context::upgrade_raw`](crate::Context::upgrade_raw). Cheap to
/// clone and usable from any thread.
#[derive(Debug, Clone)]
pub struct RawConn(pub(crate) Arc<ConnInner>);

impl RawConn {
    /// Sends bytes.
    pub fn send(&self, data: &[u8]) -> Result<()> {
        self.0.send(data)
    }

    /// Sends bytes without copying.
    pub fn send_owned(&self, data: Vec<u8>) -> Result<()> {
        self.0.send_owned(data)
    }

    /// Closes now, dropping unsent data.
    pub fn close(&self) {
        self.0.close();
    }

    /// Closes once everything queued is written.
    pub fn close_after_send(&self) {
        self.0.close_after_send();
    }

    /// Shuts the send direction down (a FIN) once everything queued is written; reads go on.
    /// Once the peer's end of stream came too, the connection closes by itself.
    pub fn shutdown_write_after_send(&self) {
        self.0.shutdown_write_after_send();
    }

    /// Pauses or resumes reading.
    pub fn hold_reads(&self, hold: bool) {
        self.0.hold_reads(hold);
    }

    /// Marks this connection as one end of a relay, so its reads do not pause on its own
    /// queued output; see `akio_core::Conn::set_relayed`. Mark both ends of a relay.
    pub fn set_relayed(&self, relayed: bool) {
        self.0.set_relayed(relayed);
    }

    /// Calls `f` once the send queue is empty (or the connection closed).
    pub fn on_drain(&self, f: impl FnOnce() + Send + 'static) {
        self.0.on_drain(Box::new(f));
    }

    /// Bytes queued but not yet written.
    pub fn queued_bytes(&self) -> usize {
        self.0.queued_bytes()
    }

    /// Whether the connection is open.
    pub fn is_open(&self) -> bool {
        self.0.is_open()
    }

    /// The peer address.
    pub fn peer_addr(&self) -> SocketAddr {
        self.0.peer_addr()
    }

    /// The underlying connection state, for crates that relay between connections.
    #[doc(hidden)]
    pub fn inner(&self) -> &Arc<ConnInner> {
        &self.0
    }
}

/// Callbacks of an upgraded raw connection. They run on its I/O thread and must not block.
pub trait RawHandler: Send + 'static {
    /// The connection is now raw; nothing has been sent for the request yet.
    fn on_open(&mut self, _conn: &RawConn) {}
    /// Bytes arrived.
    fn on_data(&mut self, conn: &RawConn, data: &[u8]);
    /// The peer's end of stream (it shut its send direction; ADR-191 phase 3): nothing more
    /// will be read, but the connection can still send. The default closes once what is
    /// queued is written, as before; a relay passes the end of stream on instead (shutting the
    /// other side's send direction) and keeps sending what comes back, then closes the
    /// connection (or shuts its send direction with [`RawConn::shutdown_write_after_send`]).
    fn on_eof(&mut self, conn: &RawConn) {
        conn.0.close_after_responses();
    }
    /// The connection closed.
    fn on_close(&mut self) {}
}
