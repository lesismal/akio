//! OTLP/gRPC: unary `Export` calls with akio-grpc's client over an HTTP/2 connection (h2c, or
//! TLS with ALPN `h2`) of a private engine with one client I/O thread, started on first use.
//! The exporter thread waits for each answer (with the timeout); the I/O thread only runs the
//! connection's callbacks.

use std::{io, sync::mpsc, time::Duration};

use akio::Engine;
use akio_grpc::{CallOptions, Code, GrpcClient};
use akio_http::h2client::{H2Client, H2Options};
use akio_tls::ClientConfig;

use crate::{http::Endpoint, logs::suppress_this_thread};

/// Largest `Export*ServiceResponse` accepted.
const MAX_RESPONSE: usize = 1 << 20;

/// The outcome of one call.
pub(crate) enum Answer {
    /// The response message (an `Export*ServiceResponse`).
    Ok(Vec<u8>),
    /// A status worth retrying (unavailable, deadline, resource exhausted ...).
    Retry,
    /// A status that will not change on retry (invalid argument, unauthenticated ...).
    Fail,
}

pub(crate) struct Client {
    ep: Endpoint,
    timeout: Duration,
    metadata: Vec<(String, String)>,
    tls: Option<(ClientConfig, String)>,
    engine: Option<Engine>,
    client: Option<GrpcClient>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("grpc::Client")
            .field("ep", &self.ep)
            .field("connected", &self.client.is_some())
            .finish_non_exhaustive()
    }
}

/// Whether a status is retryable (OTLP specification, "Failures": the codes that may succeed
/// later; `RESOURCE_EXHAUSTED` too, as the collector's memory limiter answers it).
pub(crate) fn retryable(c: Code) -> bool {
    matches!(
        c,
        Code::Cancelled
            | Code::DeadlineExceeded
            | Code::ResourceExhausted
            | Code::Aborted
            | Code::OutOfRange
            | Code::Unavailable
            | Code::DataLoss
    )
}

impl Client {
    pub(crate) fn new(
        ep: Endpoint,
        timeout: Duration,
        metadata: Vec<(String, String)>,
        tls: Option<(ClientConfig, String)>,
    ) -> Client {
        Client {
            ep,
            timeout,
            metadata,
            tls,
            engine: None,
            client: None,
        }
    }

    fn connect(&mut self) -> io::Result<GrpcClient> {
        if self.engine.is_none() {
            let mut cfg = akio::Config::default();
            // Closing the exporter closes its connection at once, and idle connections (such
            // as a stalled peer that never answers SETTINGS) do not linger indefinitely.
            cfg.shutdown_timeout = Duration::from_millis(200);
            cfg.idle_timeout = Some(self.timeout.saturating_mul(2).max(Duration::from_secs(30)));
            let e = Engine::builder().config(cfg).client_threads(1).build()?;
            e.start()?;
            self.engine = Some(e);
        }
        let engine = self.engine.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        let mut opts = H2Options::default();
        opts.happy_eyeballs.connect_timeout = self.timeout;
        let mut last = io::Error::new(io::ErrorKind::NotFound, "no address");
        for addr in self.ep.addrs()? {
            let (tx, rx) = mpsc::channel();
            H2Client::dial(
                engine,
                addr,
                self.tls.as_ref().map(|(c, n)| (c.clone(), n.as_str())),
                opts.clone(),
                move |r| {
                    if r.is_ok() {
                        // The connection's I/O thread: its records are not exported.
                        suppress_this_thread();
                    }
                    // If `connect` already timed out and dropped `rx`, close the late
                    // connection instead of leaking it in the private engine.
                    if let Err(mpsc::SendError(Ok(h2))) = tx.send(r) {
                        h2.close();
                    }
                },
            );
            match rx.recv_timeout(self.timeout) {
                Ok(Ok(h2)) => {
                    // Export responses are tiny: bound them like the HTTP path's (1 MiB).
                    return Ok(GrpcClient::new(h2, &self.ep.origin())
                        .max_message_bytes(MAX_RESPONSE)
                        .max_collect_bytes(MAX_RESPONSE));
                }
                Ok(Err(e)) => last = e,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    last = io::Error::new(io::ErrorKind::TimedOut, "gRPC connect timed out");
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    last = io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "connection closed before HTTP/2 started (TLS handshake failed?)",
                    );
                }
            }
        }
        Err(last)
    }

    /// One `Export` call with `body` (an `Export*ServiceRequest` in protobuf).
    pub(crate) fn export(&mut self, path: &str, body: &[u8]) -> Answer {
        let client = match &self.client {
            Some(c) => c.clone(),
            None => match self.connect() {
                Ok(c) => {
                    self.client = Some(c.clone());
                    c
                }
                Err(_) => return Answer::Retry,
            },
        };
        let mut opts = CallOptions::default();
        opts.timeout = Some(self.timeout);
        opts.metadata.clone_from(&self.metadata);
        match client.unary(path, body, opts) {
            Ok(resp) => Answer::Ok(resp),
            Err(s) => {
                if matches!(
                    s.code,
                    Code::Unavailable | Code::DeadlineExceeded | Code::Cancelled
                ) {
                    // The connection may be gone: dial again next time.
                    self.client = None;
                }
                if retryable(s.code) {
                    Answer::Retry
                } else {
                    Answer::Fail
                }
            }
        }
    }

    /// Stops the private engine.
    pub(crate) fn close(&mut self) {
        self.client = None;
        if let Some(e) = self.engine.take() {
            e.shutdown();
            e.wait();
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::mpsc,
        time::{Duration, Instant},
    };

    use akio_tls::{Certificate, ClientConfig, PrivateKey, ServerConfig, stream::Stream};

    use super::*;

    fn test_tls_configs() -> (ServerConfig, ClientConfig) {
        let (cert, key) = akio_x509::generate_simple_self_signed(["localhost"]).unwrap();
        let scfg = ServerConfig::builder(
            vec![Certificate::from_der(cert.as_der().to_vec())],
            PrivateKey::from_pkcs8_der(key.to_pkcs8_der()),
        )
        .alpn([b"h2"])
        .build()
        .unwrap();
        let ccfg = ClientConfig::builder()
            .insecure_skip_verify()
            .alpn([b"h2"])
            .build()
            .unwrap();
        (scfg, ccfg)
    }

    #[test]
    fn connect_timeout_closes_late_h2_connection() {
        let (scfg, ccfg) = test_tls_configs();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (closed_tx, closed_rx) = mpsc::channel();

        let server = std::thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = sock.set_write_timeout(Some(Duration::from_secs(3)));
            let mut tls = Stream::server(&scfg, sock);
            tls.handshake().unwrap();
            // Wait past the exporter's connect timeout before sending the server SETTINGS frame
            // so the dial's ready callback fires after `rx.recv_timeout` has already timed out.
            std::thread::sleep(Duration::from_millis(180));
            // Empty HTTP/2 SETTINGS frame (length=0, type=4, flags=0, stream=0).
            let _ = tls.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
            let _ = tls.flush();
            // The late connection must be closed promptly by the exporter rather than leaked.
            let mut buf = [0u8; 256];
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut eof = false;
            while Instant::now() < deadline {
                match tls.read(&mut buf) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(_) => continue,
                    Err(_) => {
                        eof = true;
                        break;
                    }
                }
            }
            let _ = closed_tx.send(eof);
        });

        let ep = Endpoint::parse(&format!("https://127.0.0.1:{}", addr.port())).unwrap();
        let mut client = Client::new(
            ep,
            Duration::from_millis(80),
            Vec::new(),
            Some((ccfg, "localhost".to_owned())),
        );
        let err = client.connect().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        let closed = closed_rx
            .recv_timeout(Duration::from_secs(4))
            .expect("server observed connection close");
        assert!(closed, "late h2 connection should be closed, not leaked");
        let _ = server.join();
    }
}
