//! A TLS client over a blocking byte stream of the caller's (ADR-201, akit's A328).

use std::io::{self, Read, Write};

use crate::stream::Stream;
use crate::{ClientConfig, EarlyData, TlsInfo};

/// A TLS client over any blocking `Read + Write`: the caller's own transport, read and written
/// on the caller's thread. For protocols that start TLS inside their own exchange, after bytes
/// of their own on the connection (PostgreSQL's `SSLRequest`, MySQL's handshake, SQL Server's
/// TDS pre-login, which carries the handshake inside its own packets) and for clients that run
/// their connections on threads of their own rather than on akio's I/O threads (an akio
/// connection read through a blocking adapter, or a `TcpStream`).
///
/// Connections served or dialed by an akio engine use [`Tls`](crate::Tls) instead: the
/// handshake there runs on the I/O thread and never blocks.
///
/// The handshake runs on the first read or write, or at once with
/// [`handshake`](BlockingTls::handshake). Each write is sealed and written through to the
/// transport, then flushed; a read returns decrypted bytes, `Ok(0)` at the peer's
/// `close_notify` or the transport's end. An error of the transport (a timeout of its own) is
/// returned as it is; a TLS failure is `InvalidData`.
#[derive(Debug)]
pub struct BlockingTls<S> {
    inner: Stream<S>,
}

impl<S: Read + Write> BlockingTls<S> {
    /// A client to `server_name` (its SNI and the name its certificate is checked against)
    /// over `transport`. Nothing is sent until the handshake.
    ///
    /// # Errors
    ///
    /// The client's first flight could not be made for `server_name`.
    pub fn client(cfg: &ClientConfig, server_name: &str, transport: S) -> io::Result<Self> {
        Ok(BlockingTls {
            inner: Stream::client(cfg, server_name, transport)?,
        })
    }

    /// Runs the handshake to its end (nothing when it is done).
    ///
    /// # Errors
    ///
    /// The transport's error, or the handshake's (`InvalidData`, the server's certificate
    /// refused among them), or `UnexpectedEof` when the transport ends first.
    pub fn handshake(&mut self) -> io::Result<()> {
        self.inner.handshake()
    }

    /// What was negotiated: `handshaking` until the handshake is done, and then the version,
    /// ALPN and the server's certificate chain.
    #[must_use]
    pub fn info(&self) -> TlsInfo {
        let c = self.inner.conn();
        let handshaking = c.handshaking();
        TlsInfo {
            handshaking,
            alpn: c.alpn().map(<[u8]>::to_vec),
            server_name: c.server_name().map(str::to_owned),
            version: c.version_name().map(str::to_owned),
            early_data: EarlyData::default(),
            early_data_len: 0,
            ocsp_response: c.ocsp_response().map(<[u8]>::to_vec),
            ktls_tx: None,
            ktls_rx: None,
            peer_certificates: if handshaking {
                Vec::new()
            } else {
                c.peer_certificates().to_vec()
            },
        }
    }

    /// Sends `close_notify`.
    ///
    /// # Errors
    ///
    /// The transport's.
    pub fn close(&mut self) -> io::Result<()> {
        self.inner.close()
    }

    /// The transport.
    pub fn get_ref(&self) -> &S {
        self.inner.get_ref()
    }

    /// The transport, to change how it carries the bytes (a protocol that wraps the handshake
    /// in packets of its own and stops once it is done). Bytes written or read past TLS's own
    /// break the session.
    pub fn get_mut(&mut self) -> &mut S {
        self.inner.get_mut()
    }
}

impl<S: Read + Write> Read for BlockingTls<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<S: Read + Write> Write for BlockingTls<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use crate::{Certificate, PrivateKey, RootCerts, ServerConfig};

    fn configs(alpn: &str, tls12: bool) -> (ServerConfig, ClientConfig) {
        let (cert, key) = akio_x509::generate_simple_self_signed(["db.test"]).unwrap();
        let cert = Certificate::from_der(cert.as_der().to_vec());
        let key = PrivateKey::from_pkcs8_der(key.to_pkcs8_der());
        let mut roots = RootCerts::empty();
        roots.add(&cert).unwrap();
        let s = ServerConfig::builder(vec![cert], key)
            .alpn([alpn])
            .build()
            .unwrap();
        let c = ClientConfig::builder()
            .roots(roots)
            .alpn([alpn])
            .tls12_only(tls12)
            .build()
            .unwrap();
        (s, c)
    }

    /// An echo server over TLS on a thread, which first answers `pre` with `pre`.
    fn server(
        cfg: ServerConfig,
        pre: usize,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (mut tcp, _) = l.accept().unwrap();
            let mut b = vec![0u8; pre];
            tcp.read_exact(&mut b).unwrap();
            tcp.write_all(&b).unwrap();
            let mut s = Stream::server(&cfg, tcp);
            let mut buf = [0u8; 1024];
            loop {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => s.write_all(&buf[..n]).unwrap(),
                }
            }
        });
        (addr, h)
    }

    #[test]
    fn a_handshake_after_bytes_of_the_protocols_own() {
        for tls12 in [false, true] {
            let (s, c) = configs("tds/8.0", tls12);
            let (addr, h) = server(s, 8);
            let mut tcp = TcpStream::connect(addr).unwrap();
            // The protocol's own exchange first, in the clear (PostgreSQL's SSLRequest).
            tcp.write_all(&[0, 0, 0, 8, 4, 210, 22, 47]).unwrap();
            let mut b = [0u8; 8];
            tcp.read_exact(&mut b).unwrap();
            let mut t = BlockingTls::client(&c, "db.test", tcp).unwrap();
            assert!(t.info().handshaking);
            t.handshake().unwrap();
            let info = t.info();
            assert!(!info.handshaking);
            assert_eq!(info.alpn.as_deref(), Some(&b"tds/8.0"[..]));
            let want = if tls12 { "TLSv1_2" } else { "TLSv1_3" };
            assert_eq!(info.version.as_deref(), Some(want));
            assert_eq!(info.peer_certificates.len(), 1);
            t.write_all(b"hello").unwrap();
            let mut got = [0u8; 5];
            t.read_exact(&mut got).unwrap();
            assert_eq!(&got, b"hello");
            assert!(t.get_ref().peer_addr().is_ok());
            t.close().unwrap();
            drop(t);
            h.join().unwrap();
        }
    }

    #[test]
    fn a_wrong_name_is_refused() {
        let (s, c) = configs("x", false);
        let (addr, _h) = server(s, 0);
        let tcp = TcpStream::connect(addr).unwrap();
        let mut t = BlockingTls::client(&c, "other.test", tcp).unwrap();
        let e = t.handshake().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
    }

    /// A transport that frames the handshake in packets of its own (as TDS's pre-login does),
    /// each a 2-byte length and the bytes, until told it is done.
    struct Framed {
        tcp: TcpStream,
        framing: Arc<AtomicBool>,
        left: usize,
    }

    impl Read for Framed {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.framing.load(Ordering::Relaxed) {
                return self.tcp.read(buf);
            }
            if self.left == 0 {
                let mut h = [0u8; 2];
                self.tcp.read_exact(&mut h)?;
                self.left = usize::from(u16::from_be_bytes(h));
            }
            let n = buf.len().min(self.left);
            let n = self.tcp.read(&mut buf[..n])?;
            self.left -= n;
            Ok(n)
        }
    }

    impl Write for Framed {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if !self.framing.load(Ordering::Relaxed) {
                return self.tcp.write(buf);
            }
            let n = buf.len().min(usize::from(u16::MAX));
            let len = u16::try_from(n).unwrap_or(u16::MAX);
            self.tcp.write_all(&len.to_be_bytes())?;
            self.tcp.write_all(&buf[..n])?;
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.tcp.flush()
        }
    }

    #[test]
    fn a_handshake_framed_by_the_transport_then_plain_records() {
        let (s, c) = configs("x", true);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (tcp, _) = l.accept().unwrap();
            let flag = Arc::new(AtomicBool::new(true));
            let f = Framed {
                tcp,
                framing: flag.clone(),
                left: 0,
            };
            let mut st = Stream::server(&s, f);
            st.handshake().unwrap();
            flag.store(false, Ordering::Relaxed);
            let mut b = [0u8; 4];
            st.read_exact(&mut b).unwrap();
            st.write_all(&b).unwrap();
        });
        let flag = Arc::new(AtomicBool::new(true));
        let f = Framed {
            tcp: TcpStream::connect(addr).unwrap(),
            framing: flag.clone(),
            left: 0,
        };
        let mut t = BlockingTls::client(&c, "db.test", f).unwrap();
        t.handshake().unwrap();
        // Done: the records go on the connection as they are.
        t.get_mut().framing.store(false, Ordering::Relaxed);
        assert!(!flag.load(Ordering::Relaxed));
        t.write_all(b"ping").unwrap();
        let mut b = [0u8; 4];
        t.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"ping");
        srv.join().unwrap();
    }
}
