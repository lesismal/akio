//! X25519MLKEM768 (ADR-245) against rustls: rustls with a hybrid group made of RustCrypto's
//! `ml-kem` and rustls's own X25519 (an ML-KEM and a TLS stack independent of akio's), as client
//! of an akio server and as server for an akio client; and the fallback to X25519 without a
//! HelloRetryRequest when the peer has no hybrid.
#![allow(missing_docs)]
#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use akio::{
    Config, Conn, Engine, Handler, Listener, fn_acceptor,
    tls::{self as ftls, Tls},
};
use ml_kem::kem::Decapsulate;
use ml_kem::{B32, EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
    StreamOwned,
};

const EK_LEN: usize = 1184;
const CT_LEN: usize = 1088;

/// X25519MLKEM768 for rustls: ML-KEM-768 from `ml-kem`, X25519 from rustls's ring provider.
#[derive(Debug)]
struct Hybrid;

fn x25519() -> &'static dyn SupportedKxGroup {
    rustls::crypto::ring::kx_group::X25519
}

fn random32() -> B32 {
    let mut b = [0u8; 32];
    akio_crypto::rand::fill_random(&mut b).unwrap();
    B32::from(b)
}

fn kx_err(what: &'static str) -> rustls::Error {
    rustls::Error::General(what.into())
}

impl SupportedKxGroup for Hybrid {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let (dk, ek) = MlKem768::generate_deterministic(&random32(), &random32());
        let x = x25519().start()?;
        let mut public = ek.as_bytes().to_vec();
        public.extend_from_slice(x.pub_key());
        Ok(Box::new(HybridActive { dk, x, public }))
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, rustls::Error> {
        if peer.len() != EK_LEN + 32 {
            return Err(kx_err("hybrid share length"));
        }
        let ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(
            peer[..EK_LEN].try_into().map_err(|_| kx_err("ek"))?,
        );
        let (ct, ss) = ek
            .encapsulate_deterministic(&random32())
            .map_err(|()| kx_err("encapsulate"))?;
        let x = x25519().start_and_complete(&peer[EK_LEN..])?;
        let mut pub_key = ct.to_vec();
        pub_key.extend_from_slice(&x.pub_key);
        let mut secret = ss.to_vec();
        secret.extend_from_slice(x.secret.secret_bytes());
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(secret),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: rustls::ProtocolVersion) -> bool {
        version == rustls::ProtocolVersion::TLSv1_3
    }
}

struct HybridActive {
    dk: <MlKem768 as KemCore>::DecapsulationKey,
    x: Box<dyn ActiveKeyExchange>,
    public: Vec<u8>,
}

impl ActiveKeyExchange for HybridActive {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, rustls::Error> {
        if peer.len() != CT_LEN + 32 {
            return Err(kx_err("hybrid share length"));
        }
        let ct =
            ml_kem::Ciphertext::<MlKem768>::try_from(&peer[..CT_LEN]).map_err(|_| kx_err("ct"))?;
        let ss = self
            .dk
            .decapsulate(&ct)
            .map_err(|()| kx_err("decapsulate"))?;
        let xs = self.x.complete(&peer[CT_LEN..])?;
        let mut secret = ss.to_vec();
        secret.extend_from_slice(xs.secret_bytes());
        Ok(SharedSecret::from(secret))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// rustls's ring provider with the given groups.
fn provider(groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: groups,
        ..rustls::crypto::ring::default_provider()
    })
}

static HYBRID: Hybrid = Hybrid;

fn pq_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![&HYBRID, x25519()]
}

struct Pki {
    cert: CertificateDer<'static>,
    key: Vec<u8>,
}

fn pki() -> Pki {
    let ck = akio_x509::generate_simple_self_signed(["localhost"]).unwrap();
    Pki {
        cert: CertificateDer::from(ck.0.as_der().to_vec()),
        key: ck.1.to_pkcs8_der(),
    }
}

fn quick() -> Config {
    let mut v = Config::default();
    v.shutdown_timeout = Duration::from_millis(300);
    v
}

struct Echo;
impl Handler for Echo {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        let _ = c.send(data);
    }
}

fn echo_engine(p: &Pki, post_quantum: bool) -> Engine {
    let cfg = ftls::ServerConfig::builder(
        vec![ftls::Certificate::from_der(p.cert.to_vec())],
        ftls::PrivateKey::from_pkcs8_der(p.key.clone()),
    )
    .post_quantum(post_quantum)
    .build()
    .unwrap();
    let e = Engine::builder()
        .config(quick())
        .listen(
            Listener::tcp("127.0.0.1:0".parse().unwrap())
                .backend(common::backend())
                .threads(1)
                .serve(Tls::server(cfg, fn_acceptor(|_c: &Conn<Echo>| Echo))),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    e
}

fn stop(e: &Engine) {
    e.shutdown();
    e.wait();
}

/// A rustls client with `groups` echoes through an akio server; the group rustls negotiated.
fn rustls_to_akio(server_pq: bool, groups: Vec<&'static dyn SupportedKxGroup>) -> NamedGroup {
    let p = pki();
    let e = echo_engine(&p, server_pq);
    let mut roots = RootCertStore::empty();
    roots.add(p.cert.clone()).unwrap();
    let cfg = ClientConfig::builder_with_provider(provider(groups))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = TcpStream::connect(e.local_addrs()[0]).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let conn =
        ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).unwrap();
    let mut c = StreamOwned::new(conn, tcp);
    let msg = vec![0x5a; 100_000];
    c.write_all(&msg).unwrap();
    let mut back = vec![0u8; msg.len()];
    c.read_exact(&mut back).unwrap();
    assert_eq!(back, msg);
    let g = c.conn.negotiated_key_exchange_group().unwrap().name();
    stop(&e);
    g
}

#[test]
fn rustls_client_negotiates_the_hybrid_with_akio() {
    assert_eq!(
        rustls_to_akio(true, pq_groups()),
        NamedGroup::X25519MLKEM768
    );
    // The hybrid alone, no X25519 share beside it.
    assert_eq!(
        rustls_to_akio(true, vec![&HYBRID]),
        NamedGroup::X25519MLKEM768
    );
    // akio without the hybrid: X25519, from the share rustls sent beside it.
    assert_eq!(rustls_to_akio(false, pq_groups()), NamedGroup::X25519);
    // rustls without it: X25519.
    assert_eq!(rustls_to_akio(true, vec![x25519()]), NamedGroup::X25519);
}

/// An akio client (with or without the hybrid) echoes through a rustls server with `groups`;
/// the group the rustls server negotiated.
fn akio_to_rustls(client_pq: bool, groups: Vec<&'static dyn SupportedKxGroup>) -> NamedGroup {
    let p = pki();
    let cfg = ServerConfig::builder_with_provider(provider(groups))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![p.cert.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(p.key.clone())),
        )
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let conn = ServerConnection::new(Arc::new(cfg)).unwrap();
        let mut s = StreamOwned::new(conn, tcp);
        let mut b = [0u8; 13];
        s.read_exact(&mut b).unwrap();
        s.write_all(&b).unwrap();
        s.flush().unwrap();
        let g = s.conn.negotiated_key_exchange_group().unwrap().name();
        // Hold the connection until the client has read the echo.
        let _ = s.read(&mut [0u8; 1]);
        g
    });

    struct Client(Arc<Mutex<Vec<u8>>>);
    impl Handler for Client {
        fn on_data(&mut self, _c: &Conn<Self>, data: &[u8]) {
            self.0.lock().unwrap().extend_from_slice(data);
        }
    }
    struct ClientAcceptor(Arc<Mutex<Vec<u8>>>);
    impl akio::Acceptor for ClientAcceptor {
        type Handler = Client;
        fn on_open(&self, c: &Conn<Client>) -> Client {
            c.send(b"ping over pq!").unwrap();
            Client(self.0.clone())
        }
    }
    let mut roots = ftls::RootCerts::empty();
    roots
        .add(&ftls::Certificate::from_der(p.cert.to_vec()))
        .unwrap();
    let ccfg = ftls::ClientConfig::builder()
        .roots(roots)
        .post_quantum(client_pq)
        .build()
        .unwrap();
    let got = Arc::new(Mutex::new(Vec::new()));
    let client = Engine::builder()
        .config(quick())
        .client_threads(1)
        .build()
        .unwrap();
    client.start().unwrap();
    let acceptor = Tls::client(ccfg, "localhost", ClientAcceptor(got.clone())).unwrap();
    client.dial(addr, acceptor, |e| panic!("dial failed: {e}"));
    let t = Instant::now();
    while got.lock().unwrap().len() < 13 {
        assert!(t.elapsed() < Duration::from_secs(10), "no echo through TLS");
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(&*got.lock().unwrap(), b"ping over pq!");
    stop(&client);
    server.join().unwrap()
}

#[test]
fn akio_client_negotiates_the_hybrid_with_rustls() {
    assert_eq!(
        akio_to_rustls(true, pq_groups()),
        NamedGroup::X25519MLKEM768
    );
    // rustls's server follows the client's order among the shares it got: still the hybrid.
    assert_eq!(
        akio_to_rustls(true, vec![x25519(), &HYBRID]),
        NamedGroup::X25519MLKEM768
    );
    // rustls with only the hybrid: akio's first share.
    assert_eq!(
        akio_to_rustls(true, vec![&HYBRID]),
        NamedGroup::X25519MLKEM768
    );
    // rustls without it: X25519, no retry needed.
    assert_eq!(akio_to_rustls(true, vec![x25519()]), NamedGroup::X25519);
    // akio without it.
    assert_eq!(akio_to_rustls(false, pq_groups()), NamedGroup::X25519);
}
