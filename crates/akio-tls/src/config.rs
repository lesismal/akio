//! The configuration types: certificates, keys, root stores, server and client configs, and
//! the error type. They hide the TLS implementation (this crate's own, in `proto`), so it can
//! change without breaking this API.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

use akio_crypto::pkey;

use crate::proto::common::{CertKey, ClientSettings, ServerSettings};
use crate::proto::kx::{DEFAULT_GROUPS, Group};
use crate::proto::msgs::{
    CERT_COMP_BROTLI, CERT_COMP_ZLIB, CERT_COMP_ZSTD, CompAlgs, MAX_RECORD_LIMIT13,
    MIN_RECORD_LIMIT,
};
use crate::proto::session::{AntiReplay, ClientCache, ReplayStore, SessionCache, Ticketer};
use crate::proto::suites::{self, Suite};
use crate::replay::{AntiReplayStore, AsyncAntiReplayStore, MemoryAntiReplay};
use crate::resolver::{CertResolver, ResolverSettings};

/// A certificate compression algorithm (RFC 8879), all implemented in-house: zlib through
/// `akio-deflate`, brotli through `akio-brotli`, zstd through `akio-zstd`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CertCompression {
    /// zlib (RFC 1950), code point 1.
    Zlib,
    /// brotli (RFC 7932), code point 2.
    Brotli,
    /// Zstandard (RFC 8878), code point 3.
    Zstd,
}

impl CertCompression {
    /// The algorithm's code point (CertificateCompressionAlgorithm).
    pub const fn id(self) -> u16 {
        match self {
            CertCompression::Zlib => CERT_COMP_ZLIB,
            CertCompression::Brotli => CERT_COMP_BROTLI,
            CertCompression::Zstd => CERT_COMP_ZSTD,
        }
    }

    pub(crate) fn from_id(id: u16) -> Option<CertCompression> {
        match id {
            CERT_COMP_ZLIB => Some(CertCompression::Zlib),
            CERT_COMP_BROTLI => Some(CertCompression::Brotli),
            CERT_COMP_ZSTD => Some(CertCompression::Zstd),
            _ => None,
        }
    }

    fn set(algs: &[CertCompression]) -> CompAlgs {
        algs.iter().fold(CompAlgs::NONE, |a, c| a.with(c.id()))
    }
}

/// A TLS configuration or certificate problem.
pub struct Error {
    msg: String,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl Error {
    pub(crate) fn new(msg: impl Into<String>) -> Error {
        Error {
            msg: msg.into(),
            source: None,
        }
    }

    pub(crate) fn wrap(
        msg: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Error {
        Error {
            msg: msg.into(),
            source: Some(Box::new(source)),
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Error")
            .field("msg", &self.msg)
            .field("source", &self.source)
            .finish()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.source {
            Some(s) => write!(f, "tls: {}: {s}", self.msg),
            None => write!(f, "tls: {}", self.msg),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, e)
    }
}

fn alpn_list<I, P>(protocols: I) -> Vec<Vec<u8>>
where
    I: IntoIterator<Item = P>,
    P: AsRef<[u8]>,
{
    protocols.into_iter().map(|p| p.as_ref().to_vec()).collect()
}

// ---- certificates and keys ----

/// An X.509 certificate (DER).
#[derive(Clone, PartialEq, Eq)]
pub struct Certificate(Vec<u8>);

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificate")
            .field("der_len", &self.0.len())
            .finish()
    }
}

impl Certificate {
    /// A certificate from its DER encoding (not validated until it is used).
    pub fn from_der(der: impl Into<Vec<u8>>) -> Certificate {
        Certificate(der.into())
    }

    /// Every `CERTIFICATE` block of a PEM file, in order (a chain: leaf first). Fails when
    /// there is none or a block does not decode.
    pub fn from_pem(pem: &[u8]) -> Result<Vec<Certificate>, Error> {
        let blocks = akio_crypto::pem::decode_label(pem, "CERTIFICATE")
            .map_err(|e| Error::wrap("bad PEM certificate", e))?;
        if blocks.is_empty() {
            return Err(Error::new("no certificate in PEM input"));
        }
        Ok(blocks.into_iter().map(Certificate).collect())
    }

    /// The DER encoding.
    pub fn as_der(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyFormat {
    Pkcs8,
    Any,
}

/// A private key (PKCS#8, PKCS#1 RSA or SEC1 EC; DER). Its `Debug` output does not show the
/// key.
#[derive(Clone)]
pub struct PrivateKey(KeyBytes);

#[derive(Clone)]
struct KeyBytes {
    der: Vec<u8>,
    format: KeyFormat,
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey").finish_non_exhaustive()
    }
}

impl PrivateKey {
    /// A PKCS#8 key (`BEGIN PRIVATE KEY`, what most tools produce today) from its DER encoding
    /// (checked when a configuration is built).
    pub fn from_pkcs8_der(der: impl Into<Vec<u8>>) -> PrivateKey {
        PrivateKey(KeyBytes {
            der: der.into(),
            format: KeyFormat::Pkcs8,
        })
    }

    /// A key from its DER encoding, guessing the format (PKCS#8, PKCS#1 or SEC1).
    pub fn from_der(der: impl Into<Vec<u8>>) -> Result<PrivateKey, Error> {
        let der = der.into();
        pkey::PrivateKey::from_der(&der).map_err(|e| Error::wrap("unrecognised private key", e))?;
        Ok(PrivateKey(KeyBytes {
            der,
            format: KeyFormat::Any,
        }))
    }

    /// The first private key of a PEM file (`PRIVATE KEY`, `RSA PRIVATE KEY` or
    /// `EC PRIVATE KEY`).
    pub fn from_pem(pem: &[u8]) -> Result<PrivateKey, Error> {
        let blocks = akio_crypto::pem::decode(pem)
            .map_err(|e| Error::wrap("no usable private key in PEM input", e))?;
        for (label, der) in blocks {
            if matches!(
                label.as_str(),
                "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY"
            ) {
                return PrivateKey::from_der(der);
            }
        }
        Err(Error::new("no usable private key in PEM input"))
    }

    pub(crate) fn parse(&self) -> Result<pkey::PrivateKey, Error> {
        let r = match self.0.format {
            KeyFormat::Pkcs8 => pkey::PrivateKey::from_pkcs8_der(&self.0.der),
            KeyFormat::Any => pkey::PrivateKey::from_der(&self.0.der),
        };
        r.map_err(|e| Error::wrap("private key", e))
    }
}

/// Trust anchors: the CAs a peer's certificate must chain to.
#[derive(Clone, Default)]
pub struct RootCerts(akio_x509::RootStore);

impl fmt::Debug for RootCerts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RootCerts")
            .field("len", &self.len())
            .finish()
    }
}

impl From<RootCerts> for akio_x509::RootStore {
    /// The roots as a store of their own (ADR-123); see [`RootCerts::store`].
    fn from(r: RootCerts) -> akio_x509::RootStore {
        r.0
    }
}

impl RootCerts {
    /// No roots.
    pub fn empty() -> RootCerts {
        RootCerts(akio_x509::RootStore::new())
    }

    /// Adds a CA certificate.
    pub fn add(&mut self, cert: &Certificate) -> Result<(), Error> {
        let c = akio_x509::Certificate::from_der(cert.0.clone())
            .map_err(|e| Error::wrap("bad root certificate", e))?;
        self.0.add(c);
        Ok(())
    }

    /// Adds every certificate of a PEM file; returns how many.
    pub fn add_pem(&mut self, pem: &[u8]) -> Result<usize, Error> {
        let certs = Certificate::from_pem(pem)?;
        for c in &certs {
            self.add(c)?;
        }
        Ok(certs.len())
    }

    /// The operating system's trusted CAs (ADR-010), read once per process and cached:
    /// `SSL_CERT_FILE` / `SSL_CERT_DIR` when set; on macOS the system keychains (exported with
    /// `/usr/bin/security`, falling back to `/etc/ssl/cert.pem`); on other Unix systems the
    /// distribution's CA bundle (`/etc/ssl/certs/ca-certificates.crt`,
    /// `/etc/pki/tls/certs/ca-bundle.crt`, ...) or certificate directory. Certificates that do
    /// not parse are skipped. On macOS the trust settings apply (ADR-059): a certificate the
    /// user or an administrator marked as distrusted for SSL is left out, one marked as trusted
    /// is a root wherever it is (System or login keychain), the system roots are otherwise
    /// trusted and the System keychain's other certificates are not (as for Safari).
    /// Fails when no certificate was found.
    pub fn system() -> Result<RootCerts, Error> {
        static CACHE: std::sync::OnceLock<Result<RootCerts, String>> = std::sync::OnceLock::new();
        CACHE
            .get_or_init(|| {
                let found = crate::system::load();
                let mut roots = RootCerts::empty();
                for der in &found.ders {
                    if let Ok(c) = akio_x509::Certificate::from_der(der.clone()) {
                        roots.0.add(c);
                    }
                }
                for pem in &found.pems {
                    let Ok(ders) = akio_crypto::pem::decode_label(pem, "CERTIFICATE") else {
                        continue;
                    };
                    for der in ders {
                        if let Ok(c) = akio_x509::Certificate::from_der(der) {
                            roots.0.add(c);
                        }
                    }
                }
                if roots.is_empty() {
                    Err(format!(
                        "no system CA certificates found (tried {})",
                        found.tried.join(", ")
                    ))
                } else {
                    Ok(roots)
                }
            })
            .clone()
            .map_err(Error::new)
    }

    /// Number of roots.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no roots.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The roots as an [`akio_x509::RootStore`] (ADR-123), to verify a chain against outside a
    /// handshake with an [`akio_x509::Verifier`]: a certificate from files checked against the
    /// system's roots ([`RootCerts::system`]) before its OCSP responder is asked, say. Verifying
    /// does no I/O, but a chain is long work for an I/O thread; do it on a pool.
    pub fn store(&self) -> &akio_x509::RootStore {
        &self.0
    }

    fn ders(&self) -> Vec<Vec<u8>> {
        self.0.roots().iter().map(|c| c.as_der().to_vec()).collect()
    }
}

/// What to do about revocation: for a stapled OCSP response
/// ([`ClientConfigBuilder::ocsp_policy`]) or CRLs ([`ClientConfigBuilder::crls`],
/// [`ServerConfigBuilder::client_crls`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum RevocationPolicy {
    /// No check (the default).
    #[default]
    Off,
    /// Only authentic, current proof of revocation fails the handshake: missing, stale,
    /// unverifiable or "unknown" information is accepted.
    SoftFail,
    /// Authentic, current proof of good standing is required: anything else fails the
    /// handshake.
    HardFail,
}

/// Certificate revocation lists (RFC 5280 section 5, complete and delta) for checking peer
/// chains. The application fetches and refreshes them (no network access in this crate; a
/// certificate's cRLDistributionPoints give the URLs) and rebuilds the configuration with a
/// new set. Signatures are checked on first use against the issuer in the verified chain.
#[derive(Clone, Default)]
pub struct Crls(akio_x509::CrlSet);

impl fmt::Debug for Crls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Crls").field("len", &self.len()).finish()
    }
}

impl Crls {
    /// No CRLs.
    pub fn new() -> Crls {
        Crls::default()
    }

    /// Adds a DER CRL.
    pub fn add_der(&mut self, der: &[u8]) -> Result<(), Error> {
        self.0.add_der(der).map_err(|e| Error::wrap("bad CRL", e))
    }

    /// Adds every `X509 CRL` block of a PEM text; returns how many.
    pub fn add_pem(&mut self, pem: &[u8]) -> Result<usize, Error> {
        self.0.add_pem(pem).map_err(|e| Error::wrap("bad CRL", e))
    }

    /// Number of CRLs.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The internal form of a CRL check (`None` when off).
fn crl_check(
    crls: Option<(Crls, RevocationPolicy)>,
) -> Option<(Arc<akio_x509::CrlSet>, akio_x509::RevocationMode)> {
    match crls {
        None | Some((_, RevocationPolicy::Off)) => None,
        Some((c, p)) => Some((
            Arc::new(c.0),
            if p == RevocationPolicy::HardFail {
                akio_x509::RevocationMode::HardFail
            } else {
                akio_x509::RevocationMode::SoftFail
            },
        )),
    }
}

fn suites_from_ids(ids: &[u16]) -> Result<Vec<&'static Suite>, Error> {
    ids.iter()
        .map(|id| suites::by_id(*id).ok_or_else(|| Error::new(format!("unknown suite {id:#06x}"))))
        .collect()
}

/// Checks a record_size_limit value (RFC 8449): 64 to 16385 bytes.
fn check_record_limit(limit: u16) -> Result<u16, Error> {
    if (MIN_RECORD_LIMIT..=MAX_RECORD_LIMIT13).contains(&limit) {
        Ok(limit)
    } else {
        Err(Error::new(format!(
            "record size limit {limit} outside 64..=16385"
        )))
    }
}

/// A light check that `der` looks like a successful OCSPResponse (RFC 6960 section 4.2.1):
/// `SEQUENCE { responseStatus ENUMERATED successful(0), responseBytes [0] ... }` spanning the
/// whole input. The response itself (signature, validity, certificate) is not verified.
pub(crate) fn check_ocsp_response(der: &[u8]) -> Result<(), Error> {
    // One DER length at `b[*i..]`.
    fn len(b: &[u8], i: &mut usize) -> Option<usize> {
        let first = *b.get(*i)?;
        *i += 1;
        if first < 0x80 {
            return Some(usize::from(first));
        }
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 3 {
            return None;
        }
        let mut v = 0usize;
        for _ in 0..n {
            v = (v << 8) | usize::from(*b.get(*i)?);
            *i += 1;
        }
        Some(v)
    }
    let ok = (|| {
        let mut i = 0;
        if *der.first()? != 0x30 {
            return None;
        }
        i += 1;
        let l = len(der, &mut i)?;
        if i + l != der.len() {
            return None;
        }
        // responseStatus ENUMERATED (successful = 0), then responseBytes [0].
        if der.get(i..i + 3)? != [0x0a, 0x01, 0x00] {
            return None;
        }
        i += 3;
        (*der.get(i)? == 0xa0).then_some(())
    })();
    ok.ok_or_else(|| Error::new("not a successful DER OCSP response"))
}

fn groups_from_ids(ids: &[u16]) -> Result<Vec<Group>, Error> {
    ids.iter()
        .map(|id| Group::from_id(*id).ok_or_else(|| Error::new(format!("unknown group {id:#06x}"))))
        .collect()
}

/// The configuration as given, for the QUIC crate's still rustls-based handshake (until the
/// in-house QUIC replaces it). Not a public API.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct ServerParts {
    /// Default chain (DER, leaf first) and its key (PKCS#8 DER).
    pub chain: Vec<Vec<u8>>,
    /// PKCS#8 DER.
    pub key_pkcs8: Vec<u8>,
    /// SNI name, chain, PKCS#8 key.
    pub sni: Vec<(String, Vec<Vec<u8>>, Vec<u8>)>,
    /// ALPN protocols.
    pub alpn: Vec<Vec<u8>>,
    /// Client-auth roots (DER) and whether a certificate is required.
    pub client_auth: Option<(Vec<Vec<u8>>, bool)>,
    /// Client-certificate CRL policy, as configured on the builder.
    pub client_crls: Option<(Crls, RevocationPolicy)>,
    /// Client-certificate OCSP policy, as configured on the builder.
    pub client_ocsp: RevocationPolicy,
    /// Session cache entries.
    pub session_cache: usize,
    /// Stateless tickets.
    pub tickets: bool,
    /// TLS 1.3 only.
    pub tls13_only: bool,
}

/// See [`ServerParts`]. Not a public API.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct ClientParts {
    /// Roots (DER).
    pub roots: Vec<Vec<u8>>,
    /// ALPN protocols.
    pub alpn: Vec<Vec<u8>>,
    /// Client chain and PKCS#8 key.
    pub client_cert: Option<(Vec<Vec<u8>>, Vec<u8>)>,
    /// Skip verification.
    pub insecure: bool,
    /// SHA-256 pins of the server's leaf ([`ClientConfigBuilder::pin_sha256`]); empty: none.
    pub pins: Vec<[u8; 32]>,
    /// Send SNI.
    pub sni: bool,
    /// Resume sessions.
    pub resumption: bool,
    /// TLS 1.3 only.
    pub tls13_only: bool,
    /// Server-certificate CRLs and revocation mode (`None` when off).
    pub crls: Option<(Arc<akio_x509::CrlSet>, akio_x509::RevocationMode)>,
    /// Server-certificate OCSP policy, as configured on the builder.
    pub ocsp_policy: RevocationPolicy,
}

/// Keeps the configs `Send + Sync` but neither `UnwindSafe` nor `RefUnwindSafe`, as they were
/// when they wrapped rustls (`api/akio-tls.txt`): promising those auto traits now would forbid
/// unwind-unsafe state (a callback, a cache) in a later release.
pub(crate) type NotUnwindSafe = PhantomData<Box<dyn std::any::Any + Send + Sync>>;

// ---- kernel TLS ----

/// Kernel TLS (Linux): whether a TLS connection of the engine ([`Tls`](crate::Tls) over TCP)
/// hands its record layer to the kernel once the handshake is done, so that the kernel, or the
/// NIC, encrypts what is sent and decrypts what arrives (ADR-067). Set with
/// [`ServerConfigBuilder::ktls`] / [`ClientConfigBuilder::ktls`].
///
/// Needs the `ktls` cargo feature and Linux with the `tls` module (TLS 1.3 also 6.14 or later,
/// for key updates); otherwise, and whenever the kernel refuses, the connection stays in user
/// space, unchanged. [`TlsInfo::ktls_tx`](crate::TlsInfo::ktls_tx) /
/// [`ktls_rx`](crate::TlsInfo::ktls_rx) tell what moved, and [`TlsStats`](crate::TlsStats)
/// counts it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Ktls {
    /// Never (the default): akio-tls's own record layer, which is faster than the kernel's
    /// software one on CPUs with AES / VAES instructions (docs/BENCHMARKS.md, "Kernel TLS").
    #[default]
    Off,
    /// Only what a NIC does itself (TLS device offload, e.g. NVIDIA ConnectX-6 Dx and later):
    /// the send direction when the interface of the connection's local address has
    /// `tls-hw-tx-offload` on, the receive direction too when it also has `tls-hw-rx-offload`.
    /// AES-GCM only (no NIC offloads ChaCha20-Poly1305). After installing, the kernel's
    /// counters confirm the NIC took the connection; if the kernel fell back to software (the
    /// driver does not support this version or key size), that interface, version and cipher
    /// are not tried again by this process. On a host without such a NIC nothing is installed
    /// and nothing changes: a cached look at the interfaces (refreshed every 30 s).
    Hardware,
    /// Always, in software where no NIC helps: both directions. Slower than [`Off`](Self::Off)
    /// on current x86_64 and aarch64 CPUs; for comparisons, for kernels and CPUs where the
    /// kernel's AES-GCM is faster than akio-crypto's, and for setups that need the plaintext
    /// in the kernel (sockmap redirection).
    Software,
    /// As [`Software`](Self::Software), but the send direction only (the receive direction
    /// stays in user space).
    SoftwareTx,
}

/// What a TLS connection's kernel TLS settings are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct KtlsConfig {
    pub(crate) mode: Ktls,
    /// `TLS_TX_ZEROCOPY_RO` with device offload ([`ServerConfigBuilder::ktls_zerocopy_sendfile`]).
    pub(crate) zerocopy_sendfile: bool,
    /// Tests: TLS 1.3 records sent under one key before a key update (`__key_update_after`).
    pub(crate) key_update_after: Option<u64>,
}

// ---- server ----

/// A TLS server configuration: what [`Tls::server`](crate::Tls::server) and the QUIC, HTTP/3
/// and other servers take. Cheap to clone. Build one with [`ServerConfig::builder`].
#[derive(Clone)]
pub struct ServerConfig {
    pub(crate) inner: Arc<ServerSettings>,
    pub(crate) handshake_timeout: Option<Duration>,
    pub(crate) ktls: KtlsConfig,
    /// [`ServerConfigBuilder::handshake_only_alpn`]'s protocols; `None` for none.
    pub(crate) handshake_only: Option<Arc<[Vec<u8>]>>,
    parts: Arc<ServerParts>,
    _reserved: NotUnwindSafe,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("alpn", &self.inner.alpn)
            .finish_non_exhaustive()
    }
}

impl ServerConfig {
    /// Starts a configuration serving the certificate chain `chain` (leaf first) with `key`.
    pub fn builder(chain: Vec<Certificate>, key: PrivateKey) -> ServerConfigBuilder {
        ServerConfigBuilder::new(Some((chain, key)))
    }

    /// Starts a configuration whose certificates all come from `resolver` (ADR-098; see
    /// [`ServerConfigBuilder::cert_resolver`]), with no default chain: a handshake the
    /// resolver answers with [`CertDone::use_default`](crate::CertDone::use_default) gets the
    /// [`sni_cert`](ServerConfigBuilder::sni_cert) chain for its name, or fails with
    /// `unrecognized_name`.
    pub fn builder_with_resolver(resolver: Arc<dyn CertResolver>) -> ServerConfigBuilder {
        ServerConfigBuilder::new(None).cert_resolver(resolver)
    }

    /// The ALPN protocols offered, in preference order.
    pub fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.inner.alpn
    }

    /// The configuration as given (QUIC's rustls bridge); not a public API.
    #[doc(hidden)]
    pub fn __parts(&self) -> &ServerParts {
        &self.parts
    }
}

impl ServerConfigBuilder {
    fn new(default: Option<(Vec<Certificate>, PrivateKey)>) -> ServerConfigBuilder {
        ServerConfigBuilder {
            default,
            resolver: None,
            resolver_timeout: DEFAULT_RESOLVER_TIMEOUT,
            max_pending_resolutions: DEFAULT_MAX_PENDING_RESOLUTIONS,
            sni: Vec::new(),
            alpn: Vec::new(),
            client_auth: None,
            client_crls: None,
            client_ocsp: RevocationPolicy::Off,
            session_cache: 256,
            tickets: false,
            tls13_only: false,
            tls12_only: false,
            post_quantum: true,
            suites: None,
            groups: None,
            force_hrr: false,
            tickets13: 2,
            max_early_data: 0,
            anti_replay: (ANTI_REPLAY_WINDOW_MS, ANTI_REPLAY_ENTRIES),
            anti_replay_store: None,
            anti_replay_timeout: DEFAULT_ANTI_REPLAY_TIMEOUT,
            ticket_key: None,
            ticket_keys: None,
            record_limit: MAX_RECORD_LIMIT13,
            cert_compression: CompAlgs::ALL,
            ocsp: None,
            sni_ocsp: Vec::new(),
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            ktls: KtlsConfig::default(),
            handshake_only: Vec::new(),
        }
    }
}

/// Builds a [`ServerConfig`].
#[must_use]
pub struct ServerConfigBuilder {
    /// The default chain and key (`None`: `builder_with_resolver`).
    default: Option<(Vec<Certificate>, PrivateKey)>,
    /// Wrapped so the builder stays unwind safe (a resolver is only called after `build`).
    resolver: Option<std::panic::AssertUnwindSafe<Arc<dyn CertResolver>>>,
    resolver_timeout: Duration,
    max_pending_resolutions: usize,
    sni: Vec<(String, Vec<Certificate>, PrivateKey)>,
    alpn: Vec<Vec<u8>>,
    client_auth: Option<(RootCerts, bool)>,
    client_crls: Option<(Crls, RevocationPolicy)>,
    client_ocsp: RevocationPolicy,
    session_cache: usize,
    tickets: bool,
    tls13_only: bool,
    tls12_only: bool,
    post_quantum: bool,
    suites: Option<Vec<u16>>,
    groups: Option<Vec<u16>>,
    force_hrr: bool,
    tickets13: usize,
    max_early_data: u32,
    anti_replay: (u64, usize),
    /// Wrapped so the builder stays unwind safe (a store is only called after `build`).
    anti_replay_store: Option<std::panic::AssertUnwindSafe<StoreChoice>>,
    anti_replay_timeout: Duration,
    ticket_key: Option<[u8; 48]>,
    ticket_keys: Option<crate::TicketKeys>,
    record_limit: u16,
    cert_compression: CompAlgs,
    ocsp: Option<Vec<u8>>,
    sni_ocsp: Vec<(String, Vec<u8>)>,
    handshake_timeout: Option<Duration>,
    ktls: KtlsConfig,
    handshake_only: Vec<Vec<u8>>,
}

/// The 0-RTT freshness window (RFC 8446 section 8.3): a ClientHello with early data must
/// arrive within this long of when its ticket age says it was sent.
const ANTI_REPLAY_WINDOW_MS: u64 = 10_000;
/// ClientHellos remembered for replay detection (each for twice the window).
const ANTI_REPLAY_ENTRIES: usize = 100_000;
/// Lifetime of session tickets and of cached sessions (6 hours).
const TICKET_LIFETIME: u32 = 6 * 3600;
/// Default of [`ServerConfigBuilder::anti_replay_timeout`].
const DEFAULT_ANTI_REPLAY_TIMEOUT: Duration = Duration::from_secs(1);
/// Default of [`ServerConfigBuilder::cert_resolver_timeout`].
const DEFAULT_RESOLVER_TIMEOUT: Duration = Duration::from_secs(10);
/// Default of [`ServerConfigBuilder::max_pending_cert_resolutions`].
const DEFAULT_MAX_PENDING_RESOLUTIONS: usize = 1024;

/// The shared anti-replay store a builder was given.
enum StoreChoice {
    Sync(Arc<dyn AntiReplayStore>),
    Async(Arc<dyn AsyncAntiReplayStore>),
}
/// Default of [`ServerConfigBuilder::handshake_timeout`] and
/// [`ClientConfigBuilder::handshake_timeout`].
pub(crate) const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

impl fmt::Debug for ServerConfigBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfigBuilder")
            .field("alpn", &self.alpn)
            .field("default_cert", &self.default.is_some())
            .field("cert_resolver", &self.resolver.is_some())
            .field("cert_resolver_timeout", &self.resolver_timeout)
            .field(
                "max_pending_cert_resolutions",
                &self.max_pending_resolutions,
            )
            .field(
                "sni_names",
                &self.sni.iter().map(|s| &s.0).collect::<Vec<_>>(),
            )
            .field("client_auth", &self.client_auth.as_ref().map(|c| c.1))
            .field("client_ocsp_policy", &self.client_ocsp)
            .field("session_cache", &self.session_cache)
            .field("tickets", &self.tickets)
            .field("tls13_only", &self.tls13_only)
            .field("max_early_data", &self.max_early_data)
            .field(
                "shared_anti_replay_store",
                &self.anti_replay_store.as_ref().map(|s| match s.0 {
                    StoreChoice::Sync(_) => "sync",
                    StoreChoice::Async(_) => "async",
                }),
            )
            .field("anti_replay_timeout", &self.anti_replay_timeout)
            .field("shared_ticket_key", &self.ticket_key.is_some())
            .field("ticket_keys", &self.ticket_keys)
            .field("record_size_limit", &self.record_limit)
            .field("certificate_compression", &self.cert_compression)
            .field("ocsp_response", &self.ocsp.is_some())
            .field("handshake_timeout", &self.handshake_timeout)
            .field("ktls", &self.ktls.mode)
            .field("handshake_only_alpn", &self.handshake_only)
            .finish_non_exhaustive()
    }
}

impl ServerConfigBuilder {
    /// The ALPN protocols to offer, in preference order (e.g. `["h2", "http/1.1"]`).
    pub fn alpn<I, P>(mut self, protocols: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]>,
    {
        self.alpn = alpn_list(protocols);
        self
    }

    /// Serves `chain` and `key` to clients asking for `server_name` (SNI); others get the
    /// default chain.
    pub fn sni_cert(
        mut self,
        server_name: impl Into<String>,
        chain: Vec<Certificate>,
        key: PrivateKey,
    ) -> Self {
        self.sni
            .push((server_name.into().to_ascii_lowercase(), chain, key));
        self
    }

    /// Chooses the certificate of every full handshake with `resolver` (ADR-098), which can
    /// answer right away or later from another thread without holding the I/O thread: for
    /// certificates replaced while serving ([`CertStore`](crate::CertStore)) and issued on
    /// demand. The chains given to [`builder`](ServerConfig::builder) and
    /// [`sni_cert`](Self::sni_cert) are what
    /// [`CertDone::use_default`](crate::CertDone::use_default) serves. Over TCP and QUIC, TLS
    /// 1.2 and 1.3; resumed handshakes do not call it.
    pub fn cert_resolver(mut self, resolver: Arc<dyn CertResolver>) -> Self {
        self.resolver = Some(std::panic::AssertUnwindSafe(resolver));
        self
    }

    /// How long a handshake waits for the [`cert_resolver`](Self::cert_resolver) to answer
    /// before failing with `internal_error` (10 s by default; at least 1 ms). The
    /// [`handshake_timeout`](Self::handshake_timeout) (10 s by default) still bounds the whole
    /// handshake: raise both for certificates issued during the handshake.
    pub fn cert_resolver_timeout(mut self, timeout: Duration) -> Self {
        self.resolver_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// How many handshakes of this configuration may wait for the
    /// [`cert_resolver`](Self::cert_resolver) at once (1024 by default; at least 1). The
    /// resolver is still called while that many wait, and an answer given inside the call is
    /// served (it waits for nothing); a handshake that would wait beyond the limit fails with
    /// `internal_error` instead, its [`CertDone`](crate::CertDone) abandoned.
    pub fn max_pending_cert_resolutions(mut self, n: usize) -> Self {
        self.max_pending_resolutions = n.max(1);
        self
    }

    /// Requires a client certificate chaining to `roots` (mutual TLS).
    pub fn client_auth_required(mut self, roots: RootCerts) -> Self {
        self.client_auth = Some((roots, true));
        self
    }

    /// Verifies a client certificate against `roots` when the client sends one, and also
    /// accepts clients without a certificate.
    pub fn client_auth_optional(mut self, roots: RootCerts) -> Self {
        self.client_auth = Some((roots, false));
        self
    }

    /// Checks client certificate chains against `crls` (every certificate below the root,
    /// RFC 5280 section 6.3): a revoked certificate fails the handshake
    /// (`certificate_revoked`); with [`RevocationPolicy::HardFail`], so does one no current
    /// CRL covers. Needs [`client_auth_required`](Self::client_auth_required) or
    /// [`client_auth_optional`](Self::client_auth_optional).
    pub fn client_crls(mut self, crls: Crls, policy: RevocationPolicy) -> Self {
        self.client_crls = Some((crls, policy));
        self
    }

    /// Asks TLS 1.3 clients for an OCSP response with their certificate (an empty
    /// status_request in the CertificateRequest, RFC 8446 section 4.4.2.1) and validates the
    /// one stapled to the leaf's CertificateEntry as
    /// [`ClientConfigBuilder::ocsp_policy`] validates a server's (ADR-038, ADR-049): signed by
    /// the leaf's issuer or a responder it delegated, about this certificate, current within 5
    /// minutes. [`SoftFail`](RevocationPolicy::SoftFail) refuses only a valid "revoked"
    /// (`certificate_revoked`); [`HardFail`](RevocationPolicy::HardFail) requires a valid
    /// "good" (else `bad_certificate_status_response`). TLS 1.2 has no way for a client to
    /// send one, so under hard fail TLS 1.2 client certificates are refused (pair it with
    /// [`tls13_only`](Self::tls13_only)). Resumed sessions are not checked again; what the
    /// client sent is [`TlsInfo::ocsp_response`](crate::TlsInfo::ocsp_response). Needs
    /// [`client_auth_required`](Self::client_auth_required) or
    /// [`client_auth_optional`](Self::client_auth_optional); default
    /// [`RevocationPolicy::Off`] (nothing asked).
    pub fn client_ocsp_policy(mut self, policy: RevocationPolicy) -> Self {
        self.client_ocsp = policy;
        self
    }

    /// Entries of the stateful session-resumption cache (default 256; 0 disables it).
    pub fn session_cache(mut self, entries: usize) -> Self {
        self.session_cache = entries;
        self
    }

    /// Issues stateless session tickets (default off).
    pub fn session_tickets(mut self, yes: bool) -> Self {
        self.tickets = yes;
        self
    }

    /// Accepts TLS 1.3 only (default: TLS 1.2 and 1.3).
    pub fn tls13_only(mut self, yes: bool) -> Self {
        self.tls13_only = yes;
        self
    }

    /// Accepts TLS 1.3 early data (0-RTT, RFC 8446 section 4.2.10) of up to `max_bytes` per
    /// connection from clients resuming a session (default 0: off). Tickets issued from then
    /// on allow it; it needs session resumption ([`session_tickets`](Self::session_tickets)
    /// or the session cache).
    ///
    /// **Early data can be replayed**: an attacker who recorded a client's first flight can
    /// send it again. Replays are refused within this server (a bounded record of recent
    /// ClientHellos and a 10-second freshness window on the ticket age; when the record is
    /// full, early data is rejected); servers sharing tickets
    /// ([`session_ticket_key`](Self::session_ticket_key)) also need a shared record
    /// ([`anti_replay_store`](Self::anti_replay_store)), or a replay sent to another server
    /// is accepted there. Early data is
    /// processed before the handshake completes, so only accept requests that are safe to
    /// repeat: check [`TlsInfo::early_data`](crate::TlsInfo) and
    /// [`TlsInfo::early_data_len`](crate::TlsInfo) (for HTTP, answer `425 Too Early`,
    /// RFC 8470). Rejected early data is skipped and the client sends it again after the
    /// handshake.
    pub fn early_data(mut self, max_bytes: u32) -> Self {
        self.max_early_data = max_bytes;
        self
    }

    /// How long a connection may take to complete the handshake (default 10 s; `None`: no
    /// limit). A connection still negotiating after it, such as a client that sent part of a
    /// ClientHello and stopped, is closed with `ErrorKind::TimedOut` and counted as a failed
    /// handshake. Applies to [`Tls::server`](crate::Tls::server) on the engine's TCP backends
    /// (epoll, kqueue, io_uring); QUIC has its own handshake timeout.
    pub fn handshake_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// ALPN protocols that are for the handshake alone (ADR-123): a connection that negotiates
    /// one of them is closed once its handshake is done, after a `close_notify`, and nothing it
    /// sends reaches the application (TLS 1.3 early data included). For TLS-ALPN-01 (RFC 8737):
    /// a CA checking a challenge offers `acme-tls/1` alone, gets the challenge's certificate in
    /// the handshake and needs nothing after it, so a server that offers `acme-tls/1` (last, in
    /// [`alpn`](Self::alpn)) lists it here and serves no HTTP to whoever negotiates it. The
    /// connection's `on_close` sees an `ErrorKind::ConnectionAborted` error; the handshake
    /// counts as completed. Protocols not in [`alpn`](Self::alpn) are never negotiated, so
    /// listing them does nothing. Default: none. Applies to [`Tls::server`](crate::Tls::server).
    pub fn handshake_only_alpn<I, P>(mut self, protocols: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]>,
    {
        self.handshake_only = protocols.into_iter().map(|p| p.as_ref().to_vec()).collect();
        self
    }

    /// Kernel TLS for the connections of [`Tls::server`](crate::Tls::server) (default
    /// [`Ktls::Off`]; see [`Ktls`]). Applies on the epoll and io_uring backends (io_uring: the
    /// send direction only); QUIC, DTLS and the DPDK backend are unaffected.
    pub fn ktls(mut self, mode: Ktls) -> Self {
        self.ktls.mode = mode;
        self
    }

    /// With the send direction offloaded to a NIC ([`Ktls::Hardware`]): lets the NIC read
    /// files sent with `sendfile` (`Conn::send_file`, static files) straight from the page
    /// cache, saving a copy (`TLS_TX_ZEROCOPY_RO`, Linux 6.0). Only safe if those files do
    /// not change while being sent: a file modified mid-send goes out with records whose
    /// authentication tag no longer matches, and the peer drops the connection. Default off.
    pub fn ktls_zerocopy_sendfile(mut self, yes: bool) -> Self {
        self.ktls.zerocopy_sendfile = yes;
        self
    }

    /// Tests only, not a public API: TLS 1.3 records this side sends under one key before it
    /// starts a key update (default 2^23).
    #[doc(hidden)]
    pub fn __key_update_after(mut self, records: u64) -> Self {
        self.ktls.key_update_after = Some(records);
        self
    }

    /// The largest record this server accepts, as the record_size_limit extension (RFC 8449)
    /// counts it: 64 to 16385 bytes (default 16385, no limit beyond the protocol's; in TLS 1.3
    /// the value includes the one-byte content type, and TLS 1.2 caps it at 16384). Sent to
    /// clients that send theirs; their limit is honoured either way, whatever this value.
    /// Constrained peers (small devices) use it to bound their receive buffers. Not used over
    /// QUIC.
    pub fn record_size_limit(mut self, limit: u16) -> Self {
        self.record_limit = limit;
        self
    }

    /// Sends the certificate chain compressed (RFC 8879, TLS 1.3) to clients that accept it,
    /// and accepts compressed client certificates (default on), with zlib, brotli and zstd:
    /// of the algorithms the client offers, the one that makes the chain smallest. Each
    /// compressed chain is computed once per certificate and algorithm and reused, so a
    /// handshake costs nothing more; a chain that does not get smaller is sent as it is.
    /// `false` turns compression off; see also
    /// [`certificate_compression_algorithms`](Self::certificate_compression_algorithms).
    pub fn certificate_compression(mut self, yes: bool) -> Self {
        self.cert_compression = if yes { CompAlgs::ALL } else { CompAlgs::NONE };
        self
    }

    /// Like [`certificate_compression`](Self::certificate_compression), with only these
    /// algorithms (empty: off). Replaces what an earlier call set.
    pub fn certificate_compression_algorithms(mut self, algs: &[CertCompression]) -> Self {
        self.cert_compression = CertCompression::set(algs);
        self
    }

    /// Staples `der`, an OCSP response (RFC 6960) for the default chain's leaf, for clients
    /// asking for one (status_request: in the leaf's CertificateEntry in TLS 1.3, in a
    /// CertificateStatus message in TLS 1.2). It is only checked to be a successful DER
    /// OCSPResponse, not verified: fetching and refreshing it before it expires is up to the
    /// caller (build a new configuration with a fresh one).
    pub fn ocsp_response(mut self, der: impl Into<Vec<u8>>) -> Self {
        self.ocsp = Some(der.into());
        self
    }

    /// Staples `der` for the chain served to clients asking for `server_name` (see
    /// [`sni_cert`](Self::sni_cert) and [`ocsp_response`](Self::ocsp_response)).
    pub fn sni_ocsp_response(
        mut self,
        server_name: impl Into<String>,
        der: impl Into<Vec<u8>>,
    ) -> Self {
        self.sni_ocsp
            .push((server_name.into().to_ascii_lowercase(), der.into()));
        self
    }

    /// Records the ClientHellos whose early data was accepted in `store` instead of this
    /// configuration's own bounded in-memory record ([`MemoryAntiReplay`] with 100,000
    /// entries): servers that accept the same tickets (see
    /// [`session_ticket_key`](Self::session_ticket_key)), in other processes or on other
    /// machines, share replay protection through it. Each accepted ClientHello is recorded
    /// for 30 seconds: twice the 10-second freshness window, plus one window for the clocks
    /// of the servers sharing the store to differ by (keep them within 10 s of each other). A store error rejects the early data
    /// (the handshake goes on without it). Only used with [`early_data`](Self::early_data).
    ///
    /// The store is called on the I/O thread and that thread waits for its answer: for a
    /// store across the network, use [`async_anti_replay_store`](Self::async_anti_replay_store).
    pub fn anti_replay_store(mut self, store: Arc<dyn AntiReplayStore>) -> Self {
        self.anti_replay_store = Some(std::panic::AssertUnwindSafe(StoreChoice::Sync(store)));
        self
    }

    /// Like [`anti_replay_store`](Self::anti_replay_store), with a store that answers
    /// asynchronously (ADR-062): a handshake whose early data needs a check is suspended
    /// until the store answers (its I/O thread serves its other connections meanwhile), then
    /// resumes on its I/O thread. No answer within
    /// [`anti_replay_timeout`](Self::anti_replay_timeout) rejects the early data. Replaces a
    /// store set with `anti_replay_store` (and the other way round). Over TCP and QUIC.
    pub fn async_anti_replay_store(mut self, store: Arc<dyn AsyncAntiReplayStore>) -> Self {
        self.anti_replay_store = Some(std::panic::AssertUnwindSafe(StoreChoice::Async(store)));
        self
    }

    /// How long a handshake waits for an [`async_anti_replay_store`](Self::async_anti_replay_store)
    /// to answer before rejecting the early data and going on without it (1 second by
    /// default; at least 1 ms). The handshake timeout still bounds the whole handshake.
    pub fn anti_replay_timeout(mut self, timeout: Duration) -> Self {
        self.anti_replay_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Seals session tickets with `key` (16 bytes of key name, then a 32-byte
    /// ChaCha20-Poly1305 key; secret, random, and the same on every server that should accept
    /// the others' tickets) instead of a key generated for this configuration, and turns
    /// session tickets on. Tickets sealed under another key are ignored (a full handshake).
    /// To rotate the key without refusing the tickets sealed under the old one, use
    /// [`session_ticket_keys`](Self::session_ticket_keys) instead.
    pub fn session_ticket_key(mut self, key: [u8; 48]) -> Self {
        self.ticket_key = Some(key);
        self.ticket_keys = None;
        self.tickets = true;
        self
    }

    /// Seals session tickets with rotating `keys` (ADR-062): the current key seals, earlier
    /// ones still open the tickets they sealed; rotated by the application or on a schedule,
    /// with keys shared by servers that accept each other's tickets
    /// ([`TicketKeys::derived`](crate::TicketKeys::derived), or the same keys given to
    /// [`TicketKeys::rotate`](crate::TicketKeys::rotate) everywhere). Turns session tickets on
    /// and replaces [`session_ticket_key`](Self::session_ticket_key). With scheduled keys,
    /// tickets advertise a lifetime of at most one period.
    pub fn session_ticket_keys(mut self, keys: crate::TicketKeys) -> Self {
        self.ticket_keys = Some(keys);
        self.ticket_key = None;
        self.tickets = true;
        self
    }

    /// Tests: the 0-RTT anti-replay freshness window and record size.
    #[doc(hidden)]
    pub fn __anti_replay(mut self, window: Duration, entries: usize) -> Self {
        self.anti_replay = (window.as_millis() as u64, entries);
        self
    }

    /// Accepts TLS 1.2 only (default: TLS 1.2 and 1.3; ADR-121), as Go's
    /// `tls.Config.MaxVersion = tls.VersionTLS12`: for network cards that offload TLS 1.2
    /// alone, or peers that must not negotiate 1.3. The TLS 1.3 suites are left out, so a
    /// client offering 1.3 negotiates 1.2 (without the downgrade sentinel of RFC 8446 section
    /// 4.1.3, as 1.2 is the most this server speaks) and one offering only 1.3 fails. Exclusive with
    /// [`tls13_only`](Self::tls13_only) (`build` fails when both are set). QUIC needs TLS 1.3:
    /// such a config serves TCP only.
    pub fn tls12_only(mut self, yes: bool) -> Self {
        self.tls12_only = yes;
        self
    }

    /// Offers the post-quantum hybrid key exchange X25519MLKEM768 (ML-KEM-768 and X25519,
    /// draft-ietf-tls-ecdhe-mlkem; default on, ADR-245). The server takes it when the client sent
    /// a share for it, and otherwise the next group the client sent a share for, so clients
    /// without it are served as before. TLS 1.3 only (TCP and QUIC); TLS 1.2 never uses it.
    pub fn post_quantum(mut self, yes: bool) -> Self {
        self.post_quantum = yes;
        self
    }

    /// The former name of [`tls12_only`](Self::tls12_only), kept for tests and interop tools.
    #[doc(hidden)]
    pub fn __tls12_only(self, yes: bool) -> Self {
        self.tls12_only(yes)
    }

    /// Tests and interop tools: the cipher suites, by IANA code, in preference order.
    #[doc(hidden)]
    pub fn __suites(mut self, ids: &[u16]) -> Self {
        self.suites = Some(ids.to_vec());
        self
    }

    /// Tests and interop tools: the groups, by IANA code, in preference order.
    #[doc(hidden)]
    pub fn __groups(mut self, ids: &[u16]) -> Self {
        self.groups = Some(ids.to_vec());
        self
    }

    /// Tests: always answer the first ClientHello with a HelloRetryRequest.
    #[doc(hidden)]
    pub fn __force_hello_retry(mut self, yes: bool) -> Self {
        self.force_hrr = yes;
        self
    }

    /// Tests: how many TLS 1.3 tickets to send after a handshake (default 2).
    #[doc(hidden)]
    pub fn __tickets13(mut self, n: usize) -> Self {
        self.tickets13 = n;
        self
    }

    /// Checks the certificates and key and builds the configuration.
    pub fn build(self) -> Result<ServerConfig, Error> {
        let record_limit = check_record_limit(self.record_limit)?;
        if let Some(r) = &self.ocsp {
            check_ocsp_response(r)?;
        }
        if self.client_auth.as_ref().is_some_and(|(r, _)| r.is_empty()) {
            return Err(Error::new("client authentication roots: no roots"));
        }
        if self.client_ocsp != RevocationPolicy::Off && self.client_auth.is_none() {
            return Err(Error::new(
                "client OCSP policy without client authentication",
            ));
        }
        let default = match &self.default {
            Some((chain, key)) => {
                let mut d = certified_key(chain, key)?;
                d.ocsp.clone_from(&self.ocsp);
                Some(d)
            }
            None if self.ocsp.is_some() => {
                return Err(Error::new("OCSP response without a default certificate"));
            }
            None => None,
        };
        let mut by_name = HashMap::new();
        let mut sni_parts = Vec::new();
        for (name, _) in &self.sni_ocsp {
            if !self.sni.iter().any(|(n, _, _)| n == name) {
                return Err(Error::new(format!(
                    "OCSP response for {name}: no sni_cert for that name"
                )));
            }
        }
        for (name, chain, key) in &self.sni {
            let mut ck = certified_key(chain, key)?;
            if let Some((_, r)) = self.sni_ocsp.iter().rev().find(|(n, _)| n == name) {
                check_ocsp_response(r)?;
                ck.ocsp = Some(r.clone());
            }
            sni_parts.push((name.clone(), ck.chain.clone(), ck.key.to_pkcs8_der()));
            by_name.insert(name.clone(), Arc::new(ck));
        }
        let mut suites = match &self.suites {
            Some(ids) => suites_from_ids(ids)?,
            None => suites::ALL.to_vec(),
        };
        if self.tls13_only && self.tls12_only {
            return Err(Error::new("tls12_only and tls13_only together"));
        }
        if self.tls13_only {
            suites.retain(|s| s.is_tls13());
        }
        if self.tls12_only {
            suites.retain(|s| !s.is_tls13());
        }
        if suites.is_empty() {
            return Err(Error::new("no cipher suites left"));
        }
        let mut groups = match &self.groups {
            Some(ids) => groups_from_ids(ids)?,
            None => DEFAULT_GROUPS.to_vec(),
        };
        if !self.post_quantum {
            groups.retain(|g| !g.is_hybrid());
        }
        if groups.is_empty() {
            return Err(Error::new("no groups"));
        }
        // Tickets are sure to open for a period of scheduled keys at least, not more.
        let ticket_lifetime = self
            .ticket_keys
            .as_ref()
            .and_then(crate::TicketKeys::period)
            .map_or(TICKET_LIFETIME, |p| {
                TICKET_LIFETIME.min(u32::try_from(p.as_secs()).unwrap_or(u32::MAX))
            });
        let ticketer = if let Some(k) = &self.ticket_keys {
            Some(Ticketer::Rotating(k.clone()))
        } else if let Some(k) = &self.ticket_key {
            Some(Ticketer::from_key(k))
        } else if self.tickets {
            Some(Ticketer::new().ok_or_else(|| Error::new("no randomness for tickets"))?)
        } else {
            None
        };
        let parts = ServerParts {
            chain: default
                .as_ref()
                .map(|d| d.chain.clone())
                .unwrap_or_default(),
            key_pkcs8: default
                .as_ref()
                .map(|d| d.key.to_pkcs8_der())
                .unwrap_or_default(),
            sni: sni_parts,
            alpn: self.alpn.clone(),
            client_auth: self.client_auth.as_ref().map(|(r, req)| (r.ders(), *req)),
            client_crls: self.client_crls.clone(),
            client_ocsp: self.client_ocsp,
            session_cache: self.session_cache,
            tickets: self.tickets,
            tls13_only: self.tls13_only,
        };
        let settings = ServerSettings {
            cert: default.map(Arc::new),
            resolver: self.resolver.map(|r| ResolverSettings {
                resolver: r.0,
                timeout: self.resolver_timeout,
                max_pending: self.max_pending_resolutions,
                pending: Arc::default(),
            }),
            sni: by_name,
            alpn: self.alpn,
            client_auth: self.client_auth.map(|(r, req)| (Arc::new(r.0), req)),
            client_crls: crl_check(self.client_crls),
            client_ocsp: self.client_ocsp,
            cache: (self.session_cache > 0).then(|| SessionCache::new(self.session_cache)),
            ticketer,
            tls12: suites.iter().any(|s| !s.is_tls13()),
            tls13: suites.iter().any(|s| s.is_tls13()),
            suites,
            groups,
            tickets13: self.tickets13,
            ticket_lifetime,
            force_hrr: self.force_hrr,
            max_early_data: self.max_early_data,
            anti_replay: AntiReplay::new(
                self.anti_replay.0,
                match self.anti_replay_store.map(|s| s.0) {
                    None => ReplayStore::Sync(Arc::new(MemoryAntiReplay::new(self.anti_replay.1))),
                    Some(StoreChoice::Sync(s)) => ReplayStore::Sync(s),
                    Some(StoreChoice::Async(s)) => ReplayStore::Async(s, self.anti_replay_timeout),
                },
            ),
            record_limit,
            cert_compression: self.cert_compression,
        };
        Ok(ServerConfig {
            inner: Arc::new(settings),
            handshake_timeout: self.handshake_timeout,
            ktls: self.ktls,
            handshake_only: (!self.handshake_only.is_empty()).then(|| self.handshake_only.into()),
            parts: Arc::new(parts),
            _reserved: PhantomData,
        })
    }
}

/// `chain` (leaf first) and `key`, checked: a non-empty chain whose leaf parses and has
/// `key`'s public key.
pub(crate) fn certified_key(chain: &[Certificate], key: &PrivateKey) -> Result<CertKey, Error> {
    let Some(leaf) = chain.first() else {
        return Err(Error::new("empty certificate chain"));
    };
    let k = key.parse()?;
    let leaf = akio_x509::Certificate::from_der(leaf.0.clone())
        .map_err(|e| Error::wrap("bad certificate", e))?;
    let pk = leaf
        .public_key()
        .map_err(|e| Error::wrap("certificate public key", e))?;
    if pk != k.public_key() {
        return Err(Error::new("private key does not match the certificate"));
    }
    Ok(CertKey::new(chain.iter().map(|c| c.0.clone()).collect(), k))
}

// ---- client ----

/// A TLS client configuration: what [`Tls::client`](crate::Tls::client), the HTTP, HTTP/2,
/// WebSocket and QUIC clients take. Cheap to clone. Build one with [`ClientConfig::builder`].
#[derive(Clone)]
pub struct ClientConfig {
    pub(crate) inner: Arc<ClientSettings>,
    pub(crate) handshake_timeout: Option<Duration>,
    pub(crate) ktls: KtlsConfig,
    parts: Arc<ClientParts>,
    _reserved: NotUnwindSafe,
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("alpn", &self.inner.alpn)
            .finish_non_exhaustive()
    }
}

impl ClientConfig {
    /// Starts a configuration with no roots (add them with
    /// [`roots`](ClientConfigBuilder::roots)).
    pub fn builder() -> ClientConfigBuilder {
        ClientConfigBuilder {
            roots: RootCerts::empty(),
            alpn: Vec::new(),
            client_cert: None,
            client_cert_ocsp: None,
            insecure: false,
            pins: None,
            sni: true,
            resumption: true,
            tls13_only: false,
            tls12_only: false,
            post_quantum: true,
            suites: None,
            groups: None,
            early_data: false,
            record_limit: MAX_RECORD_LIMIT13,
            cert_compression: CompAlgs::NONE,
            ocsp: false,
            ocsp_policy: RevocationPolicy::Off,
            crls: None,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            ktls: KtlsConfig::default(),
        }
    }

    /// The ALPN protocols asked for, in preference order.
    pub fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.inner.alpn
    }

    /// The configuration as given (QUIC's rustls bridge); not a public API.
    #[doc(hidden)]
    pub fn __parts(&self) -> &ClientParts {
        &self.parts
    }
}

/// Builds a [`ClientConfig`].
#[must_use]
pub struct ClientConfigBuilder {
    roots: RootCerts,
    alpn: Vec<Vec<u8>>,
    client_cert: Option<(Vec<Certificate>, PrivateKey)>,
    client_cert_ocsp: Option<Vec<u8>>,
    insecure: bool,
    pins: Option<Vec<[u8; 32]>>,
    sni: bool,
    resumption: bool,
    tls13_only: bool,
    tls12_only: bool,
    post_quantum: bool,
    suites: Option<Vec<u16>>,
    groups: Option<Vec<u16>>,
    early_data: bool,
    record_limit: u16,
    cert_compression: CompAlgs,
    ocsp: bool,
    ocsp_policy: RevocationPolicy,
    crls: Option<(Crls, RevocationPolicy)>,
    handshake_timeout: Option<Duration>,
    ktls: KtlsConfig,
}

impl fmt::Debug for ClientConfigBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfigBuilder")
            .field("roots", &self.roots)
            .field("alpn", &self.alpn)
            .field("client_cert", &self.client_cert.is_some())
            .field(
                "client_cert_ocsp_response",
                &self.client_cert_ocsp.is_some(),
            )
            .field("insecure", &self.insecure)
            .field("pins", &self.pins.as_ref().map(Vec::len))
            .field("sni", &self.sni)
            .field("resumption", &self.resumption)
            .field("tls13_only", &self.tls13_only)
            .field("early_data", &self.early_data)
            .field("record_size_limit", &self.record_limit)
            .field("certificate_compression", &self.cert_compression)
            .field("ocsp_stapling", &self.ocsp)
            .field("ocsp_policy", &self.ocsp_policy)
            .field("crls", &self.crls)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("ktls", &self.ktls.mode)
            .finish_non_exhaustive()
    }
}

impl ClientConfigBuilder {
    /// The CAs server certificates must chain to.
    pub fn roots(mut self, roots: RootCerts) -> Self {
        self.roots = roots;
        self
    }

    /// The ALPN protocols to ask for, in preference order.
    pub fn alpn<I, P>(mut self, protocols: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]>,
    {
        self.alpn = alpn_list(protocols);
        self
    }

    /// Presents `chain` (leaf first) and `key` when the server asks for a client certificate.
    /// [`build`](Self::build) checks that the leaf parses and carries `key`'s public key.
    pub fn client_cert(mut self, chain: Vec<Certificate>, key: PrivateKey) -> Self {
        self.client_cert = Some((chain, key));
        self
    }

    /// Staples `der`, an OCSP response (RFC 6960) for the client certificate's leaf, when a
    /// TLS 1.3 server asks for one (status_request in its CertificateRequest; it goes in the
    /// leaf's CertificateEntry, RFC 8446 section 4.4.2.1). TLS 1.2 cannot carry it. Checked
    /// only to be a successful DER OCSPResponse; refreshing it is the caller's job. Needs
    /// [`client_cert`](Self::client_cert) (ADR-049).
    pub fn client_cert_ocsp_response(mut self, der: impl Into<Vec<u8>>) -> Self {
        self.client_cert_ocsp = Some(der.into());
        self
    }

    /// Sends the server name in the handshake (SNI; default on).
    pub fn sni(mut self, yes: bool) -> Self {
        self.sni = yes;
        self
    }

    /// Resumes sessions with servers seen before (default on).
    pub fn resumption(mut self, yes: bool) -> Self {
        self.resumption = yes;
        self
    }

    /// Accepts TLS 1.3 only (default: TLS 1.2 and 1.3).
    pub fn tls13_only(mut self, yes: bool) -> Self {
        self.tls13_only = yes;
        self
    }

    /// Sends TLS 1.3 early data (0-RTT) when resuming with a ticket that allows it (default
    /// off): what the application sends before the handshake completes goes out with the
    /// ClientHello, up to the ticket's limit, saving a round trip. The server may reject it;
    /// then it is sent again after the handshake, so the stream is the same either way.
    /// [`TlsInfo::early_data`](crate::TlsInfo) and
    /// [`TlsInfo::early_data_len`](crate::TlsInfo) tell which bytes went early and what
    /// became of them.
    ///
    /// Early data can be **replayed** by an attacker and is not forward secret: only send
    /// requests early that are safe to repeat (no orders, payments or other state changes).
    pub fn early_data(mut self, yes: bool) -> Self {
        self.early_data = yes;
        self
    }

    /// The largest record this client accepts, sent as the record_size_limit extension
    /// (RFC 8449): 64 to 16385 bytes (default 16385, no limit beyond the protocol's; in TLS 1.3
    /// the value includes the one-byte content type). It takes effect when the server answers
    /// with its own limit, which this client then honours when sending. Not used over QUIC.
    pub fn record_size_limit(mut self, limit: u16) -> Self {
        self.record_limit = limit;
        self
    }

    /// Accepts certificate chains compressed (RFC 8879, TLS 1.3) with brotli, zstd or zlib,
    /// and compresses the client certificate for servers that accept one of them, with the
    /// algorithm that makes it smallest (default off: decompressing a received chain costs a
    /// few microseconds per full handshake, a percent or two of an in-memory one, for a few
    /// hundred bytes to a kilobyte or two less on the wire). See also
    /// [`certificate_compression_algorithms`](Self::certificate_compression_algorithms).
    pub fn certificate_compression(mut self, yes: bool) -> Self {
        self.cert_compression = if yes { CompAlgs::ALL } else { CompAlgs::NONE };
        self
    }

    /// Like [`certificate_compression`](Self::certificate_compression), offering only these
    /// algorithms (empty: off). Replaces what an earlier call set.
    pub fn certificate_compression_algorithms(mut self, algs: &[CertCompression]) -> Self {
        self.cert_compression = CertCompression::set(algs);
        self
    }

    /// Asks the server for a stapled OCSP response (status_request, RFC 6066 section 8 /
    /// RFC 8446 section 4.4.2.1; default off). What the server sends is available as
    /// [`TlsInfo::ocsp_response`](crate::TlsInfo) (DER); it is only validated with an
    /// [`ocsp_policy`](Self::ocsp_policy) other than off.
    pub fn ocsp_stapling(mut self, yes: bool) -> Self {
        self.ocsp = yes;
        self
    }

    /// Validates the OCSP response the server staples for its certificate (RFC 6960: signed
    /// by the leaf's issuer or a responder it delegated with id-kp-OCSPSigning, about this
    /// certificate, thisUpdate / nextUpdate current within 5 minutes of clock skew), asking
    /// for one (implies [`ocsp_stapling`](Self::ocsp_stapling)) in TLS 1.3 and 1.2. Default
    /// [`RevocationPolicy::Off`].
    ///
    /// - [`SoftFail`](RevocationPolicy::SoftFail): a valid response saying "revoked" fails the
    ///   handshake (`certificate_revoked`); no response, an invalid or stale one, or
    ///   "unknown" are accepted.
    /// - [`HardFail`](RevocationPolicy::HardFail): a valid, current "good" response is
    ///   required; anything else fails (`bad_certificate_status_response`, or
    ///   `certificate_revoked`).
    ///
    /// Only the leaf is checked (stapling covers it alone; use [`crls`](Self::crls) for the
    /// rest of the chain). A resumed session is not checked again. Not applied with
    /// [`insecure_skip_verify`](Self::insecure_skip_verify). No OCSP request is sent by this
    /// crate: an application that wants to query a responder itself can use the leaf's
    /// responder URL and the response with `akio-x509`.
    pub fn ocsp_policy(mut self, policy: RevocationPolicy) -> Self {
        self.ocsp_policy = policy;
        self
    }

    /// Checks the server's chain against `crls` (every certificate below the root, RFC 5280
    /// section 6.3): a revoked certificate fails the handshake (`certificate_revoked`); with
    /// [`RevocationPolicy::HardFail`], so does one no current CRL covers.
    pub fn crls(mut self, crls: Crls, policy: RevocationPolicy) -> Self {
        self.crls = Some((crls, policy));
        self
    }

    /// How long a connection may take to complete the handshake once established (default
    /// 10 s; `None`: no limit). A server that stops answering mid-handshake gets the connection
    /// closed with `ErrorKind::TimedOut` (its `on_close` sees it), counted as a failed
    /// handshake. Applies to [`Tls::client`](crate::Tls::client) on the engine's TCP backends;
    /// the TCP connect itself is bounded by `Config::connect_timeout`.
    pub fn handshake_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Kernel TLS for the connections of [`Tls::client`](crate::Tls::client) (default
    /// [`Ktls::Off`]; see [`Ktls`] and [`ServerConfigBuilder::ktls`]).
    pub fn ktls(mut self, mode: Ktls) -> Self {
        self.ktls.mode = mode;
        self
    }

    /// As [`ServerConfigBuilder::ktls_zerocopy_sendfile`], for client connections.
    pub fn ktls_zerocopy_sendfile(mut self, yes: bool) -> Self {
        self.ktls.zerocopy_sendfile = yes;
        self
    }

    /// Tests only, not a public API: as `ServerConfigBuilder::__key_update_after`.
    #[doc(hidden)]
    pub fn __key_update_after(mut self, records: u64) -> Self {
        self.ktls.key_update_after = Some(records);
        self
    }

    /// Accepts **any** server certificate, without verifying it: for tests and interop runs
    /// against self-signed servers only, never in production.
    pub fn insecure_skip_verify(mut self) -> Self {
        self.insecure = true;
        self
    }

    /// Pins the server's certificate: the SHA-256 of its leaf certificate (the DER bytes, as
    /// `sha256sum` of a DER file or `openssl x509 -outform der | sha256sum` gives it) must be
    /// one of `pins`, compared in constant time; otherwise the handshake fails with
    /// `bad_certificate`. In place of the chain, the name and the validity dates, none of
    /// which is checked (a self-signed certificate, as Go's `VerifyPeerCertificate` with
    /// `InsecureSkipVerify` checks it). The leaf's key must still allow signing and still
    /// verifies the server's handshake signature (CertificateVerify, or the TLS 1.2
    /// ServerKeyExchange), so a server that only has the certificate cannot pass. Replaces
    /// [`roots`](Self::roots) and [`insecure_skip_verify`](Self::insecure_skip_verify) for
    /// this configuration; OCSP and CRL checks ([`ocsp_policy`](Self::ocsp_policy),
    /// [`crls`](Self::crls)) are not applied. QUIC clients built from this configuration
    /// (`akio_quic::client_config_from`) check the pin too. [`build`](Self::build) fails
    /// for an empty list.
    pub fn pin_sha256(mut self, pins: Vec<[u8; 32]>) -> Self {
        self.pins = Some(pins);
        self
    }

    /// Accepts TLS 1.2 only (default: TLS 1.2 and 1.3; ADR-121), as Go's
    /// `tls.Config.MaxVersion = tls.VersionTLS12`: for network cards that offload TLS 1.2
    /// alone, or peers that must not negotiate 1.3. The TLS 1.3 suites are left out, and the
    /// client offers 1.2 alone; a server that only speaks 1.3 fails the handshake. Exclusive with
    /// [`tls13_only`](Self::tls13_only) (`build` fails when both are set). QUIC needs TLS 1.3:
    /// such a config serves TCP only.
    pub fn tls12_only(mut self, yes: bool) -> Self {
        self.tls12_only = yes;
        self
    }

    /// Offers the post-quantum hybrid key exchange X25519MLKEM768 (ML-KEM-768 and X25519,
    /// draft-ietf-tls-ecdhe-mlkem; default on, ADR-245). The ClientHello then carries two key
    /// shares, X25519MLKEM768 (1216 bytes) and X25519, so a server without the hybrid answers
    /// without a HelloRetryRequest. TLS 1.3 only (TCP and QUIC); TLS 1.2 never uses it.
    pub fn post_quantum(mut self, yes: bool) -> Self {
        self.post_quantum = yes;
        self
    }

    /// The former name of [`tls12_only`](Self::tls12_only), kept for tests and interop tools.
    #[doc(hidden)]
    pub fn __tls12_only(self, yes: bool) -> Self {
        self.tls12_only(yes)
    }

    /// Tests and interop tools: the cipher suites, by IANA code, in preference order.
    #[doc(hidden)]
    pub fn __suites(mut self, ids: &[u16]) -> Self {
        self.suites = Some(ids.to_vec());
        self
    }

    /// Tests and interop tools: the groups, by IANA code; a key share goes for the first.
    #[doc(hidden)]
    pub fn __groups(mut self, ids: &[u16]) -> Self {
        self.groups = Some(ids.to_vec());
        self
    }

    /// Builds the configuration.
    pub fn build(self) -> Result<ClientConfig, Error> {
        let cert = match &self.client_cert {
            None => None,
            Some((chain, key)) => {
                if chain.is_empty() {
                    return Err(Error::new("empty client certificate chain"));
                }
                // The leaf must carry the key's public key (A109): a mismatch fails here, as a
                // server's does, rather than in every handshake that asks for it.
                let mut ck =
                    certified_key(chain, key).map_err(|e| Error::wrap("client certificate", e))?;
                if let Some(r) = &self.client_cert_ocsp {
                    check_ocsp_response(r)?;
                    ck.ocsp = Some(r.clone());
                }
                Some(Arc::new(ck))
            }
        };
        if self.pins.as_ref().is_some_and(Vec::is_empty) {
            return Err(Error::new("pin_sha256 with no pins"));
        }
        if self.client_cert_ocsp.is_some() && cert.is_none() {
            return Err(Error::new(
                "client OCSP response without a client certificate",
            ));
        }
        let mut suites = match &self.suites {
            Some(ids) => suites_from_ids(ids)?,
            None => suites::ALL.to_vec(),
        };
        if self.tls13_only && self.tls12_only {
            return Err(Error::new("tls12_only and tls13_only together"));
        }
        if self.tls13_only {
            suites.retain(|s| s.is_tls13());
        }
        if self.tls12_only {
            suites.retain(|s| !s.is_tls13());
        }
        if suites.is_empty() {
            return Err(Error::new("no cipher suites left"));
        }
        let mut groups = match &self.groups {
            Some(ids) => groups_from_ids(ids)?,
            None => DEFAULT_GROUPS.to_vec(),
        };
        if !self.post_quantum {
            groups.retain(|g| !g.is_hybrid());
        }
        if groups.is_empty() {
            return Err(Error::new("no groups"));
        }
        let crls = crl_check(self.crls);
        let parts = ClientParts {
            roots: self.roots.ders(),
            alpn: self.alpn.clone(),
            client_cert: cert
                .as_ref()
                .map(|c| (c.chain.clone(), c.key.to_pkcs8_der())),
            insecure: self.insecure,
            pins: self.pins.clone().unwrap_or_default(),
            sni: self.sni,
            resumption: self.resumption,
            tls13_only: self.tls13_only,
            crls: crls.clone(),
            ocsp_policy: self.ocsp_policy,
        };
        let settings = ClientSettings {
            roots: Arc::new(self.roots.0),
            insecure: self.insecure,
            pins: self.pins.unwrap_or_default(),
            alpn: self.alpn,
            cert,
            sni: self.sni,
            cache: self.resumption.then(ClientCache::new),
            tls12: suites.iter().any(|s| !s.is_tls13()),
            tls13: suites.iter().any(|s| s.is_tls13()),
            suites,
            groups,
            early_data: self.early_data,
            record_limit: check_record_limit(self.record_limit)?,
            cert_compression: self.cert_compression,
            ocsp: self.ocsp || self.ocsp_policy != RevocationPolicy::Off,
            ocsp_policy: self.ocsp_policy,
            crls,
        };
        Ok(ClientConfig {
            inner: Arc::new(settings),
            handshake_timeout: self.handshake_timeout,
            ktls: self.ktls,
            parts: Arc::new(parts),
            _reserved: PhantomData,
        })
    }
}

#[cfg(test)]
#[path = "config_tests.rs"]
mod tests;
