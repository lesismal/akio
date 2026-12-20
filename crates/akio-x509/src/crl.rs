//! Certificate revocation lists (RFC 5280 §5): strict DER parsing, signature checks against
//! the issuing CA, and status lookups over a caller-supplied [`CrlSet`] (complete CRLs, delta
//! CRLs, issuingDistributionPoint scopes). Fetching CRLs is up to the application.

use std::cmp::Ordering;
use std::sync::OnceLock;

use akio_crypto::der::{Reader, Writer, tag};
use akio_crypto::pkey::{PrivateKey, SignatureAlgorithm};

use crate::Error;
use crate::cert::{
    Certificate, Extension, KeyUsage, append_rdn, ext, read_dp_name, read_extension_list,
    read_extensions, read_general_names,
};
use crate::name::{GeneralName, Name};
use crate::revocation::{ReasonFlags, RevocationReason, RevocationStatus, is_current, uint_cmp};
use crate::time::{read_generalized_time, read_time, write_generalized_time, write_time};

/// Largest DER CRL [`Crl::from_der`] parses.
pub const MAX_CRL_LEN: usize = 1 << 20;

/// One revokedCertificates entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedCertificate {
    /// userCertificate: the serial number's INTEGER contents.
    pub serial: Vec<u8>,
    /// revocationDate, Unix seconds.
    pub revocation_date: i64,
    /// reasonCode, if present.
    pub reason: Option<RevocationReason>,
    /// invalidityDate, Unix seconds, if present.
    pub invalidity_date: Option<i64>,
    /// The issuer of the revoked certificate in an indirect CRL: the certificateIssuer of
    /// this entry or the closest preceding entry that has one (RFC 5280 §5.3.3); `None`
    /// means the CRL issuer.
    pub certificate_issuer: Option<Vec<GeneralName>>,
}

/// issuingDistributionPoint (RFC 5280 §5.2.5): the scope of a CRL.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IssuingDistributionPoint {
    /// distributionPoint as fullName (empty when absent or nameRelativeToCRLIssuer).
    pub full_name: Vec<GeneralName>,
    /// distributionPoint as nameRelativeToCRLIssuer: the DER `RelativeDistinguishedName`
    /// (a SET) appended to the CRL issuer's name.
    pub relative_name: Option<Vec<u8>>,
    /// onlyContainsUserCerts: covers end-entity certificates only.
    pub only_user_certs: bool,
    /// onlyContainsCACerts: covers CA certificates only.
    pub only_ca_certs: bool,
    /// onlySomeReasons: covers only these reasons.
    pub only_some_reasons: Option<ReasonFlags>,
    /// indirectCRL: entries may belong to other issuers (certificateIssuer entry extensions),
    /// for certificates whose distribution point names this CRL issuer as cRLIssuer.
    pub indirect_crl: bool,
    /// onlyContainsAttributeCerts: covers attribute certificates only (never used here).
    pub only_attribute_certs: bool,
}

/// A parsed CRL (`CertificateList`). Parsing checks the structure and the extensions RFC 5280
/// defines; an unknown critical CRL or entry extension is recorded, and such a CRL is never
/// used for status lookups.
#[derive(Debug, Clone)]
pub struct Crl {
    der: Vec<u8>,
    tbs: (usize, usize),
    version: u8,
    signature_algorithm: Result<SignatureAlgorithm, akio_crypto::Error>,
    issuer: Name,
    this_update: i64,
    next_update: Option<i64>,
    revoked: Vec<RevokedCertificate>,
    extensions: Vec<Extension>,
    crl_number: Option<Vec<u8>>,
    delta_base: Option<Vec<u8>>,
    idp: Option<IssuingDistributionPoint>,
    authority_key_id: Option<Vec<u8>>,
    unsupported_critical: Option<Vec<u8>>,
    signature: Vec<u8>,
    /// The SPKI of the issuer key that verified the signature, once one has.
    verified: OnceLock<Vec<u8>>,
}

impl PartialEq for Crl {
    fn eq(&self, o: &Self) -> bool {
        self.der == o.der
    }
}
impl Eq for Crl {}

/// An order of serial numbers (minimal INTEGER contents, so equal values have equal bytes;
/// negative serials, which some CAs issued, are distinct from the positive value with the
/// same magnitude bytes).
fn serial_cmp(a: &[u8], b: &[u8]) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn range(outer: &[u8], inner: &[u8]) -> (usize, usize) {
    let start = inner.as_ptr() as usize - outer.as_ptr() as usize;
    (start, start + inner.len())
}

fn read_time_opt(r: &mut Reader<'_>) -> Result<Option<i64>, Error> {
    match r.peek_tag() {
        Some(tag::UTC_TIME | tag::GENERALIZED_TIME) => Ok(Some(read_time(r)?)),
        _ => Ok(None),
    }
}

/// A non-negative INTEGER (CRL numbers: at most 20 octets, RFC 5280 §5.2.3).
fn read_crl_number(v: &[u8]) -> Result<Vec<u8>, Error> {
    let mut r = Reader::new(v);
    let n = r.read_uint()?;
    r.finish()?;
    if n.len() > 21 {
        return Err(Error::Encoding);
    }
    Ok(n.to_vec())
}

fn read_implicit_bool(c: &[u8]) -> Result<bool, Error> {
    // DEFAULT FALSE: only TRUE (0xff) may be encoded.
    if c == [0xff] {
        Ok(true)
    } else {
        Err(Error::Encoding)
    }
}

fn read_idp(v: &[u8]) -> Result<IssuingDistributionPoint, Error> {
    let mut r = Reader::new(v);
    let mut s = r.sequence()?;
    r.finish()?;
    let mut idp = IssuingDistributionPoint::default();
    if let Some(c) = s.read_optional(tag::explicit(0))? {
        (idp.full_name, idp.relative_name) = read_dp_name(c)?;
    }
    if let Some(c) = s.read_optional(tag::implicit(1))? {
        idp.only_user_certs = read_implicit_bool(c)?;
    }
    if let Some(c) = s.read_optional(tag::implicit(2))? {
        idp.only_ca_certs = read_implicit_bool(c)?;
    }
    if let Some(c) = s.read_optional(tag::implicit(3))? {
        idp.only_some_reasons = Some(ReasonFlags::from_bit_string(c)?);
    }
    if let Some(c) = s.read_optional(tag::implicit(4))? {
        idp.indirect_crl = read_implicit_bool(c)?;
    }
    if let Some(c) = s.read_optional(tag::implicit(5))? {
        idp.only_attribute_certs = read_implicit_bool(c)?;
    }
    s.finish()?;
    // At most one of the "akio" flags (RFC 5280 §5.2.5).
    if u8::from(idp.only_user_certs)
        + u8::from(idp.only_ca_certs)
        + u8::from(idp.only_attribute_certs)
        > 1
    {
        return Err(Error::Encoding);
    }
    Ok(idp)
}

impl Crl {
    /// Parses a DER CRL.
    pub fn from_der(der: impl Into<Vec<u8>>) -> Result<Crl, Error> {
        let der = der.into();
        if der.len() > MAX_CRL_LEN {
            return Err(Error::Encoding);
        }
        let mut r = Reader::new(&der);
        let mut cl = r.sequence()?;
        r.finish()?;
        let tbs = cl.read_element(tag::SEQUENCE)?;
        let sig_alg = cl.read_element(tag::SEQUENCE)?;
        let signature = cl.read_bit_string()?.to_vec();
        cl.finish()?;

        let mut t = Reader::new(tbs).sequence()?;
        let version = if t.peek_tag() == Some(tag::INTEGER) {
            match t.read_small_uint()? {
                1 => 2,
                _ => return Err(Error::UnsupportedVersion), // v1 must be omitted
            }
        } else {
            1
        };
        if t.read_element(tag::SEQUENCE)? != sig_alg {
            return Err(Error::SignatureAlgorithmMismatch);
        }
        let issuer = Name::from_der(t.read_element(tag::SEQUENCE)?)?;
        let this_update = read_time(&mut t)?;
        let next_update = read_time_opt(&mut t)?;
        let mut unsupported_critical = None;
        let mut revoked = Vec::new();
        let mut current_issuer: Option<Vec<GeneralName>> = None;
        if t.peek_tag() == Some(tag::SEQUENCE) {
            let mut list = t.sequence()?;
            while !list.is_empty() {
                let mut e = list.sequence()?;
                let serial = e.read_integer()?;
                if serial.len() > 21 {
                    return Err(Error::Encoding);
                }
                let mut entry = RevokedCertificate {
                    serial: serial.to_vec(),
                    revocation_date: read_time(&mut e)?,
                    reason: None,
                    invalidity_date: None,
                    certificate_issuer: None,
                };
                if !e.is_empty() {
                    if version < 2 {
                        return Err(Error::Encoding);
                    }
                    let mut exts = e.sequence()?;
                    for x in read_extension_list(&mut exts)? {
                        let mut v = Reader::new(&x.value);
                        match &x.oid[..] {
                            ext::REASON_CODE => {
                                let c = v.read(0x0a)?; // ENUMERATED
                                v.finish()?;
                                let [code] = c else {
                                    return Err(Error::Encoding);
                                };
                                entry.reason = Some(RevocationReason::from_code(u64::from(*code))?);
                            }
                            ext::INVALIDITY_DATE => {
                                entry.invalidity_date = Some(read_generalized_time(&mut v)?);
                                v.finish()?;
                            }
                            ext::HOLD_INSTRUCTION_CODE => {}
                            ext::CERTIFICATE_ISSUER => {
                                let names = read_general_names(v.sequence()?)?;
                                v.finish()?;
                                current_issuer = Some(names);
                            }
                            _ => {
                                if x.critical && unsupported_critical.is_none() {
                                    unsupported_critical = Some(x.oid.clone());
                                }
                            }
                        }
                    }
                    e.finish()?;
                }
                entry.certificate_issuer.clone_from(&current_issuer);
                revoked.push(entry);
            }
        }
        let mut crl = Crl {
            tbs: range(&der, tbs),
            version,
            signature_algorithm: SignatureAlgorithm::from_algorithm_identifier(sig_alg),
            issuer,
            this_update,
            next_update,
            revoked,
            extensions: Vec::new(),
            crl_number: None,
            delta_base: None,
            idp: None,
            authority_key_id: None,
            unsupported_critical,
            signature,
            verified: OnceLock::new(),
            der: Vec::new(),
        };
        if let Some(exts) = t.read_optional(tag::explicit(0))? {
            if version < 2 {
                return Err(Error::Encoding);
            }
            crl.extensions = read_extensions(exts)?;
        }
        t.finish()?;
        for x in &crl.extensions {
            match &x.oid[..] {
                ext::CRL_NUMBER => crl.crl_number = Some(read_crl_number(&x.value)?),
                ext::DELTA_CRL_INDICATOR => crl.delta_base = Some(read_crl_number(&x.value)?),
                ext::ISSUING_DISTRIBUTION_POINT => crl.idp = Some(read_idp(&x.value)?),
                ext::AUTHORITY_KEY_ID => {
                    let mut r = Reader::new(&x.value);
                    let mut s = r.sequence()?;
                    crl.authority_key_id = s.read_optional(tag::implicit(0))?.map(<[u8]>::to_vec);
                }
                ext::ISSUER_ALT_NAME | ext::FRESHEST_CRL | ext::AUTHORITY_INFO_ACCESS => {}
                _ => {
                    if x.critical && crl.unsupported_critical.is_none() {
                        crl.unsupported_critical = Some(x.oid.clone());
                    }
                }
            }
        }
        // Sorted by serial for lookups (a stable sort keeps duplicate entries in order).
        crl.revoked.sort_by(|a, b| serial_cmp(&a.serial, &b.serial));
        crl.der = der;
        Ok(crl)
    }

    /// Every `X509 CRL` block of a PEM text.
    pub fn from_pem(text: &[u8]) -> Result<Vec<Crl>, Error> {
        akio_crypto::pem::decode_label(text, "X509 CRL")?
            .into_iter()
            .map(Crl::from_der)
            .collect()
    }

    /// The DER encoding.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// The PEM encoding (`X509 CRL`).
    #[must_use]
    pub fn to_pem(&self) -> String {
        akio_crypto::pem::encode("X509 CRL", &self.der)
    }

    /// The DER `TBSCertList` (the signed part).
    #[must_use]
    pub fn tbs_der(&self) -> &[u8] {
        &self.der[self.tbs.0..self.tbs.1]
    }

    /// The version: 1 or 2.
    #[must_use]
    pub fn version(&self) -> u8 {
        self.version
    }

    /// The signature algorithm (an error for unsupported algorithms).
    pub fn signature_algorithm(&self) -> Result<SignatureAlgorithm, Error> {
        self.signature_algorithm.map_err(Error::Crypto)
    }

    /// The issuer name.
    #[must_use]
    pub fn issuer(&self) -> &Name {
        &self.issuer
    }

    /// thisUpdate, Unix seconds.
    #[must_use]
    pub fn this_update(&self) -> i64 {
        self.this_update
    }

    /// nextUpdate, Unix seconds, if present (a CRL without one is never current).
    #[must_use]
    pub fn next_update(&self) -> Option<i64> {
        self.next_update
    }

    /// The revoked certificates, sorted by serial number.
    #[must_use]
    pub fn revoked(&self) -> &[RevokedCertificate] {
        &self.revoked
    }

    /// The entry for `serial` (INTEGER contents, as [`Certificate::serial`]), if listed.
    #[must_use]
    pub fn find(&self, serial: &[u8]) -> Option<&RevokedCertificate> {
        self.revoked
            .binary_search_by(|e| serial_cmp(&e.serial, serial))
            .ok()
            .map(|i| &self.revoked[i])
    }

    /// The entry for the certificate with `serial` issued by `issuer`: in an indirect CRL,
    /// entries belong to the issuer their certificateIssuer names (the CRL issuer by
    /// default).
    #[must_use]
    pub fn find_for(&self, serial: &[u8], issuer: &Name) -> Option<&RevokedCertificate> {
        let start = self
            .revoked
            .partition_point(|e| serial_cmp(&e.serial, serial) == Ordering::Less);
        self.revoked[start..]
            .iter()
            .take_while(|e| serial_cmp(&e.serial, serial) == Ordering::Equal)
            .find(|e| match &e.certificate_issuer {
                None => &self.issuer == issuer,
                Some(names) => names
                    .iter()
                    .any(|n| matches!(n, GeneralName::DirectoryName(d) if d == issuer)),
            })
    }

    /// All CRL extensions, in order.
    #[must_use]
    pub fn extensions(&self) -> &[Extension] {
        &self.extensions
    }

    /// cRLNumber (INTEGER contents), if present.
    #[must_use]
    pub fn crl_number(&self) -> Option<&[u8]> {
        self.crl_number.as_deref()
    }

    /// For a delta CRL, the BaseCRLNumber of its deltaCRLIndicator.
    #[must_use]
    pub fn delta_base(&self) -> Option<&[u8]> {
        self.delta_base.as_deref()
    }

    /// Whether this is a delta CRL.
    #[must_use]
    pub fn is_delta(&self) -> bool {
        self.delta_base.is_some()
    }

    /// issuingDistributionPoint, if present.
    #[must_use]
    pub fn issuing_distribution_point(&self) -> Option<&IssuingDistributionPoint> {
        self.idp.as_ref()
    }

    /// The keyIdentifier of authorityKeyIdentifier, if present.
    #[must_use]
    pub fn authority_key_id(&self) -> Option<&[u8]> {
        self.authority_key_id.as_deref()
    }

    /// The OID of the first critical CRL or entry extension this crate does not process.
    #[must_use]
    pub fn unsupported_critical_extension(&self) -> Option<&[u8]> {
        self.unsupported_critical.as_deref()
    }

    /// The signature value.
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// Whether the CRL is current at `now` (Unix seconds), give or take `skew` seconds:
    /// thisUpdate not in the future and nextUpdate (required) not in the past.
    #[must_use]
    pub fn is_current(&self, now: i64, skew: u32) -> bool {
        self.next_update
            .is_some_and(|n| is_current(self.this_update, n, now, i64::from(skew)))
    }

    /// Whether `issuer` issued this CRL: its subject is the CRL issuer, its keyUsage (if
    /// any) has cRLSign, and its key verifies the signature. A success is remembered, so
    /// checking a large CRL again against the same issuer costs no signature verification.
    pub fn verify_signed_by(&self, issuer: &Certificate) -> Result<(), Error> {
        if issuer.subject().as_der() != self.issuer.as_der() {
            return Err(Error::UnknownIssuer);
        }
        if issuer
            .key_usage()
            .is_some_and(|ku| !ku.contains(KeyUsage::CRL_SIGN))
        {
            return Err(Error::KeyUsage);
        }
        if self.verified.get().is_some_and(|s| s == issuer.spki_der()) {
            return Ok(());
        }
        let alg = self.signature_algorithm()?;
        issuer
            .public_key()?
            .verify(alg, self.tbs_der(), &self.signature)
            .map_err(|e| match e {
                akio_crypto::Error::Verification => Error::BadSignature,
                e => Error::Crypto(e),
            })?;
        let _ = self.verified.set(issuer.spki_der().to_vec());
        Ok(())
    }

    /// The reasons this CRL can answer for `cert` (RFC 5280 §6.3.3 (b) and (d)), or `None` if
    /// it cannot: usable (no unsupported critical extension, not attribute-only), the
    /// issuingDistributionPoint's user/CA restriction, and for some distribution point of the
    /// certificate (or, without any, the certificate's issuer) a matching CRL issuer (the
    /// certificate's issuer, or the point's cRLIssuer for an indirect CRL) and distribution
    /// point name. The reasons are the union over the matching points of the IDP's
    /// onlySomeReasons intersected with the point's reasons.
    fn scope(&self, cert: &Certificate) -> Option<ReasonFlags> {
        if self.unsupported_critical.is_some() {
            return None;
        }
        let idp = self.idp.as_ref();
        if let Some(idp) = idp {
            if idp.only_attribute_certs
                || (idp.only_user_certs && cert.is_ca())
                || (idp.only_ca_certs && !cert.is_ca())
            {
                return None;
            }
        }
        let indirect = idp.is_some_and(|i| i.indirect_crl);
        let idp_reasons = idp
            .and_then(|i| i.only_some_reasons)
            .unwrap_or(ReasonFlags::ALL);
        let idp_names = idp
            .map(|i| dp_names(&i.full_name, i.relative_name.as_deref(), &self.issuer))
            .unwrap_or_default();
        let dps = cert.crl_distribution_points();
        if dps.is_empty() {
            if &self.issuer != cert.issuer() {
                return None;
            }
            // Without distribution points, an IDP name must name the CRL issuer itself.
            if !idp_names.is_empty()
                && !idp_names
                    .iter()
                    .any(|n| matches!(n, GeneralName::DirectoryName(d) if d == &self.issuer))
            {
                return None;
            }
            return Some(idp_reasons);
        }
        let mut mask: Option<ReasonFlags> = None;
        for dp in dps {
            let crl_issuer_dn = dp.crl_issuer.iter().find_map(|n| match n {
                GeneralName::DirectoryName(d) => Some(d),
                _ => None,
            });
            if dp.crl_issuer.is_empty() {
                if &self.issuer != cert.issuer() {
                    continue;
                }
            } else if !indirect
                || !dp
                    .crl_issuer
                    .iter()
                    .any(|n| matches!(n, GeneralName::DirectoryName(d) if d == &self.issuer))
            {
                continue;
            }
            if !idp_names.is_empty() {
                let base = crl_issuer_dn.unwrap_or_else(|| cert.issuer());
                let names = dp_names(&dp.full_name, dp.relative_name.as_deref(), base);
                let matched = if names.is_empty() {
                    dp.crl_issuer.iter().any(|n| idp_names.contains(n))
                } else {
                    names.iter().any(|n| idp_names.contains(n))
                };
                if !matched {
                    continue;
                }
            }
            let r = ReasonFlags(idp_reasons.0 & dp.reasons.unwrap_or(ReasonFlags::ALL).0);
            mask = Some(mask.unwrap_or_default().union(r));
        }
        mask
    }
}

/// The names of a distribution point: its fullName, or `base` with its relative name
/// appended.
fn dp_names(full: &[GeneralName], relative: Option<&[u8]>, base: &Name) -> Vec<GeneralName> {
    match relative {
        Some(rdn) => append_rdn(base, rdn)
            .map(GeneralName::DirectoryName)
            .into_iter()
            .collect(),
        None => full.to_vec(),
    }
}

/// A caller-supplied set of CRLs (complete and delta), for [`Verifier::crls`](crate::Verifier)
/// or direct [`status`](CrlSet::status) lookups. The application fetches and refreshes them
/// (cRLDistributionPoints give the URLs); signatures are checked on use, against the issuer
/// in the verified path, and remembered per CRL.
#[derive(Debug, Clone, Default)]
pub struct CrlSet {
    crls: Vec<Crl>,
}

impl CrlSet {
    /// An empty set.
    #[must_use]
    pub fn new() -> CrlSet {
        CrlSet::default()
    }

    /// Adds a CRL.
    pub fn add(&mut self, crl: Crl) {
        self.crls.push(crl);
    }

    /// Adds a DER CRL.
    pub fn add_der(&mut self, der: impl Into<Vec<u8>>) -> Result<(), Error> {
        self.crls.push(Crl::from_der(der)?);
        Ok(())
    }

    /// Adds every CRL of a PEM text; returns how many.
    pub fn add_pem(&mut self, text: &[u8]) -> Result<usize, Error> {
        let v = Crl::from_pem(text)?;
        let n = v.len();
        self.crls.extend(v);
        Ok(n)
    }

    /// The CRLs.
    #[must_use]
    pub fn crls(&self) -> &[Crl] {
        &self.crls
    }

    /// The number of CRLs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.crls.len()
    }

    /// Whether the set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.crls.is_empty()
    }

    /// The status of `cert`, issued by `issuer`, at `now` (Unix seconds) with `skew` seconds
    /// of tolerance (RFC 5280 §6.3), using only CRLs signed by `issuer` itself:
    ///
    /// - CRLs used: signed by `issuer` (same name, signature by its key, cRLSign), current,
    ///   in scope (issuingDistributionPoint against the certificate's distribution points),
    ///   with no unsupported critical extension.
    /// - Revoked when a complete CRL lists the serial (removeFromCRL entries ignored), or a
    ///   delta CRL based on a used complete CRL lists it; a delta's removeFromCRL lifts a
    ///   certificateHold.
    /// - Good when the used complete CRLs together cover every reason; Unknown otherwise.
    ///
    /// [`Verifier::crls`](crate::Verifier::crls) also uses indirect CRLs and CRLs signed by
    /// another key of the issuer, validating the CRL signer's own path to the same root.
    #[must_use]
    pub fn status(
        &self,
        cert: &Certificate,
        issuer: &Certificate,
        now: i64,
        skew: u32,
    ) -> RevocationStatus {
        if cert.issuer().as_der() != issuer.subject().as_der() {
            return RevocationStatus::Unknown;
        }
        self.status_with(cert, now, skew, &mut |c| c.verify_signed_by(issuer).is_ok())
    }

    /// [`status`](Self::status) with the CRL signer check left to `signed`: whether a CRL is
    /// authentic (signed by a key that validates for the CRL's issuer name, with cRLSign).
    pub(crate) fn status_with(
        &self,
        cert: &Certificate,
        now: i64,
        skew: u32,
        signed: &mut dyn FnMut(&Crl) -> bool,
    ) -> RevocationStatus {
        let mut covered = ReasonFlags::default();
        let mut found: Option<RevocationStatus> = None;
        // The complete CRLs used, with their numbers.
        let mut used: Vec<&Crl> = Vec::new();
        for c in self.crls.iter().filter(|c| !c.is_delta()) {
            let Some(reasons) = c.scope(cert) else {
                continue;
            };
            if !c.is_current(now, skew) || !signed(c) {
                continue;
            }
            covered = covered.union(reasons);
            used.push(c);
            if let Some(e) = c.find_for(cert.serial(), cert.issuer()) {
                if e.reason != Some(RevocationReason::RemoveFromCrl) && found.is_none() {
                    found = Some(RevocationStatus::Revoked {
                        time: e.revocation_date,
                        reason: e.reason,
                    });
                }
            }
        }
        if !covered.contains(ReasonFlags::ALL) {
            return found.unwrap_or(RevocationStatus::Unknown);
        }
        // Deltas: the newest one with the same issuer and scope as a used complete CRL, whose
        // base is that CRL or older (base number <= its number) and that is newer than it.
        let base_of = |d: &Crl| {
            used.iter().any(|c| {
                c.issuer == d.issuer
                    && c.idp == d.idp
                    && c.crl_number.as_deref().is_some_and(|n| {
                        d.delta_base
                            .as_deref()
                            .is_some_and(|b| uint_cmp(b, n) != Ordering::Greater)
                            && d.crl_number
                                .as_deref()
                                .is_some_and(|dn| uint_cmp(dn, n) == Ordering::Greater)
                    })
            })
        };
        let mut delta: Option<&Crl> = None;
        for d in self.crls.iter().filter(|c| c.is_delta()) {
            if !base_of(d) || d.scope(cert).is_none() || !d.is_current(now, skew) {
                continue;
            }
            let newer = delta.is_none_or(|x| {
                uint_cmp(
                    d.crl_number.as_deref().unwrap_or_default(),
                    x.crl_number.as_deref().unwrap_or_default(),
                ) == Ordering::Greater
            });
            if newer && signed(d) {
                delta = Some(d);
            }
        }
        if let Some(d) = delta {
            if let Some(e) = d.find_for(cert.serial(), cert.issuer()) {
                if e.reason == Some(RevocationReason::RemoveFromCrl) {
                    if let Some(RevocationStatus::Revoked {
                        reason: Some(RevocationReason::CertificateHold),
                        ..
                    }) = found
                    {
                        found = None;
                    }
                } else {
                    found = Some(RevocationStatus::Revoked {
                        time: e.revocation_date,
                        reason: e.reason,
                    });
                }
            }
        }
        found.unwrap_or(RevocationStatus::Good)
    }
}

/// What to put in a CRL made by [`CrlParams::sign`] (tests and development CAs).
#[derive(Debug, Clone)]
pub struct CrlParams {
    /// thisUpdate, Unix seconds.
    pub this_update: i64,
    /// nextUpdate, Unix seconds.
    pub next_update: Option<i64>,
    /// cRLNumber.
    pub crl_number: u64,
    /// For a delta CRL: the BaseCRLNumber (deltaCRLIndicator, critical).
    pub delta_base: Option<u64>,
    /// The entries.
    pub revoked: Vec<RevokedCertificate>,
    /// issuingDistributionPoint (critical), if any.
    pub issuing_distribution_point: Option<IssuingDistributionPoint>,
}

impl CrlParams {
    /// An empty complete CRL number 1, valid from one hour ago for a week.
    #[must_use]
    pub fn new() -> CrlParams {
        let now = crate::time::now();
        CrlParams {
            this_update: now - 3600,
            next_update: Some(now + 7 * 86_400),
            crl_number: 1,
            delta_base: None,
            revoked: Vec::new(),
            issuing_distribution_point: None,
        }
    }

    /// Adds an entry revoking `cert` since one hour ago.
    #[must_use]
    pub fn revoke(mut self, cert: &Certificate, reason: Option<RevocationReason>) -> Self {
        self.revoked.push(RevokedCertificate {
            serial: cert.serial().to_vec(),
            revocation_date: self.this_update,
            reason,
            invalidity_date: None,
            certificate_issuer: None,
        });
        self
    }

    /// A v2 CRL signed by `issuer_key` for `issuer`.
    pub fn sign(&self, issuer: &Certificate, issuer_key: &PrivateKey) -> Result<Crl, Error> {
        let alg = issuer_key.default_signature_algorithm();
        let alg_id = alg.to_algorithm_identifier();
        let extension = |w: &mut Writer, oid: &[u8], critical: bool, f: &dyn Fn(&mut Writer)| {
            w.sequence(|w| {
                w.oid(oid);
                if critical {
                    w.bool(true);
                }
                let mut v = Writer::new();
                f(&mut v);
                w.octet_string(v.as_bytes());
            });
        };
        let mut w = Writer::new();
        w.sequence(|w| {
            w.small_uint(1);
            w.raw(&alg_id);
            w.raw(issuer.subject().as_der());
            write_time(w, self.this_update);
            if let Some(n) = self.next_update {
                write_time(w, n);
            }
            if !self.revoked.is_empty() {
                w.sequence(|w| {
                    for e in &self.revoked {
                        w.sequence(|w| {
                            w.tlv(tag::INTEGER, &e.serial);
                            write_time(w, e.revocation_date);
                            if e.reason.is_some()
                                || e.invalidity_date.is_some()
                                || e.certificate_issuer.is_some()
                            {
                                w.sequence(|w| {
                                    if let Some(r) = e.reason {
                                        extension(w, ext::REASON_CODE, false, &|w| {
                                            w.tlv(0x0a, &[r.code()]);
                                        });
                                    }
                                    if let Some(t) = e.invalidity_date {
                                        extension(w, ext::INVALIDITY_DATE, false, &|w| {
                                            write_generalized_time(w, t);
                                        });
                                    }
                                    if let Some(names) = &e.certificate_issuer {
                                        extension(w, ext::CERTIFICATE_ISSUER, true, &|w| {
                                            w.sequence(|w| {
                                                for n in names {
                                                    n.write(w);
                                                }
                                            });
                                        });
                                    }
                                });
                            }
                        });
                    }
                });
            }
            w.nested(tag::explicit(0), |w| {
                w.sequence(|w| {
                    if let Some(aki) = issuer.subject_key_id() {
                        extension(w, ext::AUTHORITY_KEY_ID, false, &|w| {
                            w.sequence(|w| w.tlv(tag::implicit(0), aki));
                        });
                    }
                    extension(w, ext::CRL_NUMBER, false, &|w| {
                        w.small_uint(self.crl_number);
                    });
                    if let Some(b) = self.delta_base {
                        extension(w, ext::DELTA_CRL_INDICATOR, true, &|w| w.small_uint(b));
                    }
                    if let Some(idp) = &self.issuing_distribution_point {
                        extension(w, ext::ISSUING_DISTRIBUTION_POINT, true, &|w| {
                            write_idp(w, idp);
                        });
                    }
                });
            });
        });
        let tbs = w.into_vec();
        let sig = issuer_key.sign(alg, &tbs).map_err(Error::Crypto)?;
        let mut w = Writer::new();
        w.sequence(|w| {
            w.raw(&tbs);
            w.raw(&alg_id);
            w.bit_string(&sig);
        });
        Crl::from_der(w.into_vec())
    }
}

impl Default for CrlParams {
    fn default() -> Self {
        CrlParams::new()
    }
}

fn write_idp(w: &mut Writer, idp: &IssuingDistributionPoint) {
    w.sequence(|w| {
        if let Some(rdn) = &idp.relative_name {
            // [0] { [1] IMPLICIT RelativeDistinguishedName }: re-tag the SET's contents.
            let mut rr = Reader::new(rdn);
            if let Ok((_, c, _)) = rr.read_tlv() {
                w.nested(tag::explicit(0), |w| w.tlv(tag::explicit(1), c));
            }
        } else if !idp.full_name.is_empty() {
            w.nested(tag::explicit(0), |w| {
                w.nested(tag::explicit(0), |w| {
                    for n in &idp.full_name {
                        n.write(w);
                    }
                });
            });
        }
        for (n, yes) in [(1, idp.only_user_certs), (2, idp.only_ca_certs)] {
            if yes {
                w.tlv(tag::implicit(n), &[0xff]);
            }
        }
        if let Some(r) = idp.only_some_reasons {
            let (bytes, nbits) = r.to_bits();
            let mut bw = Writer::new();
            bw.bit_string_bits(&bytes, nbits);
            let v = bw.into_vec();
            // Re-tag the BIT STRING as [3] IMPLICIT.
            let mut rr = Reader::new(&v);
            if let Ok((_, c, _)) = rr.read_tlv() {
                w.tlv(tag::implicit(3), c);
            }
        }
        for (n, yes) in [(4, idp.indirect_crl), (5, idp.only_attribute_certs)] {
            if yes {
                w.tlv(tag::implicit(n), &[0xff]);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crl_size_is_bounded() {
        assert!(matches!(
            Crl::from_der(vec![0; MAX_CRL_LEN + 1]),
            Err(Error::Encoding)
        ));
        let mut set = CrlSet::new();
        assert!(matches!(
            set.add_der(vec![0; MAX_CRL_LEN + 1]),
            Err(Error::Encoding)
        ));
    }
}
