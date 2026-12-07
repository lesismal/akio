//! Key exchange groups (RFC 8446 section 4.2.7, RFC 8422) and ephemeral key shares, with the
//! post-quantum hybrid X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem), TLS 1.3 only.

use akio_crypto::{mlkem768, p256, p384, p521, x448, x25519};

use super::alert::{Alert, Fatal};

/// A named group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    /// X25519MLKEM768: ML-KEM-768 (FIPS 203) and X25519 combined (draft-ietf-tls-ecdhe-mlkem),
    /// TLS 1.3 only; offered first by default (ADR-245).
    X25519MlKem768,
    /// X25519.
    X25519,
    /// secp256r1 (P-256).
    Secp256r1,
    /// secp384r1 (P-384).
    Secp384r1,
    /// X448 (RFC 7748; offered after the 256- and 384-bit groups by default).
    X448,
    /// secp521r1 (P-521; offered last by default, ADR-049).
    Secp521r1,
}

impl Group {
    /// The IANA code.
    pub fn id(self) -> u16 {
        match self {
            Group::X25519MlKem768 => 0x11ec,
            Group::X25519 => 0x001d,
            Group::Secp256r1 => 0x0017,
            Group::Secp384r1 => 0x0018,
            Group::X448 => 0x001e,
            Group::Secp521r1 => 0x0019,
        }
    }

    /// From the IANA code.
    pub fn from_id(id: u16) -> Option<Group> {
        match id {
            0x11ec => Some(Group::X25519MlKem768),
            0x001d => Some(Group::X25519),
            0x0017 => Some(Group::Secp256r1),
            0x0018 => Some(Group::Secp384r1),
            0x001e => Some(Group::X448),
            0x0019 => Some(Group::Secp521r1),
            _ => None,
        }
    }

    /// A hybrid (post-quantum) group: TLS 1.3 only, never in TLS 1.2's ECDHE.
    pub fn is_hybrid(self) -> bool {
        matches!(self, Group::X25519MlKem768)
    }

    /// Generates an ephemeral key pair (the client's side for a KEM).
    pub(crate) fn generate(self) -> Result<KeyShare, Fatal> {
        let err = |_| Fatal::new(Alert::InternalError, "no randomness for a key share");
        Ok(match self {
            Group::X25519MlKem768 => KeyShare::X25519MlKem768(
                Box::new(mlkem768::DecapsulationKey::generate().map_err(err)?),
                x25519::PrivateKey::generate().map_err(err)?,
            ),
            Group::X25519 => KeyShare::X25519(x25519::PrivateKey::generate().map_err(err)?),
            Group::Secp256r1 => KeyShare::P256(p256::SecretKey::generate().map_err(err)?),
            Group::Secp384r1 => KeyShare::P384(p384::SecretKey::generate().map_err(err)?),
            Group::X448 => KeyShare::X448(x448::PrivateKey::generate().map_err(err)?),
            Group::Secp521r1 => KeyShare::P521(p521::SecretKey::generate().map_err(err)?),
        })
    }

    /// The server's answer to the client's share `peer`: its own share and the shared secret.
    /// For a Diffie-Hellman group, a fresh key pair and the agreement; for X25519MLKEM768, an
    /// encapsulation to the client's ML-KEM key (ciphertext ‖ X25519 public key, secret
    /// ML-KEM ‖ X25519, draft-ietf-tls-ecdhe-mlkem section 3). A malformed share is an
    /// `illegal_parameter`.
    pub(crate) fn respond(self, peer: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Fatal> {
        if self != Group::X25519MlKem768 {
            let share = self.generate()?;
            let shared = share.agree(peer)?;
            return Ok((share.public(), shared));
        }
        let (ek, x) = split_hybrid(peer, mlkem768::ENCAPSULATION_KEY_LEN)?;
        let ek = mlkem768::EncapsulationKey::from_bytes(ek).map_err(|_| bad_share())?;
        let (ct, ss) = ek
            .encapsulate()
            .map_err(|_| Fatal::new(Alert::InternalError, "no randomness for a key share"))?;
        let xk = x25519::PrivateKey::generate()
            .map_err(|_| Fatal::new(Alert::InternalError, "no randomness for a key share"))?;
        let xs = xk.diffie_hellman(&x).map_err(|_| bad_share())?;
        let mut public = Vec::with_capacity(HYBRID_SERVER_SHARE_LEN);
        public.extend_from_slice(&ct);
        public.extend_from_slice(&xk.public_key());
        let mut shared = Vec::with_capacity(64);
        shared.extend_from_slice(&ss);
        shared.extend_from_slice(&xs);
        Ok((public, shared))
    }
}

/// The client's X25519MLKEM768 share: the ML-KEM-768 encapsulation key, then X25519.
pub(crate) const HYBRID_CLIENT_SHARE_LEN: usize = mlkem768::ENCAPSULATION_KEY_LEN + 32;
/// The server's: the ML-KEM-768 ciphertext, then X25519.
pub(crate) const HYBRID_SERVER_SHARE_LEN: usize = mlkem768::CIPHERTEXT_LEN + 32;

fn bad_share() -> Fatal {
    Fatal::new(Alert::IllegalParameter, "invalid key share")
}

/// Splits a hybrid share of exactly `first + 32` bytes into its ML-KEM part and X25519 key.
fn split_hybrid(share: &[u8], first: usize) -> Result<(&[u8], [u8; 32]), Fatal> {
    if share.len() != first + 32 {
        return Err(bad_share());
    }
    let (a, b) = share.split_at(first);
    let x: [u8; 32] = b.try_into().map_err(|_| bad_share())?;
    Ok((a, x))
}

/// Default groups, in preference order: the post-quantum hybrid first (ADR-245).
pub(crate) const DEFAULT_GROUPS: &[Group] = &[
    Group::X25519MlKem768,
    Group::X25519,
    Group::Secp256r1,
    Group::Secp384r1,
    Group::X448,
    Group::Secp521r1,
];

/// An ephemeral private key.
pub(crate) enum KeyShare {
    X25519MlKem768(Box<mlkem768::DecapsulationKey>, x25519::PrivateKey),
    X25519(x25519::PrivateKey),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
    X448(x448::PrivateKey),
    P521(p521::SecretKey),
}

impl KeyShare {
    pub(crate) fn group(&self) -> Group {
        match self {
            KeyShare::X25519MlKem768(..) => Group::X25519MlKem768,
            KeyShare::X25519(_) => Group::X25519,
            KeyShare::P256(_) => Group::Secp256r1,
            KeyShare::P384(_) => Group::Secp384r1,
            KeyShare::X448(_) => Group::X448,
            KeyShare::P521(_) => Group::Secp521r1,
        }
    }

    /// The public value as sent on the wire (raw X25519 / X448, uncompressed SEC1 points; for
    /// X25519MLKEM768 the encapsulation key, then the X25519 key).
    pub(crate) fn public(&self) -> Vec<u8> {
        match self {
            KeyShare::X25519MlKem768(dk, x) => {
                let mut v = Vec::with_capacity(HYBRID_CLIENT_SHARE_LEN);
                v.extend_from_slice(dk.encapsulation_key().as_bytes());
                v.extend_from_slice(&x.public_key());
                v
            }
            KeyShare::X25519(k) => k.public_key().to_vec(),
            KeyShare::P256(k) => k.public_key().to_uncompressed(),
            KeyShare::P384(k) => k.public_key().to_uncompressed(),
            KeyShare::X448(k) => k.public_key().to_vec(),
            KeyShare::P521(k) => k.public_key().to_uncompressed(),
        }
    }

    /// The shared secret with the peer's public value (for X25519MLKEM768, the server's
    /// ciphertext ‖ X25519 key: decapsulation); a malformed or invalid value is an
    /// `illegal_parameter`.
    pub(crate) fn agree(&self, peer: &[u8]) -> Result<Vec<u8>, Fatal> {
        let bad = bad_share;
        match self {
            KeyShare::X25519MlKem768(dk, x) => {
                let (ct, xp) = split_hybrid(peer, mlkem768::CIPHERTEXT_LEN)?;
                let ss = dk.decapsulate(ct).map_err(|_| bad())?;
                let xs = x.diffie_hellman(&xp).map_err(|_| bad())?;
                let mut shared = Vec::with_capacity(64);
                shared.extend_from_slice(&ss);
                shared.extend_from_slice(&xs);
                Ok(shared)
            }
            KeyShare::X25519(k) => {
                let p: [u8; 32] = peer.try_into().map_err(|_| bad())?;
                k.diffie_hellman(&p).map(|s| s.to_vec()).map_err(|_| bad())
            }
            KeyShare::P256(k) => {
                if peer.len() != 65 || peer[0] != 4 {
                    return Err(bad());
                }
                let p = p256::PublicKey::from_sec1(peer).map_err(|_| bad())?;
                Ok(k.diffie_hellman(&p).to_vec())
            }
            KeyShare::P384(k) => {
                if peer.len() != 97 || peer[0] != 4 {
                    return Err(bad());
                }
                let p = p384::PublicKey::from_sec1(peer).map_err(|_| bad())?;
                Ok(k.diffie_hellman(&p).to_vec())
            }
            KeyShare::X448(k) => {
                let p: [u8; 56] = peer.try_into().map_err(|_| bad())?;
                k.diffie_hellman(&p).map(|s| s.to_vec()).map_err(|_| bad())
            }
            KeyShare::P521(k) => {
                if peer.len() != 133 || peer[0] != 4 {
                    return Err(bad());
                }
                let p = p521::PublicKey::from_sec1(peer).map_err(|_| bad())?;
                Ok(k.diffie_hellman(&p).to_vec())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agreement() {
        for g in DEFAULT_GROUPS {
            assert_eq!(Group::from_id(g.id()), Some(*g));
            let a = g.generate().unwrap();
            assert_eq!(a.group(), *g);
            // The server's side: respond to the client's share.
            let (public, shared) = g.respond(&a.public()).unwrap();
            assert_eq!(a.agree(&public).unwrap(), shared);
            assert!(g.respond(&[]).is_err());
            if g.is_hybrid() {
                continue;
            }
            let b = g.generate().unwrap();
            assert_eq!(a.agree(&b.public()).unwrap(), b.agree(&a.public()).unwrap());
            assert!(a.agree(&[]).is_err());
            let mut bad = b.public();
            bad[0] ^= 0xff;
            if !matches!(*g, Group::X25519 | Group::X448) {
                assert!(a.agree(&bad).is_err());
            }
        }
        // The all-zero X25519 point gives a zero shared secret: refused.
        let a = Group::X25519.generate().unwrap();
        assert!(a.agree(&[0; 32]).is_err());
        let a = Group::X448.generate().unwrap();
        assert!(a.agree(&[0; 56]).is_err());
        assert!(a.agree(&[0; 32]).is_err());
        assert!(Group::from_id(0x001a).is_none());
        // A compressed P-521 point is refused (TLS 1.3 key shares are uncompressed).
        let a = Group::Secp521r1.generate().unwrap();
        let b = p521::SecretKey::generate().unwrap().public_key();
        assert!(a.agree(&b.to_compressed()).is_err());
        assert_eq!(a.agree(&b.to_uncompressed()).unwrap().len(), 66);
    }

    #[test]
    fn hybrid() {
        let g = Group::X25519MlKem768;
        assert_eq!(g.id(), 0x11ec);
        assert!(g.is_hybrid() && !Group::X25519.is_hybrid());
        let client = g.generate().unwrap();
        let share = client.public();
        assert_eq!(share.len(), HYBRID_CLIENT_SHARE_LEN);
        assert_eq!(share.len(), 1216);
        let (public, shared) = g.respond(&share).unwrap();
        assert_eq!(public.len(), HYBRID_SERVER_SHARE_LEN);
        assert_eq!(public.len(), 1120);
        assert_eq!(shared.len(), 64);
        let KeyShare::X25519MlKem768(dk, x) = &client else {
            panic!("not hybrid");
        };
        // The secret is ML-KEM's, then X25519's (draft-ietf-tls-ecdhe-mlkem section 3).
        assert_eq!(shared[..32], dk.decapsulate(&public[..1088]).unwrap());
        let xp: [u8; 32] = public[1088..].try_into().unwrap();
        assert_eq!(shared[32..], x.diffie_hellman(&xp).unwrap());
        assert_eq!(client.agree(&public).unwrap(), shared);
        // Wrong lengths, either side.
        for n in [0, 32, 1120, 1184, 1215] {
            assert!(g.respond(&share[..n]).is_err(), "{n}");
        }
        let mut long = share.clone();
        long.push(0);
        assert!(g.respond(&long).is_err());
        for n in [0, 32, 1088, 1119] {
            assert!(client.agree(&public[..n]).is_err(), "{n}");
        }
        let mut long = public.clone();
        long.push(0);
        assert!(client.agree(&long).is_err());
        // An encapsulation key with a coefficient ≥ q, an all-zero X25519 key: refused.
        let mut bad = share.clone();
        bad[0] = 0xff;
        bad[1] |= 0x0f;
        assert!(g.respond(&bad).is_err());
        let mut bad = share;
        bad[1184..].fill(0);
        assert!(g.respond(&bad).is_err());
        let mut bad = public.clone();
        bad[1088..].fill(0);
        assert!(client.agree(&bad).is_err());
        // A tampered ciphertext: no error here (implicit rejection), a different secret.
        let mut bad = public;
        bad[5] ^= 1;
        assert_ne!(client.agree(&bad).unwrap(), shared);
    }
}
