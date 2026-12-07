#![no_main]
//! ML-KEM-768 (akio-crypto `mlkem768`) against RustCrypto's `ml-kem`: key generation from the
//! input's seed, encapsulation with its randomness, decapsulation of an arbitrary ciphertext
//! (implicit rejection included), and the encapsulation-key checks on arbitrary bytes. SHA3-256
//! and SHA3-512 against the `sha3` crate on the same input.

use akio_crypto::hash::{Sha3_256, Sha3_512};
use akio_crypto::mlkem768::{
    CIPHERTEXT_LEN, DecapsulationKey, ENCAPSULATION_KEY_LEN, EncapsulationKey,
};
use ml_kem::kem::Decapsulate;
use ml_kem::{B32, EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768};
use sha3::Digest as _;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    assert_eq!(Sha3_256::digest(data)[..], sha3::Sha3_256::digest(data)[..]);
    assert_eq!(Sha3_512::digest(data)[..], sha3::Sha3_512::digest(data)[..]);

    // seed (64) ‖ m (32) ‖ the rest: a ciphertext or an encapsulation key to try.
    let Some((seed, rest)) = data.split_first_chunk::<64>() else {
        return;
    };
    let Some((m, rest)) = rest.split_first_chunk::<32>() else {
        return;
    };
    let ours = DecapsulationKey::from_seed(seed);
    let (dk, ek) = MlKem768::generate_deterministic(
        &B32::try_from(&seed[..32]).unwrap(),
        &B32::try_from(&seed[32..]).unwrap(),
    );
    assert_eq!(ours.encapsulation_key().as_bytes()[..], ek.as_bytes()[..]);
    let (ct, k) = ours.encapsulation_key().encapsulate_with(m);
    let (their_ct, their_k) = ek.encapsulate_deterministic(&B32::from(*m)).unwrap();
    assert_eq!(ct[..], their_ct[..]);
    assert_eq!(k[..], their_k[..]);

    // An arbitrary ciphertext: the rest, padded or cut to length, over the real one.
    let mut c = ct;
    for (o, b) in c.iter_mut().zip(rest) {
        *o ^= b;
    }
    let theirs = dk
        .decapsulate(&ml_kem::Ciphertext::<MlKem768>::try_from(&c[..]).unwrap())
        .unwrap();
    assert_eq!(ours.decapsulate(&c).unwrap()[..], theirs[..]);
    if rest.len() != CIPHERTEXT_LEN {
        assert!(ours.decapsulate(rest).is_err());
    }

    // Arbitrary encapsulation-key bytes: accepted exactly when every 12-bit coefficient is
    // below q; an accepted key round-trips and encapsulates as `ml-kem` does.
    match EncapsulationKey::from_bytes(rest) {
        Ok(k) => {
            assert_eq!(&k.as_bytes()[..], rest);
            let theirs =
                <MlKem768 as KemCore>::EncapsulationKey::from_bytes(rest.try_into().unwrap());
            assert_eq!(theirs.as_bytes()[..], rest[..]);
            let (a, ka) = k.encapsulate_with(m);
            let (b, kb) = theirs.encapsulate_deterministic(&B32::from(*m)).unwrap();
            assert_eq!(
                (a[..].to_vec(), ka[..].to_vec()),
                (b[..].to_vec(), kb[..].to_vec())
            );
        }
        Err(_) => {
            let ok_len = rest.len() == ENCAPSULATION_KEY_LEN;
            let all_below_q = rest[..1152.min(rest.len())].chunks_exact(3).all(|t| {
                let a = u16::from(t[0]) | (u16::from(t[1] & 0x0f) << 8);
                let b = u16::from(t[1] >> 4) | (u16::from(t[2]) << 4);
                a < 3329 && b < 3329
            });
            assert!(!(ok_len && all_below_q), "a valid key refused");
        }
    }
});
