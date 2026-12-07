//! ML-KEM-768 against RustCrypto's `ml-kem` (an independent FIPS 203 implementation): the same
//! keys from the same seeds, the same ciphertexts and secrets from the same randomness, the same
//! implicit-rejection secrets for tampered ciphertexts, and interoperation both ways.

use akio_crypto::mlkem768::{CIPHERTEXT_LEN, DecapsulationKey, EncapsulationKey, SEED_LEN};
use akio_crypto::rand::ChaChaRng;
use ml_kem::kem::Decapsulate;
use ml_kem::{B32, EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768};

type TheirDk = <MlKem768 as KemCore>::DecapsulationKey;
type TheirEk = <MlKem768 as KemCore>::EncapsulationKey;

#[test]
fn matches_ml_kem() {
    let mut rng = ChaChaRng::from_seed([42; 32]);
    for round in 0..200 {
        let mut seed = [0u8; SEED_LEN];
        rng.fill(&mut seed);
        let (d, z) = seed.split_at(32);
        let (their_dk, their_ek) = MlKem768::generate_deterministic(
            &B32::try_from(d).unwrap(),
            &B32::try_from(z).unwrap(),
        );
        let ours = DecapsulationKey::from_seed(&seed);
        assert_eq!(
            ours.encapsulation_key().as_bytes()[..],
            their_ek.as_bytes()[..],
            "ek, round {round}"
        );
        assert_eq!(
            ours.to_bytes()[..],
            their_dk.as_bytes()[..],
            "dk, round {round}"
        );

        // Deterministic encapsulation: identical ciphertext and secret.
        let mut m = [0u8; 32];
        rng.fill(&mut m);
        let (ct, k) = ours.encapsulation_key().encapsulate_with(&m);
        let (their_ct, their_k) = their_ek
            .encapsulate_deterministic(&B32::try_from(&m[..]).unwrap())
            .unwrap();
        assert_eq!(ct[..], their_ct[..], "ct, round {round}");
        assert_eq!(k[..], their_k[..], "k, round {round}");
        assert_eq!(ours.decapsulate(&ct).unwrap(), k);

        // Tampered ciphertext: both reject implicitly to the same J(z ‖ c).
        let mut bad = ct;
        let i = (rng.next_u32() as usize) % CIPHERTEXT_LEN;
        bad[i] ^= 1 << (rng.next_u32() % 8);
        let their_bad = ml_kem::Ciphertext::<MlKem768>::try_from(&bad[..]).unwrap();
        let theirs = their_dk.decapsulate(&their_bad).unwrap();
        let mine = ours.decapsulate(&bad).unwrap();
        assert_eq!(mine[..], theirs[..], "rejection, round {round}");
        assert_ne!(mine, k);

        // Their encapsulation (fresh randomness), our decapsulation, and the other way round.
        let mut m = [0u8; 32];
        akio_crypto::rand::fill_random(&mut m).unwrap();
        let (their_ct, their_k) = their_ek
            .encapsulate_deterministic(&B32::try_from(&m[..]).unwrap())
            .unwrap();
        assert_eq!(ours.decapsulate(&their_ct[..]).unwrap()[..], their_k[..]);
        let ek = EncapsulationKey::from_bytes(&their_ek.as_bytes()[..]).unwrap();
        let (ct, k) = ek.encapsulate().unwrap();
        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(&ct[..]).unwrap();
        assert_eq!(their_dk.decapsulate(&ct).unwrap()[..], k[..]);

        // Their expanded decapsulation key decodes to the same key.
        let dk = DecapsulationKey::from_bytes(&their_dk.as_bytes()[..]).unwrap();
        assert_eq!(dk.to_bytes(), ours.to_bytes());
        let _ = TheirEk::from_bytes(&their_ek.as_bytes());
        let _ = TheirDk::from_bytes(&their_dk.as_bytes());
    }
}
