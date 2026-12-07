//! ML-KEM-768 known-answer tests, vendored under `tests/data/`:
//!
//! - NIST ACVP (usnistgov/ACVP-Server, `ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203`,
//!   the internal projections, ML-KEM-768 groups only): key generation from `d` and `z`,
//!   encapsulation with `m`, decapsulation (valid and modified ciphertexts), and the
//!   decapsulation-key (hash) and encapsulation-key (modulus) checks.
//! - Wycheproof (C2SP/wycheproof `testvectors_v1/mlkem_768_*`): key generation from a seed,
//!   decapsulation including implicit rejection and the malleable-ciphertext cases, encapsulation
//!   with unreduced, short and long keys, and FIPS 203's expanded decapsulation keys with wrong
//!   lengths, a corrupted hash or a corrupted embedded encapsulation key.

mod common;

use akio_crypto::mlkem768::{DecapsulationKey, EncapsulationKey, SEED_LEN};
use common::{Json, parse_json, wycheproof};

fn seed(d: &[u8], z: &[u8]) -> [u8; SEED_LEN] {
    let mut s = [0u8; SEED_LEN];
    s[..32].copy_from_slice(d);
    s[32..].copy_from_slice(z);
    s
}

fn acvp(name: &str) -> Vec<(Json, Json)> {
    let j = parse_json(&common::data(name));
    let mut out = Vec::new();
    for g in j.get("testGroups").arr() {
        assert_eq!(g.get("parameterSet").str(), "ML-KEM-768");
        for t in g.get("tests").arr() {
            out.push((g.clone(), t.clone()));
        }
    }
    out
}

fn passed(t: &Json) -> bool {
    matches!(t.get("testPassed"), Json::Bool(true))
}

#[test]
fn acvp_keygen() {
    let mut n = 0;
    for (_, t) in acvp("acvp_mlkem768_keygen.json") {
        let dk = DecapsulationKey::from_seed(&seed(&t.get("d").hex(), &t.get("z").hex()));
        let id = t.get("tcId").num();
        assert_eq!(
            dk.encapsulation_key().as_bytes().to_vec(),
            t.get("ek").hex(),
            "ek, tcId {id}"
        );
        assert_eq!(dk.to_bytes(), t.get("dk").hex(), "dk, tcId {id}");
        n += 1;
    }
    assert_eq!(n, 25);
}

#[test]
fn acvp_encap_decap() {
    let mut seen = [0usize; 4];
    for (g, t) in acvp("acvp_mlkem768_encap_decap.json") {
        let id = t.get("tcId").num();
        match g.get("function").str() {
            "encapsulation" => {
                let ek = EncapsulationKey::from_bytes(&t.get("ek").hex()).unwrap();
                let m: [u8; 32] = t.get("m").hex().try_into().unwrap();
                let (c, k) = ek.encapsulate_with(&m);
                assert_eq!(c.to_vec(), t.get("c").hex(), "c, tcId {id}");
                assert_eq!(k.to_vec(), t.get("k").hex(), "k, tcId {id}");
                // And back, with the expanded key.
                let dk = DecapsulationKey::from_bytes(&t.get("dk").hex()).unwrap();
                assert_eq!(dk.decapsulate(&c).unwrap(), k);
                seen[0] += 1;
            }
            "decapsulation" => {
                // A modified ciphertext (testPassed false) yields the implicit-rejection secret,
                // which is the expected `k` either way.
                let dk = DecapsulationKey::from_bytes(&t.get("dk").hex()).unwrap();
                let k = dk.decapsulate(&t.get("c").hex()).unwrap();
                assert_eq!(k.to_vec(), t.get("k").hex(), "k, tcId {id}");
                seen[1] += 1;
            }
            "decapsulationKeyCheck" => {
                let ok = DecapsulationKey::from_bytes(&t.get("dk").hex()).is_ok();
                assert_eq!(ok, passed(&t), "dk check, tcId {id}");
                seen[2] += 1;
            }
            "encapsulationKeyCheck" => {
                let ok = EncapsulationKey::from_bytes(&t.get("ek").hex()).is_ok();
                assert_eq!(ok, passed(&t), "ek check, tcId {id}");
                seen[3] += 1;
            }
            f => panic!("unknown function {f}"),
        }
    }
    assert_eq!(seen, [25, 10, 10, 10]);
}

/// Counts of valid and invalid Wycheproof cases a test went through.
#[derive(Debug, Default)]
struct Count {
    valid: usize,
    invalid: usize,
}

impl Count {
    fn add(&mut self, t: &Json) -> bool {
        let valid = t.get("result").str() == "valid";
        if valid {
            self.valid += 1;
        } else {
            self.invalid += 1;
        }
        valid
    }
}

#[test]
fn wycheproof_keygen_seed() {
    let mut c = Count::default();
    for (_, t) in wycheproof("wycheproof_mlkem_768_keygen_seed_test.json") {
        assert!(c.add(&t));
        let s: [u8; SEED_LEN] = t.get("seed").hex().try_into().unwrap();
        let dk = DecapsulationKey::from_seed(&s);
        let id = t.get("tcId").num();
        assert_eq!(
            dk.encapsulation_key().as_bytes().to_vec(),
            t.get("ek").hex(),
            "tcId {id}"
        );
        assert_eq!(dk.to_bytes(), t.get("dk").hex(), "tcId {id}");
    }
    assert_eq!(c.valid, 100);
}

#[test]
fn wycheproof_decaps() {
    let mut c = Count::default();
    for (_, t) in wycheproof("wycheproof_mlkem_768_test.json") {
        let valid = c.add(&t);
        let id = t.get("tcId").num();
        let s = t.get("seed").hex();
        // A seed of the wrong length cannot make a key.
        let Ok(s) = <[u8; SEED_LEN]>::try_from(s) else {
            assert!(!valid, "tcId {id}");
            continue;
        };
        let dk = DecapsulationKey::from_seed(&s);
        assert_eq!(
            dk.encapsulation_key().as_bytes().to_vec(),
            t.get("ek").hex(),
            "tcId {id}"
        );
        match dk.decapsulate(&t.get("c").hex()) {
            Ok(k) => {
                assert!(valid, "tcId {id} accepted");
                assert_eq!(k.to_vec(), t.get("K").hex(), "tcId {id}");
            }
            Err(_) => assert!(!valid, "tcId {id} refused"),
        }
    }
    assert!(c.valid >= 150 && c.invalid >= 40, "{c:?}");
}

#[test]
fn wycheproof_encaps() {
    let mut c = Count::default();
    for (_, t) in wycheproof("wycheproof_mlkem_768_encaps_test.json") {
        let valid = c.add(&t);
        let id = t.get("tcId").num();
        let m: [u8; 32] = t.get("m").hex().try_into().unwrap();
        match EncapsulationKey::from_bytes(&t.get("ek").hex()) {
            Ok(ek) => {
                assert!(valid, "tcId {id} accepted");
                let (ct, k) = ek.encapsulate_with(&m);
                assert_eq!(ct.to_vec(), t.get("c").hex(), "tcId {id}");
                assert_eq!(k.to_vec(), t.get("K").hex(), "tcId {id}");
            }
            Err(_) => assert!(!valid, "tcId {id} refused"),
        }
    }
    assert!(c.valid >= 130 && c.invalid >= 130, "{c:?}");
}

#[test]
fn wycheproof_expanded_decaps() {
    let mut c = Count::default();
    for (_, t) in wycheproof("wycheproof_mlkem_768_semi_expanded_decaps_test.json") {
        let valid = c.add(&t);
        let id = t.get("tcId").num();
        let got = DecapsulationKey::from_bytes(&t.get("dk").hex())
            .and_then(|dk| dk.decapsulate(&t.get("c").hex()));
        match got {
            Ok(k) => {
                assert!(valid, "tcId {id} accepted");
                assert_eq!(k.to_vec(), t.get("K").hex(), "tcId {id}");
            }
            Err(_) => assert!(!valid, "tcId {id} refused"),
        }
    }
    assert_eq!((c.valid, c.invalid), (3, 6));
}
