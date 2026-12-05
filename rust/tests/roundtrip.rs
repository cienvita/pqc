//! Build smoke test. Conformance is checked by spec/tests/conformance.py.

use pqc::mldsa::{self, Error, ML_DSA_44, ML_DSA_65, ML_DSA_87};

#[test]
fn sign_then_verify_round_trips() {
    for p in [&ML_DSA_44, &ML_DSA_65, &ML_DSA_87] {
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let mut pk = vec![0; p.public_key_bytes()];
        let mut sk = vec![0; p.private_key_bytes()];
        let mut sig = vec![0; p.signature_bytes()];
        mldsa::generate_key(p, &seed, &mut pk, &mut sk).unwrap();
        mldsa::sign(p, &sk, b"round trip", b"ctx", &[0; 32], &mut sig).unwrap();

        assert!(mldsa::verify(p, &pk, b"round trip", b"ctx", &sig), "{}", p.name());
        assert!(!mldsa::verify(p, &pk, b"round trip!", b"ctx", &sig));
        assert!(!mldsa::verify(p, &pk, b"round trip", b"", &sig));
        assert!(!mldsa::verify(p, &pk, b"round trip", b"ctx", &sig[1..]));
        let mid = sig.len() / 2;
        sig[mid] ^= 1;
        assert!(!mldsa::verify(p, &pk, b"round trip", b"ctx", &sig));

        assert_eq!(mldsa::sign(p, &sk, b"", &[0; 256], &[0; 32], &mut sig), Err(Error::Context));
        assert_eq!(mldsa::sign(p, &sk[1..], b"", b"", &[0; 32], &mut sig), Err(Error::Length));
        sk[128..160].fill(0xFF);
        assert_eq!(mldsa::sign(p, &sk, b"", b"", &[0; 32], &mut sig), Err(Error::MalformedKey));
    }
}
