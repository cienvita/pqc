//! Inputs that FIPS 204 requires to be rejected, built by altering one field
//! of a valid signature or key, and the properties of signing that do not
//! need a known answer.

use pqc::mldsa::{self, Error, ML_DSA_44, ML_DSA_65, ML_DSA_87, Params};

/// A parameter set with the values of FIPS 204 table 1 that the tests need.
struct Set {
    p: &'static Params,
    k: usize,
    l: usize,
    eta: u8,
    omega: usize,
}

const SETS: [Set; 3] = [
    Set { p: &ML_DSA_44, k: 4, l: 4, eta: 2, omega: 80 },
    Set { p: &ML_DSA_65, k: 6, l: 5, eta: 4, omega: 55 },
    Set { p: &ML_DSA_87, k: 8, l: 7, eta: 2, omega: 75 },
];

const DETERMINISTIC: [u8; 32] = [0; 32];

fn generate(p: &Params, n: u8) -> (Vec<u8>, Vec<u8>) {
    let seed: [u8; 32] = core::array::from_fn(|i| n.wrapping_mul(31).wrapping_add(i as u8));
    let mut pk = vec![0; p.public_key_bytes()];
    let mut sk = vec![0; p.private_key_bytes()];
    mldsa::generate_key(p, &seed, &mut pk, &mut sk).unwrap();
    (pk, sk)
}

fn sign(p: &Params, sk: &[u8], msg: &[u8], ctx: &[u8], rnd: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let mut sig = vec![0; p.signature_bytes()];
    mldsa::sign(p, sk, msg, ctx, rnd, &mut sig).map(|()| sig)
}

#[test]
fn deterministic_signing_is_repeatable_and_rnd_changes_the_signature() {
    for set in &SETS {
        let (_, sk) = generate(set.p, 3);
        let msg = [0; 100];
        let first = sign(set.p, &sk, &msg, b"", &DETERMINISTIC).unwrap();
        assert_eq!(first, sign(set.p, &sk, &msg, b"", &DETERMINISTIC).unwrap());
        assert_ne!(first, sign(set.p, &sk, &msg, b"", &[1; 32]).unwrap());
    }
}

#[test]
fn any_flipped_signature_bit_region_fails_verification() {
    for set in &SETS {
        let p = set.p;
        let (pk, sk) = generate(p, 4);
        let (other_pk, _) = generate(p, 5);
        let sig = sign(p, &sk, b"tamper", b"", &DETERMINISTIC).unwrap();
        assert!(mldsa::verify(p, &pk, b"tamper", b"", &sig));
        assert!(!mldsa::verify(p, &other_pk, b"tamper", b"", &sig));

        for i in (0..sig.len()).step_by(17) {
            let mut bad = sig.clone();
            bad[i] ^= 0x01;
            assert!(!mldsa::verify(p, &pk, b"tamper", b"", &bad), "{} byte {i}", p.name());
        }
        assert!(!mldsa::verify(p, &pk, b"tamper", b"", &sig[..sig.len() - 1]));
    }
}

/// A signature with two hints in one polynomial, its message, and that
/// polynomial and where its indices start.
fn sign_with_two_hints_in_one_polynomial(set: &Set, sk: &[u8]) -> (Vec<u8>, [u8; 1], usize, usize) {
    let hints = set.p.signature_bytes() - (set.omega + set.k);
    for n in 0..100 {
        let sig = sign(set.p, sk, &[n], b"", &DETERMINISTIC).unwrap();
        let mut start = 0;
        for poly in 0..set.k {
            let end = usize::from(sig[hints + set.omega + poly]);
            if end - start >= 2 {
                return (sig, [n], poly, start);
            }
            start = end;
        }
    }
    panic!("no signature with two hints in one polynomial");
}

// HintBitUnpack, FIPS 204 algorithm 21, returns an error in three places and
// each has to hold for signatures to be strongly unforgeable.
#[test]
fn verify_rejects_each_kind_of_malformed_hint() {
    for set in &SETS {
        let (p, k, omega) = (set.p, set.k, set.omega);
        let (pk, sk) = generate(p, 30);
        let (sig, msg, poly, start) = sign_with_two_hints_in_one_polynomial(set, &sk);
        let hints = p.signature_bytes() - (omega + k);
        let total = usize::from(sig[hints + omega + k - 1]);
        assert!(mldsa::verify(p, &pk, &msg, b"", &sig));
        let rejected = |bad: &[u8], what: &str| {
            assert!(!mldsa::verify(p, &pk, &msg, b"", bad), "{}: {what}", p.name());
        };

        let mut bad = sig.clone();
        bad.swap(hints + start, hints + start + 1);
        rejected(&bad, "indices in decreasing order");

        let mut bad = sig.clone();
        bad[hints + start + 1] = bad[hints + start];
        rejected(&bad, "repeated index");

        let mut bad = sig.clone();
        bad[hints + omega + k - 1] = omega as u8 + 1;
        rejected(&bad, "count above omega");

        let mut bad = sig.clone();
        bad[hints + omega + poly] = start as u8 + 2;
        for i in poly + 1..k {
            bad[hints + omega + i] = start as u8 + 1;
        }
        rejected(&bad, "count that decreases");

        assert!(total < omega, "the signature needs unused hint bytes for this check");
        let mut bad = sig.clone();
        bad[hints + total] = 1;
        rejected(&bad, "non-zero padding");

        let mut bad = sig.clone();
        bad[hints + omega - 1] = 255;
        rejected(&bad, "non-zero last padding byte");
    }
}

// Not required by FIPS 204; spec/README.md records that every implementation
// here refuses a private key whose s1 or s2 coefficients are out of range.
#[test]
fn sign_rejects_a_private_key_with_out_of_range_coefficients() {
    const SECRET_OFFSET: usize = 32 + 32 + 64;
    for set in &SETS {
        let p = set.p;
        let (_, sk) = generate(p, 31);
        let eta_bits = if set.eta == 2 { 3 } else { 4 };
        let size = 32 * eta_bits;
        let all_ones = (1u8 << eta_bits) - 1;
        let refused = |bad: &[u8]| {
            assert_eq!(sign(p, bad, &[0; 8], b"", &DETERMINISTIC), Err(Error::MalformedKey), "{}", p.name());
        };

        // First and last coefficient of s1, then of s2: the largest encodable value is above 2 * eta.
        for offset in [SECRET_OFFSET, SECRET_OFFSET + set.l * size] {
            let mut bad = sk.clone();
            bad[offset] |= all_ones;
            refused(&bad);

            let mut bad = sk.clone();
            bad[offset + size - 1] |= all_ones << (8 - eta_bits);
            refused(&bad);
        }

        // The smallest out-of-range value, 2 * eta + 1, in the first coefficient.
        let mut edge = sk.clone();
        edge[SECRET_OFFSET] = (edge[SECRET_OFFSET] & !all_ones) | (2 * set.eta + 1);
        refused(&edge);

        // And the largest in-range value is accepted.
        edge[SECRET_OFFSET] = (edge[SECRET_OFFSET] & !all_ones) | (2 * set.eta);
        sign(p, &edge, &[0; 8], b"", &DETERMINISTIC).unwrap();
    }
}

#[test]
fn wrong_lengths_are_refused() {
    for set in &SETS {
        let p = set.p;
        let (mut pk, mut sk) = generate(p, 32);
        let msg = [0; 8];
        let mut sig = sign(p, &sk, &msg, b"", &DETERMINISTIC).unwrap();
        let seed = [0; 32];

        let short_sk = &sk[..sk.len() - 1];
        assert_eq!(mldsa::sign(p, short_sk, &msg, b"", &DETERMINISTIC, &mut sig), Err(Error::Length));
        let mut long_sig = vec![0; sig.len() + 1];
        assert_eq!(mldsa::sign(p, &sk, &msg, b"", &DETERMINISTIC, &mut long_sig), Err(Error::Length));
        assert_eq!(mldsa::sign(p, &sk, &msg, &[0; 256], &DETERMINISTIC, &mut sig), Err(Error::Context));
        assert_eq!(mldsa::generate_key(p, &seed, &mut pk[1..], &mut sk), Err(Error::Length));
        assert_eq!(mldsa::generate_key(p, &seed, &mut pk, &mut sk[1..]), Err(Error::Length));

        let (pk, sk) = generate(p, 32);
        let sig = sign(p, &sk, &msg, b"", &DETERMINISTIC).unwrap();
        let mut long_pk = pk.clone();
        long_pk.push(0);
        assert!(!mldsa::verify(p, &long_pk, &msg, b"", &sig));
        assert!(!mldsa::verify(p, &pk, &msg, b"", &sig[..sig.len() - 1]));
        assert!(!mldsa::verify(p, &pk, &msg, &[0; 256], &sig));

        // A context of the largest length round trips.
        let ctx = [0; 255];
        let sig = sign(p, &sk, &msg, &ctx, &[7; 32]).unwrap();
        assert!(mldsa::verify(p, &pk, &msg, &ctx, &sig));
    }
}
