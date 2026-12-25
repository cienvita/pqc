//! The branch-free arithmetic checked against the definitions in FIPS 204,
//! written here the obvious way with % and comparisons.

use super::*;

const SETS: [&Params; 3] = [&ML_DSA_44, &ML_DSA_65, &ML_DSA_87];

/// SplitMix64, so that the inputs are the same on every run.
pub(super) struct Random(pub(super) u64);

impl Random {
    pub(super) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A value in [low, high).
    pub(super) fn range(&mut self, low: i32, high: i32) -> i32 {
        let span = (i64::from(high) - i64::from(low)) as u64;
        (i64::from(low) + (self.next() % span) as i64) as i32
    }
}

fn check_reduction(a: i32) {
    let expected = i64::from(a).rem_euclid(i64::from(Q)) as i32;
    let centred = if expected > (Q - 1) / 2 {
        expected - Q
    } else {
        expected
    };
    assert_eq!(freeze(a), expected, "freeze({a})");
    assert_eq!(center(a), centred, "center({a})");
}

#[test]
fn freeze_and_center_reduce_mod_q() {
    // reduce32 takes any a up to 2^31 - 2^22 - 1.
    const MAX: i64 = (1 << 31) - (1 << 22) - 1;
    for a in (i64::from(i32::MIN)..=MAX).step_by(509) {
        check_reduction(a as i32);
    }

    let centres = [
        i32::MIN + 1024,
        -9 * Q,
        -Q,
        -(Q - 1) / 2,
        0,
        (Q - 1) / 2,
        Q,
        9 * Q,
        MAX as i32 - 1024,
    ];
    for centre in centres {
        for a in centre - 1024..=centre + 1024 {
            check_reduction(a);
        }
    }
}

/// r mod+- alpha in (-alpha/2, alpha/2].
fn mod_plus_minus(r: i32, alpha: i32) -> i32 {
    let r0 = r % alpha;
    if r0 > alpha / 2 { r0 - alpha } else { r0 }
}

#[test]
fn decompose_matches_algorithm_36_for_every_input() {
    for p in SETS {
        let alpha = 2 * p.gamma2;
        for r in 0..Q {
            let mut r0 = mod_plus_minus(r, alpha);
            let r1 = if r - r0 == Q - 1 {
                r0 -= 1;
                0
            } else {
                (r - r0) / alpha
            };
            if decompose(p, r) != (r1, r0) {
                panic!("{}: decompose({r}) gave {:?}, expected {:?}", p.name, decompose(p, r), (r1, r0));
            }
        }
    }
}

#[test]
fn use_hint_matches_algorithm_40_for_every_input() {
    for p in SETS {
        let m = (Q - 1) / (2 * p.gamma2);
        for r in 0..Q {
            let (r1, r0) = decompose(p, r);
            let expected = if r0 > 0 { (r1 + 1) % m } else { (r1 - 1 + m) % m };
            if use_hint(p, r, false) != r1 || use_hint(p, r, true) != expected {
                panic!("{}: use_hint({r})", p.name);
            }
        }
    }
}

fn check_montgomery(a: i64) {
    let r = montgomery_reduce(a);
    assert!(-Q < r && r < Q, "montgomery_reduce({a}) = {r}");
    assert_eq!(((i128::from(r) << 32) - i128::from(a)) % i128::from(Q), 0, "montgomery_reduce({a}) = {r}");
}

#[test]
fn montgomery_reduce_divides_by_two_to_the_32() {
    // Contract: |a| < 2^31 * Q, result in (-Q, Q) and congruent to a * 2^-32.
    const LIMIT: i64 = (1 << 31) * Q as i64;
    let mut random = Random(21);
    for _ in 0..2_000_000 {
        check_montgomery(random.next() as i64 % LIMIT);
    }

    let q = i64::from(Q);
    for edge in [0, 1, -1, q, -q, q * q, -q * q, LIMIT - 1, 1 - LIMIT, 1 << 32, -(1 << 32)] {
        check_montgomery(edge);
    }
}

#[test]
fn mod5_matches_the_remainder_on_its_whole_domain() {
    for x in 0..15 {
        assert_eq!(mod5(x), x % 5);
    }
}

#[test]
fn exceeds_norm_is_true_from_the_bound_upwards() {
    for p in SETS {
        for bound in [p.gamma1() - p.beta(), p.gamma2 - p.beta(), p.gamma2] {
            for value in [0, 1, bound - 1, bound, bound + 1, (Q - 1) / 2] {
                for position in [0, 7, 8, 255] {
                    let mut poly = [0; N];
                    poly[position] = value;
                    assert_eq!(exceeds_norm(&poly, bound), value >= bound);
                    poly[position] = -value;
                    assert_eq!(exceeds_norm(&poly, bound), value >= bound);
                }
            }
        }
    }
}

#[test]
fn ntt_outputs_stay_inside_the_documented_bounds() {
    // ntt: |input| < Q gives |output| < 9Q. inv_ntt: |input| < Q gives |output| < Q.
    let mut random = Random(22);
    for round in 0..500 {
        let mut a = [0; N];
        for c in &mut a {
            *c = match round % 4 {
                0 => Q - 1,
                1 => -(Q - 1),
                2 if random.next() & 1 == 0 => Q - 1,
                2 => -(Q - 1),
                _ => random.range(-(Q - 1), Q),
            };
        }

        let mut forward = a;
        ntt(&mut forward);
        assert!(forward.iter().all(|x| x.abs() < 9 * Q));

        let mut inverse = a;
        inv_ntt(&mut inverse);
        assert!(inverse.iter().all(|x| x.abs() < Q));
    }
}

#[test]
fn inverse_undoes_forward_up_to_the_montgomery_factor() {
    let mut random = Random(12);
    let mut input = [0; N];
    for c in &mut input {
        *c = random.range(0, Q);
    }

    let mut a = input;
    ntt(&mut a);
    for c in &mut a {
        *c %= Q;
    }
    inv_ntt(&mut a);

    for n in 0..N {
        let expected = i64::from(input[n]) * MONT % i64::from(Q);
        assert_eq!(i64::from(a[n]).rem_euclid(i64::from(Q)), expected);
    }
}
