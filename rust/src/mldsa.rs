//! ML-DSA (FIPS 204). Scalar implementation.
//!
//! Tested for timing side channels as spec/README.md describes, and not
//! audited; do not use it to protect real keys.

use core::fmt;

use crate::shake::Shake;

pub const SEED_BYTES: usize = 32;
pub const RND_BYTES: usize = 32;

const N: usize = 256;
const Q: i32 = 8380417;
const D: usize = 13;
const QINV: i32 = 58728449; // Q^-1 mod 2^32
const RHO_BYTES: usize = 32;
const KEY_BYTES: usize = 32;
const TR_BYTES: usize = 64;
const MU_BYTES: usize = 64;

type Poly = [i32; N];

/// A parameter set, FIPS 204 table 1.
#[derive(Debug)]
pub struct Params {
    name: &'static str,
    k: usize,
    l: usize,
    eta: i32,
    tau: usize,
    gamma1_bits: usize,
    gamma2: i32,
    omega: usize,
    ctilde_bytes: usize,
}

pub const ML_DSA_44: Params = Params {
    name: "ML-DSA-44",
    k: 4,
    l: 4,
    eta: 2,
    tau: 39,
    gamma1_bits: 17,
    gamma2: (Q - 1) / 88,
    omega: 80,
    ctilde_bytes: 32,
};

pub const ML_DSA_65: Params = Params {
    name: "ML-DSA-65",
    k: 6,
    l: 5,
    eta: 4,
    tau: 49,
    gamma1_bits: 19,
    gamma2: (Q - 1) / 32,
    omega: 55,
    ctilde_bytes: 48,
};

pub const ML_DSA_87: Params = Params {
    name: "ML-DSA-87",
    k: 8,
    l: 7,
    eta: 2,
    tau: 60,
    gamma1_bits: 19,
    gamma2: (Q - 1) / 32,
    omega: 75,
    ctilde_bytes: 64,
};

impl Params {
    pub const fn name(&self) -> &'static str {
        self.name
    }

    pub const fn public_key_bytes(&self) -> usize {
        32 + self.k * 320
    }

    pub const fn private_key_bytes(&self) -> usize {
        128 + 32 * ((self.k + self.l) * self.eta_bits() + D * self.k)
    }

    pub const fn signature_bytes(&self) -> usize {
        self.ctilde_bytes + self.l * 32 * self.z_bits() + self.omega + self.k
    }

    const fn beta(&self) -> i32 {
        self.tau as i32 * self.eta
    }

    const fn gamma1(&self) -> i32 {
        1 << self.gamma1_bits
    }

    const fn eta_bits(&self) -> usize {
        if self.eta == 2 {
            3
        } else {
            4
        }
    }

    const fn z_bits(&self) -> usize {
        self.gamma1_bits + 1
    }

    const fn w1_bits(&self) -> usize {
        if self.gamma2 == (Q - 1) / 88 {
            6
        } else {
            4
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A key or signature buffer has the wrong length for the parameter set.
    Length,
    /// The context is longer than 255 bytes.
    Context,
    /// The private key does not decode.
    MalformedKey,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Length => "wrong buffer length",
            Error::Context => "context too long",
            Error::MalformedKey => "malformed private key",
        })
    }
}

impl std::error::Error for Error {}

const fn mod_pow(mut base: i64, mut exponent: i64) -> i64 {
    let mut result = 1;
    base %= Q as i64;
    while exponent > 0 {
        if exponent & 1 != 0 {
            result = result * base % Q as i64;
        }
        base = base * base % Q as i64;
        exponent >>= 1;
    }
    result
}

const MONT: i64 = (1 << 32) % Q as i64;

// ZETAS[i] = 1753^bitrev8(i) * 2^32 mod Q, centered.
const ZETAS: [i32; N] = {
    let mut zetas = [0; N];
    let mut i = 1;
    while i < N {
        let mut value = mod_pow(1753, (i as u8).reverse_bits() as i64) * MONT % Q as i64;
        if value > (Q as i64 - 1) / 2 {
            value -= Q as i64;
        }
        zetas[i] = value as i32;
        i += 1;
    }
    zetas
};

// 2^64 / 256 mod Q.
const INV_NTT_SCALE: i32 = (MONT * MONT % Q as i64 * mod_pow(256, Q as i64 - 2) % Q as i64) as i32;

fn wipe<T: Copy + Default>(data: &mut [T]) {
    data.fill(T::default());
    core::hint::black_box(data);
}

fn wipe_polys(polys: &mut [Poly]) {
    for poly in polys {
        wipe(poly);
    }
}

/// For |a| < 2^31 * Q returns a * 2^-32 mod Q, in (-Q, Q).
fn montgomery_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV);
    ((a - i64::from(t) * i64::from(Q)) >> 32) as i32
}

fn montgomery_multiply(a: i32, b: i32) -> i32 {
    montgomery_reduce(i64::from(a) * i64::from(b))
}

/// Returns a value congruent to a mod Q in [-6283008, 6283008].
fn reduce32(a: i32) -> i32 {
    let t = (a + (1 << 22)) >> 23;
    a - t * Q
}

/// Returns a mod Q in [0, Q).
fn freeze(a: i32) -> i32 {
    let a = reduce32(a);
    a + ((a >> 31) & Q)
}

/// Returns a mod+- Q in [-(Q-1)/2, (Q-1)/2].
fn center(a: i32) -> i32 {
    let a = freeze(a);
    a - (Q & ((((Q - 1) / 2) - a) >> 31))
}

/// True when any coefficient has absolute value at least bound. Coefficients must be centered.
fn exceeds_norm(a: &Poly, bound: i32) -> bool {
    let mut over = 0;
    for &c in a {
        let abs = c - ((c >> 31) & (2 * c));
        over |= (bound - 1 - abs) >> 31;
    }
    over != 0
}

/// Forward NTT. Input coefficients below Q in absolute value, output below 9Q.
fn ntt(a: &mut Poly) {
    let mut k = 0;
    let mut len = 128;
    while len > 0 {
        for start in (0..N).step_by(2 * len) {
            k += 1;
            let zeta = ZETAS[k];
            for j in start..start + len {
                let t = montgomery_multiply(zeta, a[j + len]);
                a[j + len] = a[j] - t;
                a[j] += t;
            }
        }
        len >>= 1;
    }
}

/// Inverse NTT, also multiplies by the Montgomery factor 2^32. Input below Q
/// in absolute value, output below Q in absolute value.
fn inv_ntt(a: &mut Poly) {
    let mut k = N;
    let mut len = 1;
    while len < N {
        for start in (0..N).step_by(2 * len) {
            k -= 1;
            let zeta = -ZETAS[k];
            for j in start..start + len {
                let t = a[j];
                a[j] = t + a[j + len];
                a[j + len] = montgomery_multiply(zeta, t - a[j + len]);
            }
        }
        len <<= 1;
    }
    for c in a {
        *c = montgomery_multiply(INV_NTT_SCALE, *c);
    }
}

fn pointwise_multiply(a: &Poly, b: &Poly, out: &mut Poly) {
    for n in 0..N {
        out[n] = montgomery_multiply(a[n], b[n]);
    }
}

/// a is row major, k rows of l polynomials.
fn matrix_multiply(p: &Params, a: &[Poly], v: &[Poly], out: &mut [Poly]) {
    for i in 0..p.k {
        out[i] = [0; N];
        for j in 0..p.l {
            let aij = &a[i * p.l + j];
            for n in 0..N {
                out[i][n] += montgomery_multiply(aij[n], v[j][n]);
            }
        }
        for c in &mut out[i] {
            *c = reduce32(*c);
        }
    }
}

/// Returns x, in a way the optimiser is asked not to see through. A mask built
/// from a sign bit and used as `mask & value` is a select to the compiler,
/// which is free to emit it as a conditional jump: clang does for the first
/// mask in decompose (see the C code), and rustc has the same code generator.
/// black_box is a request and not a guarantee, and the timing test is what
/// shows whether it held.
fn opaque(x: i32) -> i32 {
    core::hint::black_box(x)
}

/// Decompose, FIPS 204 algorithm 36, for a in [0, Q). Returns (high, low).
fn decompose(p: &Params, a: i32) -> (i32, i32) {
    let mut a1 = (a + 127) >> 7;
    if p.gamma2 == (Q - 1) / 32 {
        a1 = (a1 * 1025 + (1 << 21)) >> 22;
        a1 &= 15;
    } else {
        a1 = (a1 * 11275 + (1 << 23)) >> 24;
        a1 ^= opaque((43 - a1) >> 31) & a1;
    }

    let mut a0 = a - a1 * 2 * p.gamma2;
    a0 -= opaque((((Q - 1) / 2) - a0) >> 31) & Q;
    (a1, a0)
}

/// UseHint, FIPS 204 algorithm 40, for a in [0, Q). Hints are public.
fn use_hint(p: &Params, a: i32, hint: bool) -> i32 {
    let (a1, a0) = decompose(p, a);
    if !hint {
        return a1;
    }
    if p.gamma2 == (Q - 1) / 32 {
        return if a0 > 0 { (a1 + 1) & 15 } else { (a1 - 1) & 15 };
    }
    if a0 > 0 {
        if a1 == 43 {
            0
        } else {
            a1 + 1
        }
    } else if a1 == 0 {
        43
    } else {
        a1 - 1
    }
}

/// SimpleBitPack, FIPS 204 algorithm 16.
fn pack_bits(values: &Poly, bits: usize, dst: &mut [u8]) {
    let mut acc = 0u64;
    let mut acc_bits = 0;
    let mut o = 0;
    for &value in values {
        acc |= u64::from(value as u32) << acc_bits;
        acc_bits += bits;
        while acc_bits >= 8 {
            dst[o] = acc as u8;
            o += 1;
            acc >>= 8;
            acc_bits -= 8;
        }
    }
}

/// SimpleBitUnpack, FIPS 204 algorithm 18.
fn unpack_bits(src: &[u8], bits: usize, values: &mut Poly) {
    let mut acc = 0u64;
    let mut acc_bits = 0;
    let mut i = 0;
    let mask = (1u64 << bits) - 1;
    for value in values {
        while acc_bits < bits {
            acc |= u64::from(src[i]) << acc_bits;
            i += 1;
            acc_bits += 8;
        }
        *value = (acc & mask) as i32;
        acc >>= bits;
        acc_bits -= bits;
    }
}

/// BitPack, FIPS 204 algorithm 17: stores upper - w.
fn pack_offset(values: &Poly, upper: i32, bits: usize, dst: &mut [u8]) {
    let mut mapped = [0; N];
    for n in 0..N {
        mapped[n] = upper - values[n];
    }
    pack_bits(&mapped, bits, dst);
    wipe(&mut mapped);
}

/// BitUnpack, FIPS 204 algorithm 19.
fn unpack_offset(src: &[u8], upper: i32, bits: usize, values: &mut Poly) {
    unpack_bits(src, bits, values);
    for value in values {
        *value = upper - *value;
    }
}

/// Returns false when a coefficient is outside [-eta, eta].
fn unpack_eta(p: &Params, src: &[u8], values: &mut Poly) -> bool {
    unpack_bits(src, p.eta_bits(), values);
    let mut invalid = 0;
    for value in values {
        invalid |= (2 * p.eta - *value) >> 31;
        *value = p.eta - *value;
    }
    invalid == 0
}

/// ExpandA, FIPS 204 algorithm 32. The result is already in the NTT domain.
fn expand_a(p: &Params, rho: &[u8]) -> Vec<Poly> {
    let mut a = vec![[0; N]; p.k * p.l];
    let mut block = [0u8; 168];
    for i in 0..p.k {
        for j in 0..p.l {
            let poly = &mut a[i * p.l + j];
            let mut g = Shake::shake128();
            g.absorb(rho);
            g.absorb(&[j as u8, i as u8]);

            let mut count = 0;
            while count < N {
                g.squeeze(&mut block);
                for b in block.as_chunks::<3>().0 {
                    let value =
                        i32::from(b[0]) | i32::from(b[1]) << 8 | i32::from(b[2] & 0x7F) << 16;
                    if value < Q && count < N {
                        poly[count] = value;
                        count += 1;
                    }
                }
            }
        }
    }
    a
}

/// x mod 5 for x in [0, 15), by a multiply and a shift. A compiler asked for
/// small code (opt-level "z") turns % 5 into a division, whose time can depend
/// on the operand, and the operand here decides a secret coefficient.
fn mod5(x: i32) -> i32 {
    x - 5 * ((x * 205) >> 10)
}

/// RejBoundedPoly, FIPS 204 algorithm 31.
fn rej_bounded_poly(p: &Params, rho_prime: &[u8], nonce: u16, poly: &mut Poly) {
    let mut h = Shake::shake256();
    h.absorb(rho_prime);
    h.absorb(&nonce.to_le_bytes());

    let mut block = [0u8; 136];
    let mut count = 0;
    while count < N {
        h.squeeze(&mut block);
        for &byte in &block {
            for nibble in [i32::from(byte & 0x0F), i32::from(byte >> 4)] {
                if count == N {
                    break;
                }
                if p.eta == 2 {
                    if nibble < 15 {
                        poly[count] = 2 - mod5(nibble);
                        count += 1;
                    }
                } else if nibble < 9 {
                    poly[count] = 4 - nibble;
                    count += 1;
                }
            }
        }
    }

    wipe(&mut block);
    h.wipe();
}

/// SampleInBall, FIPS 204 algorithm 29.
fn sample_in_ball(p: &Params, ctilde: &[u8], c: &mut Poly) {
    let mut h = Shake::shake256();
    h.absorb(ctilde);

    let mut sign_bytes = [0u8; 8];
    h.squeeze(&mut sign_bytes);
    let mut signs = u64::from_le_bytes(sign_bytes);

    *c = [0; N];
    let mut one = [0u8; 1];
    for i in N - p.tau..N {
        loop {
            h.squeeze(&mut one);
            if usize::from(one[0]) <= i {
                break;
            }
        }
        let j = usize::from(one[0]);
        c[i] = c[j];
        c[j] = 1 - 2 * (signs & 1) as i32;
        signs >>= 1;
    }
}

fn hash_public_key(pk: &[u8]) -> [u8; TR_BYTES] {
    let mut tr = [0; TR_BYTES];
    let mut h = Shake::shake256();
    h.absorb(pk);
    h.squeeze(&mut tr);
    tr
}

fn compute_mu(tr: &[u8], ctx: &[u8], msg: &[u8]) -> [u8; MU_BYTES] {
    let mut mu = [0; MU_BYTES];
    let mut h = Shake::shake256();
    h.absorb(tr);
    h.absorb(&[0, ctx.len() as u8]);
    h.absorb(ctx);
    h.absorb(msg);
    h.squeeze(&mut mu);
    mu
}

/// ML-DSA.KeyGen_internal, FIPS 204 algorithm 6. The seed must come from an
/// approved random bit generator.
pub fn generate_key(
    p: &Params,
    seed: &[u8; SEED_BYTES],
    pk: &mut [u8],
    sk: &mut [u8],
) -> Result<(), Error> {
    if pk.len() != p.public_key_bytes() || sk.len() != p.private_key_bytes() {
        return Err(Error::Length);
    }

    let mut expanded = [0u8; RHO_BYTES + 64 + KEY_BYTES];
    let mut h = Shake::shake256();
    h.absorb(seed);
    h.absorb(&[p.k as u8, p.l as u8]);
    h.squeeze(&mut expanded);
    h.wipe();

    let mut s1 = vec![[0; N]; p.l];
    let mut s2 = vec![[0; N]; p.k];
    let mut t = vec![[0; N]; p.k];
    {
        let (rho, rest) = expanded.split_at(RHO_BYTES);
        let (rho_prime, key) = rest.split_at(64);

        let a = expand_a(p, rho);
        for i in 0..p.l {
            rej_bounded_poly(p, rho_prime, i as u16, &mut s1[i]);
        }
        for i in 0..p.k {
            rej_bounded_poly(p, rho_prime, (p.l + i) as u16, &mut s2[i]);
        }

        let mut s1_hat = s1.clone();
        s1_hat.iter_mut().for_each(ntt);
        matrix_multiply(p, &a, &s1_hat, &mut t);
        wipe_polys(&mut s1_hat);

        pk[..RHO_BYTES].copy_from_slice(rho);
        sk[..RHO_BYTES].copy_from_slice(rho);
        sk[RHO_BYTES..RHO_BYTES + KEY_BYTES].copy_from_slice(key);
    }

    let eta_len = 32 * p.eta_bits();
    let mut offset = RHO_BYTES + KEY_BYTES + TR_BYTES;
    for s in s1.iter().chain(&s2) {
        pack_offset(s, p.eta, p.eta_bits(), &mut sk[offset..offset + eta_len]);
        offset += eta_len;
    }

    let mut t1 = [0; N];
    for i in 0..p.k {
        inv_ntt(&mut t[i]);
        for n in 0..N {
            // Power2Round, FIPS 204 algorithm 35.
            let r = freeze(t[i][n] + s2[i][n]);
            let r1 = (r + (1 << (D - 1)) - 1) >> D;
            t1[n] = r1;
            t[i][n] = r - (r1 << D);
        }
        pack_bits(
            &t1,
            10,
            &mut pk[RHO_BYTES + i * 320..RHO_BYTES + (i + 1) * 320],
        );
        pack_offset(&t[i], 1 << (D - 1), D, &mut sk[offset..offset + 32 * D]);
        offset += 32 * D;
    }

    let tr = hash_public_key(pk);
    sk[RHO_BYTES + KEY_BYTES..RHO_BYTES + KEY_BYTES + TR_BYTES].copy_from_slice(&tr);

    wipe(&mut expanded);
    wipe_polys(&mut s1);
    wipe_polys(&mut s2);
    wipe_polys(&mut t);
    Ok(())
}

/// ML-DSA.Sign, FIPS 204 algorithm 2, with rnd supplied by the caller: 32
/// fresh random bytes for the hedged variant, all zero for the deterministic
/// one.
pub fn sign(
    p: &Params,
    sk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; RND_BYTES],
    sig: &mut [u8],
) -> Result<(), Error> {
    if sk.len() != p.private_key_bytes() || sig.len() != p.signature_bytes() {
        return Err(Error::Length);
    }
    if ctx.len() > 255 {
        return Err(Error::Context);
    }

    let tr = &sk[RHO_BYTES + KEY_BYTES..RHO_BYTES + KEY_BYTES + TR_BYTES];
    let mu = compute_mu(tr, ctx, msg);
    sign_mu(p, sk, &mu, rnd, sig).map(|_| ())
}

/// ML-DSA.Sign_internal, FIPS 204 algorithm 7, with the formatted message M'
/// given. Returns the number of passes through the rejection loop. For the
/// conformance harness and the tests; not part of the library's interface.
#[doc(hidden)]
pub fn sign_internal(
    p: &Params,
    sk: &[u8],
    m_prime: &[u8],
    rnd: &[u8; RND_BYTES],
    sig: &mut [u8],
) -> Result<usize, Error> {
    if sk.len() != p.private_key_bytes() {
        return Err(Error::Length);
    }

    let mut mu = [0; MU_BYTES];
    let mut h = Shake::shake256();
    h.absorb(&sk[RHO_BYTES + KEY_BYTES..RHO_BYTES + KEY_BYTES + TR_BYTES]);
    h.absorb(m_prime);
    h.squeeze(&mut mu);
    sign_mu(p, sk, &mu, rnd, sig)
}

/// The same from the message representative mu, skipping its computation.
#[doc(hidden)]
pub fn sign_mu(
    p: &Params,
    sk: &[u8],
    mu: &[u8; MU_BYTES],
    rnd: &[u8; RND_BYTES],
    sig: &mut [u8],
) -> Result<usize, Error> {
    if sk.len() != p.private_key_bytes() || sig.len() != p.signature_bytes() {
        return Err(Error::Length);
    }

    let (k, l) = (p.k, p.l);
    let rho = &sk[..RHO_BYTES];
    let key = &sk[RHO_BYTES..RHO_BYTES + KEY_BYTES];

    let mut s1_hat = vec![[0; N]; l];
    let mut s2_hat = vec![[0; N]; k];
    let mut t0_hat = vec![[0; N]; k];
    let eta_len = 32 * p.eta_bits();
    let mut offset = RHO_BYTES + KEY_BYTES + TR_BYTES;
    let mut valid = true;
    for s in s1_hat.iter_mut().chain(&mut s2_hat) {
        valid &= unpack_eta(p, &sk[offset..offset + eta_len], s);
        offset += eta_len;
    }
    for t in &mut t0_hat {
        unpack_offset(&sk[offset..offset + 32 * D], 1 << (D - 1), D, t);
        offset += 32 * D;
    }
    if !valid {
        wipe_polys(&mut s1_hat);
        wipe_polys(&mut s2_hat);
        wipe_polys(&mut t0_hat);
        return Err(Error::MalformedKey);
    }

    s1_hat.iter_mut().for_each(ntt);
    s2_hat.iter_mut().for_each(ntt);
    t0_hat.iter_mut().for_each(ntt);
    let a = expand_a(p, rho);

    let mut rho_pp = [0u8; 64];
    let mut h = Shake::shake256();
    h.absorb(key);
    h.absorb(rnd);
    h.absorb(mu);
    h.squeeze(&mut rho_pp);
    h.wipe();

    let mut y = vec![[0; N]; l];
    let mut y_hat = vec![[0; N]; l];
    let mut z = vec![[0; N]; l];
    let mut w = vec![[0; N]; k];
    let mut r = vec![[0; N]; k];
    let mut r1 = vec![[0; N]; k];
    let mut hint = vec![[false; N]; k];
    let w1_len = 32 * p.w1_bits();
    let mut w1_packed = vec![0u8; k * w1_len];
    let mut mask_bytes = vec![0u8; 32 * p.z_bits()];
    let mut ctilde = vec![0u8; p.ctilde_bytes];
    let mut c = [0; N];
    let mut tmp = [0; N];

    let mut kappa = 0u16;
    let mut passes = 0;
    loop {
        passes += 1;

        // ExpandMask, FIPS 204 algorithm 34.
        for i in 0..l {
            let mut h = Shake::shake256();
            h.absorb(&rho_pp);
            h.absorb(&kappa.wrapping_add(i as u16).to_le_bytes());
            h.squeeze(&mut mask_bytes);
            h.wipe();
            unpack_offset(&mask_bytes, p.gamma1(), p.z_bits(), &mut y[i]);
        }
        // IntegerToBytes(kappa + r, 2) keeps the low 16 bits.
        kappa = kappa.wrapping_add(l as u16);

        y_hat.copy_from_slice(&y);
        y_hat.iter_mut().for_each(ntt);
        matrix_multiply(p, &a, &y_hat, &mut w);
        for i in 0..k {
            inv_ntt(&mut w[i]);
            for n in 0..N {
                w[i][n] = freeze(w[i][n]);
                tmp[n] = decompose(p, w[i][n]).0;
            }
            pack_bits(
                &tmp,
                p.w1_bits(),
                &mut w1_packed[i * w1_len..(i + 1) * w1_len],
            );
        }

        let mut h = Shake::shake256();
        h.absorb(mu);
        h.absorb(&w1_packed);
        h.squeeze(&mut ctilde);

        sample_in_ball(p, &ctilde, &mut c);
        ntt(&mut c);

        let mut reject = false;
        for i in 0..l {
            pointwise_multiply(&c, &s1_hat[i], &mut tmp);
            inv_ntt(&mut tmp);
            for n in 0..N {
                z[i][n] = center(y[i][n] + tmp[n]);
            }
            if exceeds_norm(&z[i], p.gamma1() - p.beta()) {
                reject = true;
                break;
            }
        }
        if reject {
            continue;
        }

        for i in 0..k {
            pointwise_multiply(&c, &s2_hat[i], &mut tmp);
            inv_ntt(&mut tmp);
            for n in 0..N {
                r[i][n] = freeze(w[i][n] - tmp[n]);
                (r1[i][n], tmp[n]) = decompose(p, r[i][n]);
            }
            if exceeds_norm(&tmp, p.gamma2 - p.beta()) {
                reject = true;
                break;
            }
        }
        if reject {
            continue;
        }

        let mut hint_count = 0;
        for i in 0..k {
            pointwise_multiply(&c, &t0_hat[i], &mut tmp);
            inv_ntt(&mut tmp);
            for value in &mut tmp {
                *value = center(*value);
            }
            if exceeds_norm(&tmp, p.gamma2) {
                reject = true;
                break;
            }

            // MakeHint, FIPS 204 algorithm 39, with z = -ct0 and r = w - cs2 + ct0.
            for n in 0..N {
                let high = decompose(p, freeze(r[i][n] + tmp[n])).0;
                hint[i][n] = high != r1[i][n];
                hint_count += usize::from(hint[i][n]);
            }
        }
        if !reject && hint_count <= p.omega {
            break;
        }
    }

    // sigEncode, FIPS 204 algorithm 26.
    sig[..p.ctilde_bytes].copy_from_slice(&ctilde);
    let z_len = 32 * p.z_bits();
    let mut offset = p.ctilde_bytes;
    for zi in &z {
        pack_offset(zi, p.gamma1(), p.z_bits(), &mut sig[offset..offset + z_len]);
        offset += z_len;
    }

    let hint_bytes = &mut sig[offset..];
    hint_bytes.fill(0);
    let mut index = 0;
    for i in 0..k {
        for n in 0..N {
            if hint[i][n] {
                hint_bytes[index] = n as u8;
                index += 1;
            }
        }
        hint_bytes[p.omega + i] = index as u8;
    }

    wipe(&mut rho_pp);
    wipe(&mut mask_bytes);
    wipe(&mut tmp);
    wipe_polys(&mut s1_hat);
    wipe_polys(&mut s2_hat);
    wipe_polys(&mut t0_hat);
    wipe_polys(&mut y);
    wipe_polys(&mut y_hat);
    // With the signature, w gives c*s2 - c*t0 and r gives c*t0.
    wipe_polys(&mut w);
    wipe_polys(&mut r);
    Ok(passes)
}

/// ML-DSA.Verify, FIPS 204 algorithm 3.
pub fn verify(p: &Params, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if pk.len() != p.public_key_bytes() || sig.len() != p.signature_bytes() || ctx.len() > 255 {
        return false;
    }

    let (k, l) = (p.k, p.l);
    let rho = &pk[..RHO_BYTES];
    let ctilde = &sig[..p.ctilde_bytes];

    let mut z = vec![[0; N]; l];
    let z_len = 32 * p.z_bits();
    let mut offset = p.ctilde_bytes;
    for zi in &mut z {
        unpack_offset(&sig[offset..offset + z_len], p.gamma1(), p.z_bits(), zi);
        offset += z_len;
        if exceeds_norm(zi, p.gamma1() - p.beta()) {
            return false;
        }
    }

    // HintBitUnpack, FIPS 204 algorithm 21.
    let hint_bytes = &sig[offset..];
    let mut hint = vec![[false; N]; k];
    let mut index = 0;
    for i in 0..k {
        let end = usize::from(hint_bytes[p.omega + i]);
        if end < index || end > p.omega {
            return false;
        }
        let first = index;
        while index < end {
            if index > first && hint_bytes[index - 1] >= hint_bytes[index] {
                return false;
            }
            hint[i][usize::from(hint_bytes[index])] = true;
            index += 1;
        }
    }
    if hint_bytes[index..p.omega].iter().any(|&b| b != 0) {
        return false;
    }

    let mu = compute_mu(&hash_public_key(pk), ctx, msg);
    let a = expand_a(p, rho);

    let mut c = [0; N];
    sample_in_ball(p, ctilde, &mut c);
    ntt(&mut c);

    z.iter_mut().for_each(ntt);
    let mut w = vec![[0; N]; k];
    matrix_multiply(p, &a, &z, &mut w);

    let w1_len = 32 * p.w1_bits();
    let mut w1_packed = vec![0u8; k * w1_len];
    let mut t1 = [0; N];
    let mut tmp = [0; N];
    for i in 0..k {
        unpack_bits(
            &pk[RHO_BYTES + i * 320..RHO_BYTES + (i + 1) * 320],
            10,
            &mut t1,
        );
        for value in &mut t1 {
            *value <<= D;
        }
        ntt(&mut t1);
        pointwise_multiply(&c, &t1, &mut tmp);
        for n in 0..N {
            w[i][n] = reduce32(w[i][n] - tmp[n]);
        }
        inv_ntt(&mut w[i]);
        for n in 0..N {
            tmp[n] = use_hint(p, freeze(w[i][n]), hint[i][n]);
        }
        pack_bits(
            &tmp,
            p.w1_bits(),
            &mut w1_packed[i * w1_len..(i + 1) * w1_len],
        );
    }

    let mut expected = vec![0u8; p.ctilde_bytes];
    let mut h = Shake::shake256();
    h.absorb(&mu);
    h.absorb(&w1_packed);
    h.squeeze(&mut expected);

    expected
        .iter()
        .zip(ctilde)
        .fold(0, |diff, (a, b)| diff | (a ^ b))
        == 0
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod timing;
