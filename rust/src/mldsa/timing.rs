//! Timing leak detection in the manner of dudect (Reparaz, Balasch,
//! Verbauwhede, 2017): time an operation on inputs of two classes, one fixed
//! and one random, in random order, and compare the two sets of timings with
//! Welch's t-test. A large |t| means the running time depends on the input.
//! See TIMING.md in the crate root.
//!
//! This is a test so that it can reach the private functions, and ignored
//! because it takes minutes and its result depends on the machine being quiet.

use std::hint::black_box;
use std::time::Instant;

use super::tests::Random;
use super::*;

const BATCH: usize = 16;
const POOL_SIZE: usize = 256;
const MESSAGE_BYTES: usize = 34;
const SECRET_OFFSET: usize = RHO_BYTES + KEY_BYTES + TR_BYTES;

trait Case {
    fn name(&self) -> String;

    /// Running time is known to depend on the class: a check that the test can see a leak.
    fn variable(&self) -> bool {
        false
    }

    fn measurements(&self) -> usize {
        100_000
    }

    /// Untimed: load the next input of the given class (0 fixed, 1 random)
    /// into the buffers that run reads. Both classes must go through the same
    /// buffers so that the timed code sees the same addresses and cache state.
    fn prepare(&mut self, cls: usize, random: &mut Random);

    /// Timed.
    fn run(&mut self);
}

fn random_bytes(random: &mut Random, out: &mut [u8]) {
    for byte in out {
        *byte = random.next() as u8;
    }
}

/// A comparison that stops at the first difference: the test must report this one.
struct EarlyExit {
    a: Vec<u8>,
    b: Vec<u8>,
    other: Vec<u8>,
}

impl Case for EarlyExit {
    fn name(&self) -> String {
        "control-early-exit".into()
    }

    fn variable(&self) -> bool {
        true
    }

    fn measurements(&self) -> usize {
        20_000
    }

    // Different bytes in b for class 1 and a copy of a for class 0, by
    // masking: both classes run the same instructions and touch the same
    // memory before the timed code, so the cache and predictor state it
    // starts from does not depend on the class.
    fn prepare(&mut self, cls: usize, random: &mut Random) {
        random_bytes(random, &mut self.a);
        random_bytes(random, &mut self.other);
        let mask = (cls as u8).wrapping_neg();
        for i in 0..self.b.len() {
            self.b[i] = self.a[i] ^ (self.other[i] & mask);
        }
    }

    fn run(&mut self) {
        let mut equal = true;
        for i in 0..self.a.len() {
            if self.a[i] != self.b[i] {
                equal = false;
                break;
            }
        }
        black_box(equal);
    }
}

/// A polynomial operation on all-zero coefficients against random ones below
/// Q in absolute value. Several polynomials per measurement, because one
/// takes about a timer tick on Windows.
struct Polys {
    name: &'static str,
    operation: fn(&mut Poly, &Poly, &mut Poly),
    /// Both classes drawn the same way: the test must not report this one.
    same_distribution: bool,
    work: Vec<Poly>,
    other: Poly,
    result: Poly,
}

impl Polys {
    fn boxed(name: &'static str, same_distribution: bool, operation: fn(&mut Poly, &Poly, &mut Poly)) -> Box<dyn Case> {
        let mut random = Random(5);
        let mut other = [0; N];
        for c in &mut other {
            *c = random.range(-(Q - 1), Q);
        }
        Box::new(Polys { name, operation, same_distribution, work: vec![[0; N]; BATCH], other, result: [0; N] })
    }
}

impl Case for Polys {
    fn name(&self) -> String {
        self.name.into()
    }

    fn prepare(&mut self, cls: usize, random: &mut Random) {
        let mask = if self.same_distribution { -1 } else { -(cls as i32) };
        for c in self.work.iter_mut().flatten() {
            *c = random.range(-(Q - 1), Q) & mask;
        }
    }

    fn run(&mut self) {
        for work in &mut self.work {
            (self.operation)(work, &self.other, &mut self.result);
        }
        black_box(&self.result);
    }
}

/// freeze, center, decompose and the norm check, as the rejection loop uses them.
struct Reduce {
    p: &'static Params,
    work: Vec<Poly>,
    low: Poly,
}

impl Case for Reduce {
    fn name(&self) -> String {
        format!("reduce-decompose-norm-{}", self.p.name)
    }

    fn prepare(&mut self, cls: usize, random: &mut Random) {
        let mask = -(cls as i32);
        for c in self.work.iter_mut().flatten() {
            *c = random.range(-(1 << 30), 1 << 30) & mask;
        }
    }

    fn run(&mut self) {
        let mut sink = 0;
        for work in &self.work {
            for n in 0..N {
                let (high, low) = decompose(self.p, freeze(work[n]));
                self.low[n] = low;
                sink ^= high ^ center(work[n]);
            }
            sink ^= i32::from(exceeds_norm(&self.low, self.p.gamma2 - self.p.beta()));
        }
        black_box(sink);
    }
}

/// Private key s1 and s2 decoding, with the range check: the all-zero
/// encoding against random valid encodings.
struct UnpackEta {
    p: &'static Params,
    packed: Vec<u8>,
    values: Poly,
}

impl Case for UnpackEta {
    fn name(&self) -> String {
        format!("unpack-eta-{}", self.p.name)
    }

    fn prepare(&mut self, cls: usize, random: &mut Random) {
        let size = 32 * self.p.eta_bits();
        let mask = -(cls as i32);
        for chunk in self.packed.chunks_exact_mut(size) {
            for value in &mut self.values {
                *value = random.range(0, 2 * self.p.eta + 1) & mask;
            }
            pack_bits(&self.values, self.p.eta_bits(), chunk);
        }
    }

    fn run(&mut self) {
        let mut valid = true;
        for chunk in self.packed.chunks_exact(32 * self.p.eta_bits()) {
            valid &= unpack_eta(self.p, chunk, &mut self.values);
        }
        black_box(valid);
    }
}

#[derive(Clone)]
struct SignInput {
    sk: Vec<u8>,
    message: [u8; MESSAGE_BYTES],
    rnd: [u8; RND_BYTES],
}

/// Whole signatures. The fixed class signs with one private key, the random
/// class with a new one each time; messages and rnd are random in both.
///
/// Signing time legitimately depends on public values, and those are held
/// equal between the classes so that only the secret parts differ:
/// * every key has the same rho, so ExpandA does the same work;
/// * only inputs that sign in one pass of the rejection loop are used,
///   because the number of passes is public by design and would otherwise
///   dominate;
/// * every signature has the same number of hints. The count is in the
///   signature, and the time to write the hints follows it.
///
/// The secret parts (K, s1, s2, t0) of a random key are uniform over their
/// valid encodings; signing does not need them to be consistent with a public
/// key. The fixed key is either one such draw or, for the extreme variant,
/// the all-zero encoding: every s1 and s2 coefficient equal to eta, every t0
/// coefficient equal to 2^12.
struct Sign {
    p: &'static Params,
    extreme: bool,
    pools: Vec<Vec<SignInput>>,
    current: SignInput,
    signature: Vec<u8>,
}

impl Sign {
    fn boxed(p: &'static Params, extreme: bool) -> Box<dyn Case> {
        let current = SignInput { sk: Self::public_part(p), message: [0; MESSAGE_BYTES], rnd: [0; RND_BYTES] };
        Box::new(Sign { p, extreme, pools: Vec::new(), current, signature: vec![0; p.signature_bytes()] })
    }

    /// rho, the same for every key, and zeros elsewhere.
    fn public_part(p: &Params) -> Vec<u8> {
        let mut sk = vec![0; p.private_key_bytes()];
        for i in 0..RHO_BYTES {
            sk[i] = i as u8;
        }
        sk
    }

    fn random_key(p: &Params, random: &mut Random) -> Vec<u8> {
        let mut sk = Self::public_part(p);
        random_bytes(random, &mut sk[RHO_BYTES..SECRET_OFFSET]);

        let size = 32 * p.eta_bits();
        let mut offset = SECRET_OFFSET;
        let mut values = [0; N];
        for _ in 0..p.l + p.k {
            for value in &mut values {
                *value = random.range(0, 2 * p.eta + 1);
            }
            pack_bits(&values, p.eta_bits(), &mut sk[offset..offset + size]);
            offset += size;
        }

        // Every 13-bit pattern is a valid t0 coefficient.
        random_bytes(random, &mut sk[offset..]);
        sk
    }

    /// A random message and rnd for the key. M' for an empty context: a zero
    /// byte and a zero length, then the message.
    fn input(sk: Vec<u8>, random: &mut Random) -> SignInput {
        let mut input = SignInput { sk, message: [0; MESSAGE_BYTES], rnd: [0; RND_BYTES] };
        random_bytes(random, &mut input.message[2..]);
        random_bytes(random, &mut input.rnd);
        input
    }

    /// Signs, and returns the hint count if that took one pass of the rejection loop.
    fn one_pass_hint_count(&mut self, input: &SignInput) -> Option<u8> {
        let passes = sign_internal(self.p, &input.sk, &input.message, &input.rnd, &mut self.signature).unwrap();

        // The last byte of the hint encoding is the running total after the last polynomial.
        (passes == 1).then(|| self.signature[self.signature.len() - 1])
    }

    fn build_pools(&mut self, random: &mut Random) {
        // The median hint count over one-pass signatures with random keys.
        let mut counts = Vec::new();
        while counts.len() < 65 {
            let input = Self::input(Self::random_key(self.p, random), random);
            counts.extend(self.one_pass_hint_count(&input));
        }
        counts.sort_unstable();
        let hints = counts[counts.len() / 2];

        let fixed_sk = if self.extreme { Self::public_part(self.p) } else { Self::random_key(self.p, random) };
        for cls in 0..2 {
            let mut pool = Vec::with_capacity(POOL_SIZE);
            while pool.len() < POOL_SIZE {
                // A copy per entry, so that both pools have the same footprint in memory.
                let sk = if cls == 0 { fixed_sk.clone() } else { Self::random_key(self.p, random) };
                let input = Self::input(sk, random);
                if self.one_pass_hint_count(&input) == Some(hints) {
                    pool.push(input);
                }
            }
            self.pools.push(pool);
        }
    }
}

impl Case for Sign {
    fn name(&self) -> String {
        format!("sign-{}-{}", self.p.name, if self.extreme { "extreme-key" } else { "fixed-key" })
    }

    fn measurements(&self) -> usize {
        30_000
    }

    fn prepare(&mut self, cls: usize, random: &mut Random) {
        if self.pools.is_empty() {
            self.build_pools(random);
        }
        let entry = &self.pools[cls][(random.next() % POOL_SIZE as u64) as usize];
        self.current.sk.copy_from_slice(&entry.sk);
        self.current.message = entry.message;
        self.current.rnd = entry.rnd;
    }

    fn run(&mut self) {
        let c = &self.current;
        black_box(sign_internal(self.p, &c.sk, &c.message, &c.rnd, &mut self.signature)).unwrap();
    }
}

fn cases() -> Vec<Box<dyn Case>> {
    let mut cases: Vec<Box<dyn Case>> = vec![
        Box::new(EarlyExit { a: vec![0; 4096], b: vec![0; 4096], other: vec![0; 4096] }),
        Polys::boxed("control-same-distribution", true, |work, _, _| ntt(work)),
        Polys::boxed("ntt", false, |work, _, _| ntt(work)),
        Polys::boxed("inverse-ntt", false, |work, _, _| inv_ntt(work)),
        Polys::boxed("pointwise-multiply", false, |work, other, result| pointwise_multiply(work, other, result)),
    ];
    for p in [&ML_DSA_44, &ML_DSA_65] {
        cases.push(Box::new(Reduce { p, work: vec![[0; N]; BATCH], low: [0; N] }));
    }
    for p in [&ML_DSA_44, &ML_DSA_65] {
        cases.push(Box::new(UnpackEta { p, packed: vec![0; BATCH * 32 * p.eta_bits()], values: [0; N] }));
    }
    for p in [&ML_DSA_44, &ML_DSA_65, &ML_DSA_87] {
        cases.push(Sign::boxed(p, false));
        cases.push(Sign::boxed(p, true));
    }
    cases
}

/// Online mean and variance per class, and Welch's t statistic between the two.
#[derive(Default)]
struct Welch {
    n: [f64; 2],
    mean: [f64; 2],
    m2: [f64; 2],
}

impl Welch {
    fn add(&mut self, cls: usize, x: f64) {
        self.n[cls] += 1.0;
        let delta = x - self.mean[cls];
        self.mean[cls] += delta / self.n[cls];
        self.m2[cls] += delta * (x - self.mean[cls]);
    }

    fn t(&self) -> f64 {
        if self.n[0] < 2.0 || self.n[1] < 2.0 {
            return 0.0;
        }
        let variance = self.m2[0] / (self.n[0] - 1.0) / self.n[0] + self.m2[1] / (self.n[1] - 1.0) / self.n[1];
        if variance == 0.0 { 0.0 } else { (self.mean[0] - self.mean[1]) / variance.sqrt() }
    }
}

/// Returns the mean time of each class in microseconds and the largest |t|.
fn measure(case: &mut dyn Case, measurements: usize, seed: u64) -> (f64, f64, f64) {
    // Timings above each of these percentiles of all measurements are dropped
    // in turn, as dudect does: interrupts put a long tail on the upper end,
    // and a leak may show only below it. 100 keeps everything.
    const CROP_PERCENTILES: [usize; 7] = [100, 99, 95, 90, 75, 50, 25];
    let mut random = Random(seed);

    // Bring the caches, the predictors and the clock frequency to a steady state.
    for _ in 0..(measurements / 10).max(2000) {
        case.prepare((random.next() & 1) as usize, &mut random);
        case.run();
    }

    let mut classes = Vec::with_capacity(measurements);
    let mut nanos = Vec::with_capacity(measurements);
    for _ in 0..measurements {
        let cls = (random.next() & 1) as usize;
        case.prepare(cls, &mut random);
        let start = Instant::now();
        case.run();
        let elapsed = start.elapsed();
        classes.push(cls);
        nanos.push(elapsed.as_nanos() as u64);
    }

    let mut sorted = nanos.clone();
    sorted.sort_unstable();
    let (mut mean_fixed, mut mean_random, mut max_t) = (0.0, 0.0, 0.0f64);
    for percentile in CROP_PERCENTILES {
        let limit = sorted[(measurements * percentile / 100).min(measurements - 1)];
        let mut stats = Welch::default();
        for i in 0..measurements {
            if percentile >= 100 || nanos[i] <= limit {
                stats.add(classes[i], nanos[i] as f64);
            }
        }
        if percentile >= 100 {
            mean_fixed = stats.mean[0] / 1e3;
            mean_random = stats.mean[1] / 1e3;
        }
        max_t = max_t.max(stats.t().abs());
    }
    (mean_fixed, mean_random, max_t)
}

#[test]
#[ignore = "takes minutes and needs a quiet machine; see TIMING.md"]
fn timing() {
    let variable = |name: &str| std::env::var(name).ok();
    let measurements: Option<usize> = variable("PQC_TIMING_N").map(|n| n.parse().expect("PQC_TIMING_N"));
    let threshold: f64 = variable("PQC_TIMING_THRESHOLD").map_or(10.0, |t| t.parse().expect("PQC_TIMING_THRESHOLD"));
    let filters = variable("PQC_TIMING_CASES").unwrap_or_default();
    let filters: Vec<&str> = filters.split_whitespace().collect();

    println!("# {}, {}, |t| threshold {threshold}", std::env::consts::ARCH, std::env::consts::OS);
    println!("{:<34}{:>9}{:>11}{:>11}{:>10}  result", "case", "n", "fixed us", "random us", "max |t|");

    let mut unexpected = 0;
    for mut case in cases() {
        let name = case.name();
        if !filters.is_empty() && !filters.iter().any(|f| name.starts_with(f)) {
            continue;
        }

        let n = measurements.unwrap_or(case.measurements());
        let (mean_fixed, mean_random, max_t) = measure(case.as_mut(), n, 1);
        let leak = max_t >= threshold;
        let verdict = match (leak, case.variable()) {
            (false, false) => "ok",
            (true, false) => "LEAK",
            (true, true) => "varies, as expected",
            (false, true) => "NO DIFFERENCE, expected one",
        };
        unexpected += usize::from(leak != case.variable());
        println!("{name:<34}{n:>9}{mean_fixed:>11.3}{mean_random:>11.3}{max_t:>10.2}  {verdict}");
    }
    assert_eq!(unexpected, 0, "cases that did not behave as expected");
}
