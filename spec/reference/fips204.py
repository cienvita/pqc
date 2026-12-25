"""ML-DSA, FIPS 204. Written for reading, not speed.

Function names and structure follow the numbered algorithms of the
standard. Polynomials are lists of 256 integers in [0, q). Nothing here
is constant time.
"""

from dataclasses import dataclass

from fips202 import shake128, shake256

Q = 8380417
N = 256
D = 13
ZETA = 1753


@dataclass(frozen=True)
class Params:
    name: str
    k: int
    l: int
    eta: int
    tau: int
    lam: int
    gamma1: int
    gamma2: int
    omega: int

    @property
    def beta(self):
        return self.tau * self.eta

    @property
    def pk_bytes(self):
        return 32 + 320 * self.k

    @property
    def sk_bytes(self):
        return 128 + 32 * ((self.k + self.l) * (2 * self.eta).bit_length() + D * self.k)

    @property
    def sig_bytes(self):
        return self.lam // 4 + self.l * 32 * (1 + (self.gamma1 - 1).bit_length()) + self.omega + self.k


# FIPS 204 table 1.
ML_DSA_44 = Params("ML-DSA-44", 4, 4, 2, 39, 128, 1 << 17, (Q - 1) // 88, 80)
ML_DSA_65 = Params("ML-DSA-65", 6, 5, 4, 49, 192, 1 << 19, (Q - 1) // 32, 55)
ML_DSA_87 = Params("ML-DSA-87", 8, 7, 2, 60, 256, 1 << 19, (Q - 1) // 32, 75)
PARAMS = {p.name: p for p in (ML_DSA_44, ML_DSA_65, ML_DSA_87)}


def H(data, n):
    return shake256().absorb(data).squeeze(n)


def mod_pm(r, m):
    """r mod+- m, in (-m/2, m/2]."""
    r %= m
    return r - m if r > m // 2 else r


def inf_norm(vector):
    return max(abs(mod_pm(c, Q)) for poly in vector for c in poly)


# Section 7.1, conversions.


def integer_to_bytes(x, n):
    return x.to_bytes(n, "little")


def bits_to_bytes(bits):
    out = bytearray(len(bits) // 8)
    for i, bit in enumerate(bits):
        out[i // 8] |= bit << (i % 8)
    return bytes(out)


def bytes_to_bits(data):
    return [(byte >> i) & 1 for byte in data for i in range(8)]


def simple_bit_pack(w, b):
    """Algorithm 16."""
    width = b.bit_length()
    return bits_to_bytes([(c >> i) & 1 for c in w for i in range(width)])


def bit_pack(w, a, b):
    """Algorithm 17. Coefficients in [-a, b] mod q."""
    return simple_bit_pack([b - mod_pm(c, Q) for c in w], a + b)


def simple_bit_unpack(v, b):
    """Algorithm 18."""
    width = b.bit_length()
    bits = bytes_to_bits(v)
    return [sum(bits[i * width + j] << j for j in range(width)) for i in range(N)]


def bit_unpack(v, a, b):
    """Algorithm 19."""
    return [(b - c) % Q for c in simple_bit_unpack(v, a + b)]


def hint_bit_pack(p, h):
    """Algorithm 20."""
    y = bytearray(p.omega + p.k)
    index = 0
    for i in range(p.k):
        for j in range(N):
            if h[i][j]:
                y[index] = j
                index += 1
        y[p.omega + i] = index
    return bytes(y)


def hint_bit_unpack(p, y):
    """Algorithm 21. Returns None for a malformed hint."""
    h = [[0] * N for _ in range(p.k)]
    index = 0
    for i in range(p.k):
        if y[p.omega + i] < index or y[p.omega + i] > p.omega:
            return None
        first = index
        while index < y[p.omega + i]:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    if any(y[index : p.omega]):
        return None
    return h


# Section 7.2, encodings.


def pk_encode(rho, t1):
    """Algorithm 22."""
    return rho + b"".join(simple_bit_pack(t, (1 << ((Q - 1).bit_length() - D)) - 1) for t in t1)


def pk_decode(p, pk):
    """Algorithm 23."""
    t1 = [simple_bit_unpack(pk[32 + 320 * i : 352 + 320 * i], 1023) for i in range(p.k)]
    return pk[:32], t1


def sk_encode(p, rho, key, tr, s1, s2, t0):
    """Algorithm 24."""
    sk = rho + key + tr
    sk += b"".join(bit_pack(s, p.eta, p.eta) for s in s1)
    sk += b"".join(bit_pack(s, p.eta, p.eta) for s in s2)
    sk += b"".join(bit_pack(t, (1 << (D - 1)) - 1, 1 << (D - 1)) for t in t0)
    return sk


def sk_decode(p, sk):
    """Algorithm 25."""
    rho, key, tr = sk[:32], sk[32:64], sk[64:128]
    width = 32 * (2 * p.eta).bit_length()
    offset = 128
    s1, s2, t0 = [], [], []
    for _ in range(p.l):
        s1.append(bit_unpack(sk[offset : offset + width], p.eta, p.eta))
        offset += width
    for _ in range(p.k):
        s2.append(bit_unpack(sk[offset : offset + width], p.eta, p.eta))
        offset += width
    for _ in range(p.k):
        t0.append(bit_unpack(sk[offset : offset + 32 * D], (1 << (D - 1)) - 1, 1 << (D - 1)))
        offset += 32 * D
    return rho, key, tr, s1, s2, t0


def sig_encode(p, c_tilde, z, h):
    """Algorithm 26."""
    return c_tilde + b"".join(bit_pack(zi, p.gamma1 - 1, p.gamma1) for zi in z) + hint_bit_pack(p, h)


def sig_decode(p, sig):
    """Algorithm 27."""
    offset = p.lam // 4
    c_tilde = sig[:offset]
    width = 32 * (1 + (p.gamma1 - 1).bit_length())
    z = []
    for _ in range(p.l):
        z.append(bit_unpack(sig[offset : offset + width], p.gamma1 - 1, p.gamma1))
        offset += width
    return c_tilde, z, hint_bit_unpack(p, sig[offset:])


def w1_encode(p, w1):
    """Algorithm 28."""
    return b"".join(simple_bit_pack(w, (Q - 1) // (2 * p.gamma2) - 1) for w in w1)


# Section 7.3, sampling.


def sample_in_ball(p, rho):
    """Algorithm 29."""
    c = [0] * N
    ctx = shake256().absorb(rho)
    h = bytes_to_bits(ctx.squeeze(8))
    for i in range(N - p.tau, N):
        j = ctx.squeeze(1)[0]
        while j > i:
            j = ctx.squeeze(1)[0]
        c[i] = c[j]
        c[j] = (1 - 2 * h[i + p.tau - N]) % Q
    return c


def rej_ntt_poly(rho):
    """Algorithm 30, with CoeffFromThreeBytes (algorithm 14) inline."""
    ctx = shake128().absorb(rho)
    a = []
    while len(a) < N:
        s = ctx.squeeze(3)
        z = s[0] | (s[1] << 8) | ((s[2] & 0x7F) << 16)
        if z < Q:
            a.append(z)
    return a


def rej_bounded_poly(p, rho):
    """Algorithm 31, with CoeffFromHalfByte (algorithm 15) inline."""
    ctx = shake256().absorb(rho)
    a = []
    while len(a) < N:
        z = ctx.squeeze(1)[0]
        for b in (z & 15, z >> 4):
            if p.eta == 2 and b < 15:
                a.append((2 - b % 5) % Q)
            elif p.eta == 4 and b < 9:
                a.append((4 - b) % Q)
    return a[:N]


def expand_a(p, rho):
    """Algorithm 32."""
    return [
        [rej_ntt_poly(rho + integer_to_bytes(s, 1) + integer_to_bytes(r, 1)) for s in range(p.l)]
        for r in range(p.k)
    ]


def expand_s(p, rho):
    """Algorithm 33."""
    s1 = [rej_bounded_poly(p, rho + integer_to_bytes(r, 2)) for r in range(p.l)]
    s2 = [rej_bounded_poly(p, rho + integer_to_bytes(r + p.l, 2)) for r in range(p.k)]
    return s1, s2


def expand_mask(p, rho, mu):
    """Algorithm 34."""
    c = 1 + (p.gamma1 - 1).bit_length()
    return [
        bit_unpack(H(rho + integer_to_bytes(mu + r, 2), 32 * c), p.gamma1 - 1, p.gamma1)
        for r in range(p.l)
    ]


# Section 7.4, high order and low order bits and hints.


def power2round(r):
    """Algorithm 35."""
    r %= Q
    r0 = mod_pm(r, 1 << D)
    return (r - r0) >> D, r0


def decompose(p, r):
    """Algorithm 36."""
    r %= Q
    r0 = mod_pm(r, 2 * p.gamma2)
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * p.gamma2), r0


def high_bits(p, r):
    """Algorithm 37."""
    return decompose(p, r)[0]


def low_bits(p, r):
    """Algorithm 38."""
    return decompose(p, r)[1]


def make_hint(p, z, r):
    """Algorithm 39."""
    return int(high_bits(p, r) != high_bits(p, r + z))


def use_hint(p, h, r):
    """Algorithm 40."""
    m = (Q - 1) // (2 * p.gamma2)
    r1, r0 = decompose(p, r)
    if h == 1 and r0 > 0:
        return (r1 + 1) % m
    if h == 1 and r0 <= 0:
        return (r1 - 1) % m
    return r1


# Section 7.5, NTT.


def _bit_rev8(x):
    return int(f"{x:08b}"[::-1], 2)


ZETAS = [pow(ZETA, _bit_rev8(k), Q) for k in range(N)]


def ntt(w):
    """Algorithm 41."""
    w = list(w)
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < N:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
            start += 2 * length
        length //= 2
    return w


def ntt_inverse(w):
    """Algorithm 42."""
    w = list(w)
    m = N
    length = 1
    while length < N:
        start = 0
        while start < N:
            m -= 1
            z = -ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = z * (t - w[j + length]) % Q
            start += 2 * length
        length *= 2
    f = pow(N, -1, Q)
    return [f * c % Q for c in w]


def poly_add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def poly_sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def poly_mul_ntt(a, b):
    return [x * y % Q for x, y in zip(a, b)]


def matrix_vector_ntt(m, v):
    """Algorithm 48."""
    out = []
    for row in m:
        acc = [0] * N
        for a, x in zip(row, v):
            acc = poly_add(acc, poly_mul_ntt(a, x))
        out.append(acc)
    return out


# Section 6, internal functions.


def keygen_internal(p, xi):
    """Algorithm 6. Returns (pk, sk)."""
    seed = H(xi + integer_to_bytes(p.k, 1) + integer_to_bytes(p.l, 1), 128)
    rho, rho_prime, key = seed[:32], seed[32:96], seed[96:]
    a_hat = expand_a(p, rho)
    s1, s2 = expand_s(p, rho_prime)
    t = [
        poly_add(ntt_inverse(ti), s)
        for ti, s in zip(matrix_vector_ntt(a_hat, [ntt(s) for s in s1]), s2)
    ]
    t1, t0 = [], []
    for ti in t:
        high, low = zip(*(power2round(c) for c in ti))
        t1.append(list(high))
        t0.append(list(low))
    pk = pk_encode(rho, t1)
    tr = H(pk, 64)
    return pk, sk_encode(p, rho, key, tr, s1, s2, t0)


def sign_internal(p, sk, m_prime, rnd):
    """Algorithm 7. m_prime is the formatted message as bytes."""
    tr = sk[64:128]
    return sign_mu(p, sk, H(tr + m_prime, 64), rnd)[0]


def sign_mu(p, sk, mu, rnd):
    """Algorithm 7 from line 7 on, with the message representative mu given.

    Returns the signature and the number of passes through the loop.
    """
    rho, key, tr, s1, s2, t0 = sk_decode(p, sk)
    s1_hat = [ntt(s) for s in s1]
    s2_hat = [ntt(s) for s in s2]
    t0_hat = [ntt(t) for t in t0]
    a_hat = expand_a(p, rho)
    rho_pp = H(key + rnd + mu, 64)
    kappa = 0
    passes = 0
    while True:
        passes += 1
        y = expand_mask(p, rho_pp, kappa)
        kappa += p.l
        w = [ntt_inverse(x) for x in matrix_vector_ntt(a_hat, [ntt(yi) for yi in y])]
        w1 = [[high_bits(p, c) for c in wi] for wi in w]
        c_tilde = H(mu + w1_encode(p, w1), p.lam // 4)
        c_hat = ntt(sample_in_ball(p, c_tilde))
        cs1 = [ntt_inverse(poly_mul_ntt(c_hat, s)) for s in s1_hat]
        cs2 = [ntt_inverse(poly_mul_ntt(c_hat, s)) for s in s2_hat]
        z = [poly_add(yi, x) for yi, x in zip(y, cs1)]
        r = [poly_sub(wi, x) for wi, x in zip(w, cs2)]
        r0 = [[low_bits(p, c) for c in ri] for ri in r]
        if inf_norm(z) >= p.gamma1 - p.beta or inf_norm(r0) >= p.gamma2 - p.beta:
            continue
        ct0 = [ntt_inverse(poly_mul_ntt(c_hat, t)) for t in t0_hat]
        h = [
            [make_hint(p, -c, x + c) for c, x in zip(ci, ri)]
            for ci, ri in zip(ct0, r)
        ]
        if inf_norm(ct0) >= p.gamma2 or sum(map(sum, h)) > p.omega:
            continue
        return sig_encode(p, c_tilde, z, h), passes


def verify_internal(p, pk, m_prime, sig):
    """Algorithm 8."""
    if len(pk) != p.pk_bytes or len(sig) != p.sig_bytes:
        return False
    rho, t1 = pk_decode(p, pk)
    c_tilde, z, h = sig_decode(p, sig)
    if h is None:
        return False
    a_hat = expand_a(p, rho)
    mu = H(H(pk, 64) + m_prime, 64)
    c_hat = ntt(sample_in_ball(p, c_tilde))
    az = matrix_vector_ntt(a_hat, [ntt(zi) for zi in z])
    ct1 = [poly_mul_ntt(c_hat, ntt([c << D for c in t])) for t in t1]
    w_approx = [ntt_inverse(poly_sub(x, y)) for x, y in zip(az, ct1)]
    w1 = [[use_hint(p, hb, c) for hb, c in zip(hi, wi)] for hi, wi in zip(h, w_approx)]
    expected = H(mu + w1_encode(p, w1), p.lam // 4)
    return inf_norm(z) < p.gamma1 - p.beta and c_tilde == expected


# Section 5, external functions. The caller supplies the randomness.


def keygen(p, xi):
    """Algorithm 1 with the seed xi given."""
    return keygen_internal(p, xi)


def sign(p, sk, m, ctx, rnd=bytes(32)):
    """Algorithm 2 with rnd given. All-zero rnd is the deterministic variant."""
    if len(ctx) > 255:
        raise ValueError("context longer than 255 bytes")
    return sign_internal(p, sk, bytes([0, len(ctx)]) + ctx + m, rnd)


def verify(p, pk, m, ctx, sig):
    """Algorithm 3."""
    if len(ctx) > 255:
        return False
    return verify_internal(p, pk, bytes([0, len(ctx)]) + ctx + m, sig)
