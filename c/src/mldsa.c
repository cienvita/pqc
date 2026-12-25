#include "mldsa_internal.h"

#include <string.h>

#include "pqc/shake.h"

/*
 * Signed right shifts are assumed to be arithmetic, as they are on every
 * compiler this is built with.
 */

#define N 256
#define Q 8380417
#define D 13
#define QINV 58728449u /* Q^-1 mod 2^32 */
#define INV_NTT_SCALE 41978 /* 2^64 / 256 mod Q */

#define K_MAX 8
#define L_MAX 7
#define RHO_BYTES 32
#define KEY_BYTES 32
#define TR_BYTES 64
#define MU_BYTES PQC_MLDSA_MU_BYTES
#define CTILDE_MAX 64
#define W1_MAX (K_MAX * 32 * 6)

typedef int32_t poly[N];

#define PARAMS(name, k, l, eta, tau, g1bits, g2, omega, ctilde, etabits, w1bits) \
    { name, \
      32 + (k) * 320, \
      128 + 32 * (((k) + (l)) * (etabits) + D * (k)), \
      (ctilde) + (l) * 32 * ((g1bits) + 1) + (omega) + (k), \
      k, l, eta, tau, (tau) * (eta), g1bits, g2, omega, ctilde, etabits, (g1bits) + 1, w1bits }

/* FIPS 204 table 1. */
const pqc_mldsa_params pqc_mldsa_44 = PARAMS("ML-DSA-44", 4, 4, 2, 39, 17, (Q - 1) / 88, 80, 32, 3, 6);
const pqc_mldsa_params pqc_mldsa_65 = PARAMS("ML-DSA-65", 6, 5, 4, 49, 19, (Q - 1) / 32, 55, 48, 4, 4);
const pqc_mldsa_params pqc_mldsa_87 = PARAMS("ML-DSA-87", 8, 7, 2, 60, 19, (Q - 1) / 32, 75, 64, 3, 4);

/* zetas[i] = 1753^bitrev8(i) * 2^32 mod Q, centered. */
static const int32_t zetas[N] = {
           0,    25847, -2608894,  -518909,   237124,  -777960,  -876248,   466468,
     1826347,  2353451,  -359251, -2091905,  3119733, -2884855,  3111497,  2680103,
     2725464,  1024112, -1079900,  3585928,  -549488, -1119584,  2619752, -2108549,
    -2118186, -3859737, -1399561, -3277672,  1757237,   -19422,  4010497,   280005,
     2706023,    95776,  3077325,  3530437, -1661693, -3592148, -2537516,  3915439,
    -3861115, -3043716,  3574422, -2867647,  3539968,  -300467,  2348700,  -539299,
    -1699267, -1643818,  3505694, -3821735,  3507263, -2140649, -1600420,  3699596,
      811944,   531354,   954230,  3881043,  3900724, -2556880,  2071892, -2797779,
    -3930395, -1528703, -3677745, -3041255, -1452451,  3475950,  2176455, -1585221,
    -1257611,  1939314, -4083598, -1000202, -3190144, -3157330, -3632928,   126922,
     3412210,  -983419,  2147896,  2715295, -2967645, -3693493,  -411027, -2477047,
     -671102, -1228525,   -22981, -1308169,  -381987,  1349076,  1852771, -1430430,
    -3343383,   264944,   508951,  3097992,    44288, -1100098,   904516,  3958618,
    -3724342,    -8578,  1653064, -3249728,  2389356,  -210977,   759969, -1316856,
      189548, -3553272,  3159746, -1851402, -2409325,  -177440,  1315589,  1341330,
     1285669, -1584928,  -812732, -1439742, -3019102, -3881060, -3628969,  3839961,
     2091667,  3407706,  2316500,  3817976, -3342478,  2244091, -2446433, -3562462,
      266997,  2434439, -1235728,  3513181, -3520352, -3759364, -1197226, -3193378,
      900702,  1859098,   909542,   819034,   495491, -1613174,   -43260,  -522500,
     -655327, -3122442,  2031748,  3207046, -3556995,  -525098,  -768622, -3595838,
      342297,   286988, -2437823,  4108315,  3437287, -3342277,  1735879,   203044,
     2842341,  2691481, -2590150,  1265009,  4055324,  1247620,  2486353,  1595974,
    -3767016,  1250494,  2635921, -3548272, -2994039,  1869119,  1903435, -1050970,
    -1333058,  1237275, -3318210, -1430225,  -451100,  1312455,  3306115, -1962642,
    -1279661,  1917081, -2546312, -1374803,  1500165,   777191,  2235880,  3406031,
     -542412, -2831860, -1671176, -1846953, -2584293, -3724270,   594136, -3776993,
    -2013608,  2432395,  2454455,  -164721,  1957272,  3369112,   185531, -1207385,
    -3183426,   162844,  1616392,  3014001,   810149,  1652634, -3694233, -1799107,
    -3038916,  3523897,  3866901,   269760,  2213111,  -975884,  1717735,   472078,
     -426683,  1723600, -1803090,  1910376, -1667432, -1104333,  -260646, -3833893,
    -2939036, -2235985,  -420899, -2286327,   183443,  -976891,  1612842, -3545687,
     -554416,  3919660,   -48306, -1362209,  3937738,  1400424,  -846154,  1976782,
};

static void wipe(void *p, size_t len)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (len--) {
        *v++ = 0;
    }
}

/* For |a| < 2^31 * Q returns a * 2^-32 mod Q, in (-Q, Q). */
static int32_t montgomery_reduce(int64_t a)
{
    int32_t t = (int32_t)((uint32_t)a * QINV);
    return (int32_t)((a - (int64_t)t * Q) >> 32);
}

/* Returns a value congruent to a mod Q in [-6283008, 6283008]. */
static int32_t reduce32(int32_t a)
{
    int32_t t = (a + (1 << 22)) >> 23;
    return a - t * Q;
}

/* Returns a mod Q in [0, Q). */
static int32_t freeze(int32_t a)
{
    a = reduce32(a);
    return a + ((a >> 31) & Q);
}

/* Returns a mod+- Q in [-(Q-1)/2, (Q-1)/2]. */
static int32_t center(int32_t a)
{
    a = freeze(a);
    return a - (Q & ((((Q - 1) / 2) - a) >> 31));
}

/* Nonzero when any coefficient has absolute value at least bound. Coefficients must be centered. */
static int exceeds_norm(const poly a, int32_t bound)
{
    int32_t over = 0;
    for (int n = 0; n < N; n++) {
        int32_t abs = a[n] - ((a[n] >> 31) & (2 * a[n]));
        over |= (bound - 1 - abs) >> 31;
    }
    return over != 0;
}

/* Forward NTT. Input coefficients below Q in absolute value, output below 9Q. */
static void ntt(poly a)
{
    int k = 0;
    for (int len = 128; len > 0; len >>= 1) {
        for (int start = 0; start < N; start += 2 * len) {
            int32_t zeta = zetas[++k];
            for (int j = start; j < start + len; j++) {
                int32_t t = montgomery_reduce((int64_t)zeta * a[j + len]);
                a[j + len] = a[j] - t;
                a[j] += t;
            }
        }
    }
}

/*
 * Inverse NTT, also multiplies by the Montgomery factor 2^32. Input below Q
 * in absolute value, output below Q in absolute value.
 */
static void inv_ntt(poly a)
{
    int k = N;
    for (int len = 1; len < N; len <<= 1) {
        for (int start = 0; start < N; start += 2 * len) {
            int32_t zeta = -zetas[--k];
            for (int j = start; j < start + len; j++) {
                int32_t t = a[j];
                a[j] = t + a[j + len];
                a[j + len] = montgomery_reduce((int64_t)zeta * (t - a[j + len]));
            }
        }
    }
    for (int j = 0; j < N; j++) {
        a[j] = montgomery_reduce((int64_t)INV_NTT_SCALE * a[j]);
    }
}

static void ntt_vector(poly *v, int count)
{
    for (int i = 0; i < count; i++) {
        ntt(v[i]);
    }
}

static void pointwise_multiply(const poly a, const poly b, poly out)
{
    for (int n = 0; n < N; n++) {
        out[n] = montgomery_reduce((int64_t)a[n] * b[n]);
    }
}

/* a is row major, k rows of l polynomials. */
static void matrix_multiply(const pqc_mldsa_params *p, const poly *a, const poly *v, poly *out)
{
    for (int i = 0; i < p->k; i++) {
        memset(out[i], 0, sizeof(poly));
        for (int j = 0; j < p->l; j++) {
            const int32_t *aij = a[i * p->l + j];
            for (int n = 0; n < N; n++) {
                out[i][n] += montgomery_reduce((int64_t)aij[n] * v[j][n]);
            }
        }
        for (int n = 0; n < N; n++) {
            out[i][n] = reduce32(out[i][n]);
        }
    }
}

/*
 * Returns x, in a way the optimiser cannot see through. A mask built from a
 * sign bit and used as (mask & value) is a select to the compiler, which is
 * free to emit it as a conditional jump: clang does for the masks in
 * decompose, at -O1 in signing and at -O3 where the function is inlined into
 * a simple loop. A compiler without GNU inline assembly gets no barrier, and
 * the timing test is what shows whether it needs one.
 */
static int32_t opaque(int32_t x)
{
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(x));
#endif
    return x;
}

/* Decompose, FIPS 204 algorithm 36, for a in [0, Q). */
static void decompose(const pqc_mldsa_params *p, int32_t a, int32_t *high, int32_t *low)
{
    int32_t a1 = (a + 127) >> 7;
    if (p->gamma2 == (Q - 1) / 32) {
        a1 = (a1 * 1025 + (1 << 21)) >> 22;
        a1 &= 15;
    } else {
        a1 = (a1 * 11275 + (1 << 23)) >> 24;
        a1 ^= opaque((43 - a1) >> 31) & a1;
    }

    int32_t a0 = a - a1 * 2 * p->gamma2;
    a0 -= opaque((((Q - 1) / 2) - a0) >> 31) & Q;
    *high = a1;
    *low = a0;
}

/* UseHint, FIPS 204 algorithm 40, for a in [0, Q). Hints are public. */
static int32_t use_hint(const pqc_mldsa_params *p, int32_t a, uint8_t hint)
{
    int32_t a1, a0;
    decompose(p, a, &a1, &a0);
    if (!hint) {
        return a1;
    }
    if (p->gamma2 == (Q - 1) / 32) {
        return a0 > 0 ? (a1 + 1) & 15 : (a1 - 1) & 15;
    }
    if (a0 > 0) {
        return a1 == 43 ? 0 : a1 + 1;
    }
    return a1 == 0 ? 43 : a1 - 1;
}

/* SimpleBitPack, FIPS 204 algorithm 16. */
static void pack_bits(const poly values, int bits, uint8_t *dst)
{
    uint64_t acc = 0;
    int acc_bits = 0;
    for (int n = 0; n < N; n++) {
        acc |= (uint64_t)(uint32_t)values[n] << acc_bits;
        acc_bits += bits;
        while (acc_bits >= 8) {
            *dst++ = (uint8_t)acc;
            acc >>= 8;
            acc_bits -= 8;
        }
    }
}

/* SimpleBitUnpack, FIPS 204 algorithm 18. */
static void unpack_bits(const uint8_t *src, int bits, poly values)
{
    uint64_t acc = 0;
    int acc_bits = 0;
    uint32_t mask = (1u << bits) - 1;
    for (int n = 0; n < N; n++) {
        while (acc_bits < bits) {
            acc |= (uint64_t)*src++ << acc_bits;
            acc_bits += 8;
        }
        values[n] = (int32_t)(acc & mask);
        acc >>= bits;
        acc_bits -= bits;
    }
}

/* BitPack, FIPS 204 algorithm 17: stores upper - w. */
static void pack_offset(const poly values, int32_t upper, int bits, uint8_t *dst)
{
    poly mapped;
    for (int n = 0; n < N; n++) {
        mapped[n] = upper - values[n];
    }
    pack_bits(mapped, bits, dst);
    wipe(mapped, sizeof(mapped));
}

/* BitUnpack, FIPS 204 algorithm 19. */
static void unpack_offset(const uint8_t *src, int32_t upper, int bits, poly values)
{
    unpack_bits(src, bits, values);
    for (int n = 0; n < N; n++) {
        values[n] = upper - values[n];
    }
}

/* Returns nonzero when a coefficient is outside [-eta, eta]. */
static int unpack_eta(const pqc_mldsa_params *p, const uint8_t *src, poly values)
{
    int32_t invalid = 0;
    unpack_bits(src, p->eta_bits, values);
    for (int n = 0; n < N; n++) {
        invalid |= (2 * p->eta - values[n]) >> 31;
        values[n] = p->eta - values[n];
    }
    return invalid != 0;
}

/* ExpandA, FIPS 204 algorithm 32. The result is already in the NTT domain. */
static void expand_a(const pqc_mldsa_params *p, const uint8_t *rho, poly *a)
{
    uint8_t block[168];
    for (int i = 0; i < p->k; i++) {
        for (int j = 0; j < p->l; j++) {
            int32_t *out = a[i * p->l + j];
            uint8_t index[2] = { (uint8_t)j, (uint8_t)i };
            pqc_shake g;
            pqc_shake128_init(&g);
            pqc_shake_absorb(&g, rho, RHO_BYTES);
            pqc_shake_absorb(&g, index, 2);

            int count = 0;
            while (count < N) {
                pqc_shake_squeeze(&g, block, sizeof(block));
                for (size_t b = 0; b < sizeof(block) && count < N; b += 3) {
                    int32_t value = block[b] | (block[b + 1] << 8) | ((block[b + 2] & 0x7F) << 16);
                    if (value < Q) {
                        out[count++] = value;
                    }
                }
            }
        }
    }
}

/*
 * x mod 5 for x in [0, 15), by a multiply and a shift. Compilers asked for
 * small code (gcc -Os, clang -Oz) turn % 5 into a division, whose time can
 * depend on the operand, and the operand here decides a secret coefficient.
 */
static int32_t mod5(int32_t x)
{
    return x - 5 * ((x * 205) >> 10);
}

/* RejBoundedPoly, FIPS 204 algorithm 31. */
static void rej_bounded_poly(const pqc_mldsa_params *p, const uint8_t *rho_prime, unsigned nonce, poly out)
{
    uint8_t block[136];
    uint8_t index[2] = { (uint8_t)nonce, (uint8_t)(nonce >> 8) };
    pqc_shake h;
    pqc_shake256_init(&h);
    pqc_shake_absorb(&h, rho_prime, 64);
    pqc_shake_absorb(&h, index, 2);

    int count = 0;
    while (count < N) {
        pqc_shake_squeeze(&h, block, sizeof(block));
        for (size_t b = 0; b < sizeof(block) && count < N; b++) {
            int32_t nibble[2] = { block[b] & 0x0F, block[b] >> 4 };
            for (int i = 0; i < 2 && count < N; i++) {
                if (p->eta == 2) {
                    if (nibble[i] < 15) {
                        out[count++] = 2 - mod5(nibble[i]);
                    }
                } else if (nibble[i] < 9) {
                    out[count++] = 4 - nibble[i];
                }
            }
        }
    }

    wipe(block, sizeof(block));
    wipe(&h, sizeof(h));
}

/* SampleInBall, FIPS 204 algorithm 29. */
static void sample_in_ball(const pqc_mldsa_params *p, const uint8_t *ctilde, poly c)
{
    uint8_t buf[8];
    pqc_shake h;
    pqc_shake256_init(&h);
    pqc_shake_absorb(&h, ctilde, (size_t)p->ctilde_bytes);
    pqc_shake_squeeze(&h, buf, 8);

    uint64_t signs = 0;
    for (int i = 0; i < 8; i++) {
        signs |= (uint64_t)buf[i] << (8 * i);
    }

    memset(c, 0, sizeof(poly));
    for (int i = N - p->tau; i < N; i++) {
        uint8_t j;
        do {
            pqc_shake_squeeze(&h, &j, 1);
        } while (j > i);
        c[i] = c[j];
        c[j] = 1 - 2 * (int32_t)(signs & 1);
        signs >>= 1;
    }
}

static void hash_public_key(const pqc_mldsa_params *p, const uint8_t *pk, uint8_t tr[TR_BYTES])
{
    pqc_shake h;
    pqc_shake256_init(&h);
    pqc_shake_absorb(&h, pk, p->public_key_bytes);
    pqc_shake_squeeze(&h, tr, TR_BYTES);
}

static void compute_mu(const uint8_t *tr, const uint8_t *ctx, size_t ctx_len,
                       const uint8_t *msg, size_t msg_len, uint8_t mu[MU_BYTES])
{
    uint8_t prefix[2] = { 0, (uint8_t)ctx_len };
    pqc_shake h;
    pqc_shake256_init(&h);
    pqc_shake_absorb(&h, tr, TR_BYTES);
    pqc_shake_absorb(&h, prefix, 2);
    pqc_shake_absorb(&h, ctx, ctx_len);
    pqc_shake_absorb(&h, msg, msg_len);
    pqc_shake_squeeze(&h, mu, MU_BYTES);
}

void pqc_mldsa_keygen(const pqc_mldsa_params *p, const uint8_t seed[PQC_MLDSA_SEED_BYTES],
                      uint8_t *pk, uint8_t *sk)
{
    uint8_t expanded[RHO_BYTES + 64 + KEY_BYTES];
    uint8_t kl[2] = { (uint8_t)p->k, (uint8_t)p->l };
    poly a[K_MAX * L_MAX];
    poly s1[L_MAX], s1_hat[L_MAX], s2[K_MAX], t[K_MAX], tmp;
    pqc_shake h;

    pqc_shake256_init(&h);
    pqc_shake_absorb(&h, seed, PQC_MLDSA_SEED_BYTES);
    pqc_shake_absorb(&h, kl, 2);
    pqc_shake_squeeze(&h, expanded, sizeof(expanded));
    const uint8_t *rho = expanded;
    const uint8_t *rho_prime = expanded + RHO_BYTES;
    const uint8_t *key = expanded + RHO_BYTES + 64;

    expand_a(p, rho, a);
    for (int i = 0; i < p->l; i++) {
        rej_bounded_poly(p, rho_prime, (unsigned)i, s1[i]);
    }
    for (int i = 0; i < p->k; i++) {
        rej_bounded_poly(p, rho_prime, (unsigned)(p->l + i), s2[i]);
    }

    memcpy(s1_hat, s1, sizeof(s1));
    ntt_vector(s1_hat, p->l);
    matrix_multiply(p, (const poly *)a, (const poly *)s1_hat, t);

    memcpy(pk, rho, RHO_BYTES);
    memcpy(sk, rho, RHO_BYTES);
    memcpy(sk + RHO_BYTES, key, KEY_BYTES);

    uint8_t *out = sk + RHO_BYTES + KEY_BYTES + TR_BYTES;
    for (int i = 0; i < p->l; i++) {
        pack_offset(s1[i], p->eta, p->eta_bits, out);
        out += 32 * p->eta_bits;
    }
    for (int i = 0; i < p->k; i++) {
        pack_offset(s2[i], p->eta, p->eta_bits, out);
        out += 32 * p->eta_bits;
    }
    for (int i = 0; i < p->k; i++) {
        inv_ntt(t[i]);
        for (int n = 0; n < N; n++) {
            /* Power2Round, FIPS 204 algorithm 35. */
            int32_t r = freeze(t[i][n] + s2[i][n]);
            int32_t r1 = (r + (1 << (D - 1)) - 1) >> D;
            tmp[n] = r1;
            t[i][n] = r - (r1 << D);
        }
        pack_bits(tmp, 10, pk + RHO_BYTES + i * 320);
        pack_offset(t[i], 1 << (D - 1), D, out);
        out += 32 * D;
    }

    hash_public_key(p, pk, sk + RHO_BYTES + KEY_BYTES);

    wipe(expanded, sizeof(expanded));
    wipe(&h, sizeof(h));
    wipe(s1, sizeof(s1));
    wipe(s1_hat, sizeof(s1_hat));
    wipe(s2, sizeof(s2));
    wipe(t, sizeof(t));
}

int pqc_mldsa_sign(const pqc_mldsa_params *p, const uint8_t *sk,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *ctx, size_t ctx_len,
                   const uint8_t *rnd, uint8_t *sig)
{
    uint8_t mu[MU_BYTES];

    if (ctx_len > 255) {
        return PQC_ERR_CONTEXT;
    }
    compute_mu(sk + RHO_BYTES + KEY_BYTES, ctx, ctx_len, msg, msg_len, mu);
    return pqc_mldsa_sign_mu(p, sk, mu, rnd, sig, NULL);
}

int pqc_mldsa_sign_internal(const pqc_mldsa_params *p, const uint8_t *sk,
                            const uint8_t *mprime, size_t mprime_len,
                            const uint8_t *rnd, uint8_t *sig, int *passes)
{
    uint8_t mu[MU_BYTES];
    pqc_shake h;

    pqc_shake256_init(&h);
    pqc_shake_absorb(&h, sk + RHO_BYTES + KEY_BYTES, TR_BYTES);
    pqc_shake_absorb(&h, mprime, mprime_len);
    pqc_shake_squeeze(&h, mu, MU_BYTES);
    return pqc_mldsa_sign_mu(p, sk, mu, rnd, sig, passes);
}

int pqc_mldsa_sign_mu(const pqc_mldsa_params *p, const uint8_t *sk,
                      const uint8_t mu[PQC_MLDSA_MU_BYTES],
                      const uint8_t *rnd, uint8_t *sig, int *passes)
{
    static const uint8_t zero_rnd[PQC_MLDSA_RND_BYTES] = { 0 };
    const int k = p->k;
    const int l = p->l;
    const int32_t gamma1 = 1 << p->gamma1_bits;
    const uint8_t *rho = sk;
    const uint8_t *key = sk + RHO_BYTES;
    const size_t w1_len = (size_t)(k * 32 * p->w1_bits);

    poly a[K_MAX * L_MAX];
    poly s1_hat[L_MAX], s2_hat[K_MAX], t0_hat[K_MAX];
    poly y[L_MAX], y_hat[L_MAX], z[L_MAX];
    poly w[K_MAX], r[K_MAX], r1[K_MAX];
    poly c, tmp;
    uint8_t hint[K_MAX][N];
    uint8_t w1_packed[W1_MAX];
    uint8_t mask_bytes[32 * 20];
    uint8_t rho_pp[64], ctilde[CTILDE_MAX];
    pqc_shake h;
    int invalid = 0;
    int count = 0;

    const uint8_t *in = sk + RHO_BYTES + KEY_BYTES + TR_BYTES;
    for (int i = 0; i < l; i++) {
        invalid |= unpack_eta(p, in, s1_hat[i]);
        in += 32 * p->eta_bits;
    }
    for (int i = 0; i < k; i++) {
        invalid |= unpack_eta(p, in, s2_hat[i]);
        in += 32 * p->eta_bits;
    }
    for (int i = 0; i < k; i++) {
        unpack_offset(in, 1 << (D - 1), D, t0_hat[i]);
        in += 32 * D;
    }
    if (invalid) {
        wipe(s1_hat, sizeof(s1_hat));
        wipe(s2_hat, sizeof(s2_hat));
        wipe(t0_hat, sizeof(t0_hat));
        return PQC_ERR_KEY;
    }

    ntt_vector(s1_hat, l);
    ntt_vector(s2_hat, k);
    ntt_vector(t0_hat, k);
    expand_a(p, rho, a);

    pqc_shake256_init(&h);
    pqc_shake_absorb(&h, key, KEY_BYTES);
    pqc_shake_absorb(&h, rnd ? rnd : zero_rnd, PQC_MLDSA_RND_BYTES);
    pqc_shake_absorb(&h, mu, MU_BYTES);
    pqc_shake_squeeze(&h, rho_pp, sizeof(rho_pp));

    unsigned kappa = 0;
    for (;;) {
        count++;

        /* ExpandMask, FIPS 204 algorithm 34. */
        for (int i = 0; i < l; i++) {
            unsigned nonce = kappa + (unsigned)i;
            uint8_t index[2] = { (uint8_t)nonce, (uint8_t)(nonce >> 8) };
            pqc_shake256_init(&h);
            pqc_shake_absorb(&h, rho_pp, sizeof(rho_pp));
            pqc_shake_absorb(&h, index, 2);
            pqc_shake_squeeze(&h, mask_bytes, (size_t)(32 * p->z_bits));
            unpack_offset(mask_bytes, gamma1, p->z_bits, y[i]);
        }
        kappa += (unsigned)l;

        memcpy(y_hat, y, sizeof(y));
        ntt_vector(y_hat, l);
        matrix_multiply(p, (const poly *)a, (const poly *)y_hat, w);
        for (int i = 0; i < k; i++) {
            int32_t low;
            inv_ntt(w[i]);
            for (int n = 0; n < N; n++) {
                w[i][n] = freeze(w[i][n]);
                decompose(p, w[i][n], &tmp[n], &low);
            }
            pack_bits(tmp, p->w1_bits, w1_packed + i * 32 * p->w1_bits);
        }

        pqc_shake256_init(&h);
        pqc_shake_absorb(&h, mu, MU_BYTES);
        pqc_shake_absorb(&h, w1_packed, w1_len);
        pqc_shake_squeeze(&h, ctilde, (size_t)p->ctilde_bytes);

        sample_in_ball(p, ctilde, c);
        ntt(c);

        int reject = 0;
        for (int i = 0; i < l && !reject; i++) {
            pointwise_multiply(c, s1_hat[i], tmp);
            inv_ntt(tmp);
            for (int n = 0; n < N; n++) {
                z[i][n] = center(y[i][n] + tmp[n]);
            }
            reject = exceeds_norm(z[i], gamma1 - p->beta);
        }

        for (int i = 0; i < k && !reject; i++) {
            pointwise_multiply(c, s2_hat[i], tmp);
            inv_ntt(tmp);
            for (int n = 0; n < N; n++) {
                r[i][n] = freeze(w[i][n] - tmp[n]);
                decompose(p, r[i][n], &r1[i][n], &tmp[n]);
            }
            reject = exceeds_norm(tmp, p->gamma2 - p->beta);
        }

        int hint_count = 0;
        for (int i = 0; i < k && !reject; i++) {
            pointwise_multiply(c, t0_hat[i], tmp);
            inv_ntt(tmp);
            for (int n = 0; n < N; n++) {
                tmp[n] = center(tmp[n]);
            }
            if (exceeds_norm(tmp, p->gamma2)) {
                reject = 1;
                break;
            }

            /* MakeHint, FIPS 204 algorithm 39, with z = -ct0 and r = w - cs2 + ct0. */
            for (int n = 0; n < N; n++) {
                int32_t high, low;
                decompose(p, freeze(r[i][n] + tmp[n]), &high, &low);
                hint[i][n] = (uint8_t)(high != r1[i][n]);
                hint_count += hint[i][n];
            }
        }

        if (!reject && hint_count <= p->omega) {
            break;
        }
    }

    /* sigEncode, FIPS 204 algorithm 26. */
    memcpy(sig, ctilde, (size_t)p->ctilde_bytes);
    uint8_t *out = sig + p->ctilde_bytes;
    for (int i = 0; i < l; i++) {
        pack_offset(z[i], gamma1, p->z_bits, out);
        out += 32 * p->z_bits;
    }

    memset(out, 0, (size_t)(p->omega + k));
    int index = 0;
    for (int i = 0; i < k; i++) {
        for (int n = 0; n < N; n++) {
            if (hint[i][n]) {
                out[index++] = (uint8_t)n;
            }
        }
        out[p->omega + i] = (uint8_t)index;
    }

    wipe(rho_pp, sizeof(rho_pp));
    wipe(mask_bytes, sizeof(mask_bytes));
    wipe(&h, sizeof(h));
    wipe(s1_hat, sizeof(s1_hat));
    wipe(s2_hat, sizeof(s2_hat));
    wipe(t0_hat, sizeof(t0_hat));
    wipe(y, sizeof(y));
    wipe(y_hat, sizeof(y_hat));
    /* With the signature, w gives c*s2 - c*t0 and r gives c*t0. */
    wipe(w, sizeof(w));
    wipe(r, sizeof(r));
    wipe(tmp, sizeof(tmp));
    if (passes) {
        *passes = count;
    }
    return PQC_OK;
}

int pqc_mldsa_verify(const pqc_mldsa_params *p, const uint8_t *pk, size_t pk_len,
                     const uint8_t *msg, size_t msg_len,
                     const uint8_t *ctx, size_t ctx_len,
                     const uint8_t *sig, size_t sig_len)
{
    const int k = p->k;
    const int l = p->l;
    const int32_t gamma1 = 1 << p->gamma1_bits;
    const size_t w1_len = (size_t)(k * 32 * p->w1_bits);

    poly a[K_MAX * L_MAX];
    poly z[L_MAX], w[K_MAX];
    poly c, t1, tmp;
    uint8_t hint[K_MAX][N];
    uint8_t w1_packed[W1_MAX];
    uint8_t tr[TR_BYTES], mu[MU_BYTES], expected[CTILDE_MAX];
    pqc_shake h;

    if (pk_len != p->public_key_bytes || sig_len != p->signature_bytes || ctx_len > 255) {
        return 0;
    }

    const uint8_t *ctilde = sig;
    const uint8_t *in = sig + p->ctilde_bytes;
    for (int i = 0; i < l; i++) {
        unpack_offset(in, gamma1, p->z_bits, z[i]);
        in += 32 * p->z_bits;
        if (exceeds_norm(z[i], gamma1 - p->beta)) {
            return 0;
        }
    }

    /* HintBitUnpack, FIPS 204 algorithm 21. */
    const uint8_t *hint_bytes = in;
    memset(hint, 0, sizeof(hint));
    int index = 0;
    for (int i = 0; i < k; i++) {
        int end = hint_bytes[p->omega + i];
        if (end < index || end > p->omega) {
            return 0;
        }
        int first = index;
        for (; index < end; index++) {
            if (index > first && hint_bytes[index - 1] >= hint_bytes[index]) {
                return 0;
            }
            hint[i][hint_bytes[index]] = 1;
        }
    }
    for (; index < p->omega; index++) {
        if (hint_bytes[index] != 0) {
            return 0;
        }
    }

    hash_public_key(p, pk, tr);
    compute_mu(tr, ctx, ctx_len, msg, msg_len, mu);

    expand_a(p, pk, a);
    sample_in_ball(p, ctilde, c);
    ntt(c);

    ntt_vector(z, l);
    matrix_multiply(p, (const poly *)a, (const poly *)z, w);

    for (int i = 0; i < k; i++) {
        unpack_bits(pk + RHO_BYTES + i * 320, 10, t1);
        for (int n = 0; n < N; n++) {
            t1[n] <<= D;
        }
        ntt(t1);
        pointwise_multiply(c, t1, tmp);
        for (int n = 0; n < N; n++) {
            w[i][n] = reduce32(w[i][n] - tmp[n]);
        }
        inv_ntt(w[i]);
        for (int n = 0; n < N; n++) {
            tmp[n] = use_hint(p, freeze(w[i][n]), hint[i][n]);
        }
        pack_bits(tmp, p->w1_bits, w1_packed + i * 32 * p->w1_bits);
    }

    pqc_shake256_init(&h);
    pqc_shake_absorb(&h, mu, MU_BYTES);
    pqc_shake_absorb(&h, w1_packed, w1_len);
    pqc_shake_squeeze(&h, expected, (size_t)p->ctilde_bytes);

    uint8_t diff = 0;
    for (int i = 0; i < p->ctilde_bytes; i++) {
        diff |= expected[i] ^ ctilde[i];
    }
    return diff == 0;
}
