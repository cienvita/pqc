/*
 * The branch-free arithmetic checked against the definitions in FIPS 204,
 * written here the obvious way with % and comparisons. The functions under
 * test are static, so this file takes in the source itself.
 */

#include "../src/mldsa.c"

#include <inttypes.h>
#include <stdio.h>

static int failures;

#define CHECK(condition, ...) \
    do { \
        if (!(condition)) { \
            if (failures++ < 20) { \
                printf("FAIL %s:%d: ", __func__, __LINE__); \
                printf(__VA_ARGS__); \
                printf("\n"); \
            } \
        } \
    } while (0)

static const pqc_mldsa_params *const sets[] = { &pqc_mldsa_44, &pqc_mldsa_65, &pqc_mldsa_87 };

/* SplitMix64, so that the inputs are the same on every run. */
static uint64_t random_state;

static uint64_t random_next(void)
{
    uint64_t z = (random_state += 0x9E3779B97F4A7C15u);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9u;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBu;
    return z ^ (z >> 31);
}

/* A value in [low, high). */
static int32_t random_range(int32_t low, int32_t high)
{
    uint64_t span = (uint64_t)((int64_t)high - low);
    return (int32_t)(low + (int64_t)(random_next() % span));
}

static void check_reduction(int32_t a)
{
    int32_t expected = (int32_t)(((int64_t)a % Q + Q) % Q);
    int32_t centred = expected > (Q - 1) / 2 ? expected - Q : expected;
    CHECK(freeze(a) == expected && center(a) == centred,
          "freeze(%" PRId32 ") = %" PRId32 ", center = %" PRId32, a, freeze(a), center(a));
}

static void freeze_and_center_reduce_mod_q(void)
{
    /* reduce32 takes any a up to 2^31 - 2^22 - 1. */
    const int64_t max = (INT64_C(1) << 31) - (INT64_C(1) << 22) - 1;
    const int32_t centres[] = {
        INT32_MIN + 1024, -9 * Q, -Q, -(Q - 1) / 2, 0, (Q - 1) / 2, Q, 9 * Q, (int32_t)max - 1024,
    };

    for (int64_t a = INT32_MIN; a <= max; a += 509) {
        check_reduction((int32_t)a);
    }
    for (size_t i = 0; i < sizeof(centres) / sizeof(centres[0]); i++) {
        for (int32_t a = centres[i] - 1024; a <= centres[i] + 1024; a++) {
            check_reduction(a);
        }
    }
}

static void decompose_matches_algorithm_36_for_every_input(const pqc_mldsa_params *p)
{
    int32_t alpha = 2 * p->gamma2;
    for (int32_t r = 0; r < Q; r++) {
        /* r mod+- alpha in (-alpha/2, alpha/2]. */
        int32_t r0 = r % alpha;
        int32_t r1, high, low;
        if (r0 > alpha / 2) {
            r0 -= alpha;
        }
        if (r - r0 == Q - 1) {
            r1 = 0;
            r0--;
        } else {
            r1 = (r - r0) / alpha;
        }
        decompose(p, r, &high, &low);
        CHECK(high == r1 && low == r0, "%s: decompose(%" PRId32 ")", p->name, r);
    }
}

static void use_hint_matches_algorithm_40_for_every_input(const pqc_mldsa_params *p)
{
    int32_t m = (Q - 1) / (2 * p->gamma2);
    for (int32_t r = 0; r < Q; r++) {
        int32_t r1, r0;
        decompose(p, r, &r1, &r0);
        int32_t expected = r0 > 0 ? (r1 + 1) % m : (r1 - 1 + m) % m;
        CHECK(use_hint(p, r, 0) == r1 && use_hint(p, r, 1) == expected, "%s: use_hint(%" PRId32 ")", p->name, r);
    }
}

static void check_montgomery(int64_t a)
{
    /* r * 2^32 = a mod Q, with both sides reduced first to keep the product in 64 bits. */
    int32_t r = montgomery_reduce(a);
    int64_t lhs = ((int64_t)r % Q + Q) % Q * ((INT64_C(1) << 32) % Q) % Q;
    int64_t rhs = (a % Q + Q) % Q;
    CHECK(r > -Q && r < Q && lhs == rhs, "montgomery_reduce(%" PRId64 ") = %" PRId32, a, r);
}

static void montgomery_reduce_divides_by_two_to_the_32(void)
{
    /* Contract: |a| < 2^31 * Q, result in (-Q, Q) and congruent to a * 2^-32. */
    const int64_t limit = (INT64_C(1) << 31) * Q;
    const int64_t edges[] = {
        0, 1, -1, Q, -Q, (int64_t)Q * Q, -(int64_t)Q * Q, limit - 1, 1 - limit,
        INT64_C(1) << 32, -(INT64_C(1) << 32),
    };

    random_state = 21;
    for (int i = 0; i < 2000000; i++) {
        check_montgomery((int64_t)random_next() % limit);
    }
    for (size_t i = 0; i < sizeof(edges) / sizeof(edges[0]); i++) {
        check_montgomery(edges[i]);
    }
}

static void mod5_matches_the_remainder_on_its_whole_domain(void)
{
    for (int32_t x = 0; x < 15; x++) {
        CHECK(mod5(x) == x % 5, "mod5(%" PRId32 ") = %" PRId32, x, mod5(x));
    }
}

static void exceeds_norm_is_true_from_the_bound_upwards(const pqc_mldsa_params *p)
{
    const int32_t gamma1 = 1 << p->gamma1_bits;
    const int32_t bounds[] = { gamma1 - p->beta, p->gamma2 - p->beta, p->gamma2 };
    const int positions[] = { 0, 7, 8, 255 };

    for (int b = 0; b < 3; b++) {
        const int32_t bound = bounds[b];
        const int32_t values[] = { 0, 1, bound - 1, bound, bound + 1, (Q - 1) / 2 };
        for (int v = 0; v < 6; v++) {
            for (int i = 0; i < 4; i++) {
                poly a = { 0 };
                a[positions[i]] = values[v];
                CHECK(exceeds_norm(a, bound) == (values[v] >= bound), "%s: %" PRId32, p->name, values[v]);
                a[positions[i]] = -values[v];
                CHECK(exceeds_norm(a, bound) == (values[v] >= bound), "%s: -%" PRId32, p->name, values[v]);
            }
        }
    }
}

static void ntt_outputs_stay_inside_the_documented_bounds(void)
{
    /* ntt: |input| < Q gives |output| < 9Q. inv_ntt: |input| < Q gives |output| < Q. */
    random_state = 22;
    for (int round = 0; round < 500; round++) {
        poly a, forward, inverse;
        for (int n = 0; n < N; n++) {
            switch (round % 4) {
            case 0: a[n] = Q - 1; break;
            case 1: a[n] = -(Q - 1); break;
            case 2: a[n] = random_next() & 1 ? Q - 1 : -(Q - 1); break;
            default: a[n] = random_range(-(Q - 1), Q); break;
            }
        }

        memcpy(forward, a, sizeof(a));
        ntt(forward);
        memcpy(inverse, a, sizeof(a));
        inv_ntt(inverse);
        for (int n = 0; n < N; n++) {
            CHECK(forward[n] > -9 * Q && forward[n] < 9 * Q, "ntt output %" PRId32, forward[n]);
            CHECK(inverse[n] > -Q && inverse[n] < Q, "inv_ntt output %" PRId32, inverse[n]);
        }
    }
}

static void inverse_undoes_forward_up_to_the_montgomery_factor(void)
{
    const int64_t mont = (INT64_C(1) << 32) % Q;
    poly input, a;

    random_state = 12;
    for (int n = 0; n < N; n++) {
        input[n] = random_range(0, Q);
    }
    memcpy(a, input, sizeof(a));
    ntt(a);
    for (int n = 0; n < N; n++) {
        a[n] %= Q;
    }
    inv_ntt(a);
    for (int n = 0; n < N; n++) {
        CHECK((a[n] % Q + Q) % Q == input[n] * mont % Q, "coefficient %d", n);
    }
}

int main(void)
{
    freeze_and_center_reduce_mod_q();
    montgomery_reduce_divides_by_two_to_the_32();
    mod5_matches_the_remainder_on_its_whole_domain();
    ntt_outputs_stay_inside_the_documented_bounds();
    inverse_undoes_forward_up_to_the_montgomery_factor();
    for (int i = 0; i < 3; i++) {
        decompose_matches_algorithm_36_for_every_input(sets[i]);
        use_hint_matches_algorithm_40_for_every_input(sets[i]);
        exceeds_norm_is_true_from_the_bound_upwards(sets[i]);
    }

    printf("arithmetic: %s\n", failures ? "FAIL" : "ok");
    return failures != 0;
}
