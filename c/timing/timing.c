/*
 * Timing leak detection in the manner of dudect (Reparaz, Balasch,
 * Verbauwhede, 2017): time an operation on inputs of two classes, one fixed
 * and one random, in random order, and compare the two sets of timings with
 * Welch's t-test. A large |t| means the running time depends on the input.
 * See README.md in this directory.
 *
 * The functions under test are static, so this file takes in the source.
 */

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#define _GNU_SOURCE
#include <sched.h>
#include <time.h>
#include <unistd.h>
#endif

#include "../src/mldsa.c"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>

#define BATCH 16
#define POOL_SIZE 256
#define MESSAGE_BYTES 34
#define SECRET_OFFSET (RHO_BYTES + KEY_BYTES + TR_BYTES)
#define SK_MAX 4896
#define SIG_MAX 4627

typedef struct timing_case timing_case;

struct timing_case {
    const char *name;
    /* Running time is known to depend on the class: a check that the test can see a leak. */
    int variable;
    int measurements;
    /*
     * Untimed: load the next input of the given class (0 fixed, 1 random) into
     * the buffers that run reads. Both classes must go through the same
     * buffers so that the timed code sees the same addresses and cache state.
     */
    void (*prepare)(const timing_case *c, int cls);
    /* Timed. */
    void (*run)(const timing_case *c);
    const pqc_mldsa_params *p;
    int extreme;
};

typedef struct {
    uint8_t sk[SK_MAX];
    uint8_t message[MESSAGE_BYTES];
    uint8_t rnd[PQC_MLDSA_RND_BYTES];
} sign_input;

static poly work[BATCH], other, result;
static uint8_t bytes_a[4096], bytes_b[4096], bytes_other[4096];
static uint8_t packed[BATCH * 32 * 4];
static sign_input pools[2][POOL_SIZE], current;
static const timing_case *pools_owner;
static uint8_t signature[SIG_MAX];
static volatile int32_t sink;

/* SplitMix64. */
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

static void random_bytes(uint8_t *out, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        out[i] = (uint8_t)random_next();
    }
}

/*
 * Random bytes in b for class 1 and a copy of a for class 0, by masking: both
 * classes run the same instructions and touch the same memory before the
 * timed code, so the cache and predictor state it starts from does not depend
 * on the class.
 */
static void prepare_bytes(const timing_case *c, int cls)
{
    uint8_t mask = (uint8_t)-cls;
    (void)c;
    random_bytes(bytes_a, sizeof(bytes_a));
    random_bytes(bytes_other, sizeof(bytes_other));
    for (size_t i = 0; i < sizeof(bytes_b); i++) {
        bytes_b[i] = bytes_a[i] ^ (bytes_other[i] & mask);
    }
}

/* A comparison that stops at the first difference: the test must report this one. */
static void run_early_exit(const timing_case *c)
{
    int32_t equal = 1;
    (void)c;
    for (size_t i = 0; i < sizeof(bytes_a); i++) {
        if (bytes_a[i] != bytes_b[i]) {
            equal = 0;
            break;
        }
    }
    sink ^= equal;
}

/* Zero coefficients for class 0, coefficients below Q in absolute value for class 1. */
static void prepare_polys(const timing_case *c, int cls)
{
    (void)c;
    for (int i = 0; i < BATCH; i++) {
        for (int n = 0; n < N; n++) {
            work[i][n] = random_range(-(Q - 1), Q) & -cls;
        }
    }
}

/* Both classes drawn the same way: the test must not report this one. */
static void prepare_same_distribution(const timing_case *c, int cls)
{
    (void)cls;
    prepare_polys(c, 1);
}

/* Several polynomials per measurement, because one takes about a timer tick on Windows. */
static void run_ntt(const timing_case *c)
{
    (void)c;
    for (int i = 0; i < BATCH; i++) {
        ntt(work[i]);
    }
}

static void run_inverse_ntt(const timing_case *c)
{
    (void)c;
    for (int i = 0; i < BATCH; i++) {
        inv_ntt(work[i]);
    }
}

static void run_pointwise_multiply(const timing_case *c)
{
    (void)c;
    for (int i = 0; i < BATCH; i++) {
        pointwise_multiply(work[i], other, result);
    }
    sink ^= result[0];
}

static void prepare_reduce(const timing_case *c, int cls)
{
    (void)c;
    for (int i = 0; i < BATCH; i++) {
        for (int n = 0; n < N; n++) {
            work[i][n] = random_range(-(1 << 30), 1 << 30) & -cls;
        }
    }
}

/* freeze, center, decompose and the norm check, as the rejection loop uses them. */
static void run_reduce(const timing_case *c)
{
    int32_t acc = 0;
    for (int i = 0; i < BATCH; i++) {
        for (int n = 0; n < N; n++) {
            int32_t a = work[i][n], high;
            decompose(c->p, freeze(a), &high, &result[n]);
            acc ^= high ^ center(a);
        }
        acc ^= exceeds_norm(result, c->p->gamma2 - c->p->beta);
    }
    sink ^= acc;
}

/* The all-zero encoding for class 0, random valid s1 and s2 encodings for class 1. */
static void prepare_unpack_eta(const timing_case *c, int cls)
{
    const int size = 32 * c->p->eta_bits;
    for (int i = 0; i < BATCH; i++) {
        for (int n = 0; n < N; n++) {
            result[n] = random_range(0, 2 * c->p->eta + 1) & -cls;
        }
        pack_bits(result, c->p->eta_bits, packed + i * size);
    }
}

/* Private key s1 and s2 decoding, with the range check, on valid encodings. */
static void run_unpack_eta(const timing_case *c)
{
    const int size = 32 * c->p->eta_bits;
    int32_t acc = 0;
    for (int i = 0; i < BATCH; i++) {
        acc ^= unpack_eta(c->p, packed + i * size, result);
    }
    sink ^= acc;
}

/*
 * Whole signatures. The fixed class signs with one private key, the random
 * class with a new one each time; messages and rnd are random in both.
 *
 * Signing time legitimately depends on public values, and those are held
 * equal between the classes so that only the secret parts differ:
 * - every key has the same rho, so ExpandA does the same work;
 * - only inputs that sign in one pass of the rejection loop are used, because
 *   the number of passes is public by design and would otherwise dominate;
 * - every signature has the same number of hints. The count is in the
 *   signature, and the time to write the hints follows it.
 * The secret parts (K, s1, s2, t0) of a random key are uniform over their
 * valid encodings; signing does not need them to be consistent with a public
 * key. The fixed key is either one such draw or, for the extreme variant, the
 * all-zero encoding: every s1 and s2 coefficient equal to eta, every t0
 * coefficient equal to 2^12.
 */

/* rho, the same for every key, and zeros elsewhere. */
static void public_part(const pqc_mldsa_params *p, uint8_t *sk)
{
    memset(sk, 0, p->private_key_bytes);
    for (int i = 0; i < RHO_BYTES; i++) {
        sk[i] = (uint8_t)i;
    }
}

static void random_key(const pqc_mldsa_params *p, uint8_t *sk)
{
    const size_t size = (size_t)(32 * p->eta_bits);
    size_t offset = SECRET_OFFSET;
    poly values;

    public_part(p, sk);
    random_bytes(sk + RHO_BYTES, SECRET_OFFSET - RHO_BYTES);
    for (int i = 0; i < p->l + p->k; i++) {
        for (int n = 0; n < N; n++) {
            values[n] = random_range(0, 2 * p->eta + 1);
        }
        pack_bits(values, p->eta_bits, sk + offset);
        offset += size;
    }

    /* Every 13-bit pattern is a valid t0 coefficient. */
    random_bytes(sk + offset, p->private_key_bytes - offset);
}

/* M' for an empty context: a zero byte and a zero length, then the message. */
static void random_message(sign_input *in)
{
    random_bytes(in->message, MESSAGE_BYTES);
    in->message[0] = 0;
    in->message[1] = 0;
    random_bytes(in->rnd, sizeof(in->rnd));
}

/* Signs, and returns the hint count if that took one pass of the rejection loop, otherwise -1. */
static int one_pass_hint_count(const pqc_mldsa_params *p, const sign_input *in)
{
    int passes = 0;
    if (pqc_mldsa_sign_internal(p, in->sk, in->message, MESSAGE_BYTES, in->rnd, signature, &passes) != PQC_OK) {
        fputs("signing failed while building the inputs\n", stderr);
        exit(2);
    }

    /* The last byte of the hint encoding is the running total after the last polynomial. */
    return passes == 1 ? signature[p->signature_bytes - 1] : -1;
}

static int compare_int(const void *a, const void *b)
{
    return *(const int *)a - *(const int *)b;
}

/* The median hint count over one-pass signatures with random keys. */
static int typical_hint_count(const pqc_mldsa_params *p)
{
    int counts[65];
    for (int filled = 0; filled < 65;) {
        random_key(p, current.sk);
        random_message(&current);
        int hints = one_pass_hint_count(p, &current);
        if (hints >= 0) {
            counts[filled++] = hints;
        }
    }
    qsort(counts, 65, sizeof(counts[0]), compare_int);
    return counts[32];
}

static void build_pools(const timing_case *c)
{
    const pqc_mldsa_params *p = c->p;
    static uint8_t fixed_sk[SK_MAX];
    const int hints = typical_hint_count(p);

    if (c->extreme) {
        public_part(p, fixed_sk);
    } else {
        random_key(p, fixed_sk);
    }
    for (int cls = 0; cls < 2; cls++) {
        for (int filled = 0; filled < POOL_SIZE;) {
            sign_input *in = &pools[cls][filled];
            if (cls == 0) {
                memcpy(in->sk, fixed_sk, p->private_key_bytes);
            } else {
                random_key(p, in->sk);
            }
            random_message(in);
            if (one_pass_hint_count(p, in) == hints) {
                filled++;
            }
        }
    }
    pools_owner = c;
}

static void prepare_sign(const timing_case *c, int cls)
{
    if (pools_owner != c) {
        build_pools(c);
    }
    current = pools[cls][random_next() % POOL_SIZE];
}

static void run_sign(const timing_case *c)
{
    sink ^= pqc_mldsa_sign_internal(c->p, current.sk, current.message, MESSAGE_BYTES, current.rnd, signature, NULL);
}

#define POLY_CASE(name, run) { name, 0, 100000, prepare_polys, run, NULL, 0 }
#define SIGN_CASES(set, p) \
    { "sign-" set "-fixed-key", 0, 30000, prepare_sign, run_sign, p, 0 }, \
    { "sign-" set "-extreme-key", 0, 30000, prepare_sign, run_sign, p, 1 }

static const timing_case cases[] = {
    { "control-early-exit", 1, 20000, prepare_bytes, run_early_exit, NULL, 0 },
    { "control-same-distribution", 0, 100000, prepare_same_distribution, run_ntt, NULL, 0 },
    POLY_CASE("ntt", run_ntt),
    POLY_CASE("inverse-ntt", run_inverse_ntt),
    POLY_CASE("pointwise-multiply", run_pointwise_multiply),
    { "reduce-decompose-norm-ML-DSA-44", 0, 100000, prepare_reduce, run_reduce, &pqc_mldsa_44, 0 },
    { "reduce-decompose-norm-ML-DSA-65", 0, 100000, prepare_reduce, run_reduce, &pqc_mldsa_65, 0 },
    { "unpack-eta-ML-DSA-44", 0, 100000, prepare_unpack_eta, run_unpack_eta, &pqc_mldsa_44, 0 },
    { "unpack-eta-ML-DSA-65", 0, 100000, prepare_unpack_eta, run_unpack_eta, &pqc_mldsa_65, 0 },
    SIGN_CASES("ML-DSA-44", &pqc_mldsa_44),
    SIGN_CASES("ML-DSA-65", &pqc_mldsa_65),
    SIGN_CASES("ML-DSA-87", &pqc_mldsa_87),
};

#define CASE_COUNT (sizeof(cases) / sizeof(cases[0]))

/* A monotonic clock in ticks, and the number of ticks in a microsecond. */
static double ticks_per_microsecond;

#if defined(_WIN32)
static int64_t timer_now(void)
{
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return t.QuadPart;
}

/* One core and a raised priority cut the noise from migration and preemption. */
static void timer_init(void)
{
    LARGE_INTEGER frequency;
    SYSTEM_INFO info;
    QueryPerformanceFrequency(&frequency);
    ticks_per_microsecond = (double)frequency.QuadPart / 1e6;
    GetSystemInfo(&info);
    if (!SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS)
        || !SetProcessAffinityMask(GetCurrentProcess(), (DWORD_PTR)1 << (info.dwNumberOfProcessors > 2 ? 2 : 0))) {
        printf("# could not set priority or affinity: error %lu\n", (unsigned long)GetLastError());
    }
}
#else
static int64_t timer_now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

/* One core cuts the noise from migration. Raising the priority needs privileges, so it is left to the caller. */
static void timer_init(void)
{
    ticks_per_microsecond = 1e3;
#if defined(__linux__)
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(sysconf(_SC_NPROCESSORS_ONLN) > 2 ? 2 : 0, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0) {
        printf("# could not set affinity\n");
    }
#endif
}
#endif

/* Online mean and variance per class, and Welch's t statistic between the two. */
typedef struct {
    double n[2], mean[2], m2[2];
} welch;

static void welch_add(welch *w, int cls, double x)
{
    double delta = x - w->mean[cls];
    w->n[cls]++;
    w->mean[cls] += delta / w->n[cls];
    w->m2[cls] += delta * (x - w->mean[cls]);
}

static double welch_t(const welch *w)
{
    if (w->n[0] < 2 || w->n[1] < 2) {
        return 0;
    }
    double variance = w->m2[0] / (w->n[0] - 1) / w->n[0] + w->m2[1] / (w->n[1] - 1) / w->n[1];
    return variance == 0 ? 0 : (w->mean[0] - w->mean[1]) / sqrt(variance);
}

static int compare_ticks(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

typedef struct {
    double mean_fixed, mean_random, max_t;
} timing_result;

static timing_result measure(const timing_case *c, size_t measurements, uint64_t seed)
{
    /*
     * Timings above each of these percentiles of all measurements are dropped
     * in turn, as dudect does: interrupts put a long tail on the upper end,
     * and a leak may show only below it. 100 keeps everything.
     */
    static const int crop_percentiles[] = { 100, 99, 95, 90, 75, 50, 25 };
    timing_result r = { 0, 0, 0 };
    uint8_t *classes = malloc(measurements);
    int64_t *ticks = malloc(measurements * sizeof(*ticks));
    int64_t *sorted = malloc(measurements * sizeof(*sorted));
    if (!classes || !ticks || !sorted) {
        fputs("out of memory\n", stderr);
        exit(2);
    }

    /* Bring the caches, the predictors and the clock frequency to a steady state. */
    random_state = seed;
    size_t warmup = measurements / 10 > 2000 ? measurements / 10 : 2000;
    for (size_t i = 0; i < warmup; i++) {
        c->prepare(c, (int)(random_next() & 1));
        c->run(c);
    }

    for (size_t i = 0; i < measurements; i++) {
        int cls = (int)(random_next() & 1);
        c->prepare(c, cls);
        int64_t start = timer_now();
        c->run(c);
        int64_t end = timer_now();
        classes[i] = (uint8_t)cls;
        ticks[i] = end - start;
    }

    memcpy(sorted, ticks, measurements * sizeof(*ticks));
    qsort(sorted, measurements, sizeof(*sorted), compare_ticks);
    for (size_t k = 0; k < sizeof(crop_percentiles) / sizeof(crop_percentiles[0]); k++) {
        int percentile = crop_percentiles[k];
        size_t index = measurements * (size_t)percentile / 100;
        int64_t limit = sorted[index < measurements ? index : measurements - 1];
        welch w = { { 0, 0 }, { 0, 0 }, { 0, 0 } };
        for (size_t i = 0; i < measurements; i++) {
            if (percentile >= 100 || ticks[i] <= limit) {
                welch_add(&w, classes[i], (double)ticks[i]);
            }
        }
        if (percentile >= 100) {
            r.mean_fixed = w.mean[0] / ticks_per_microsecond;
            r.mean_random = w.mean[1] / ticks_per_microsecond;
        }
        double t = fabs(welch_t(&w));
        if (t > r.max_t) {
            r.max_t = t;
        }
    }

    free(classes);
    free(ticks);
    free(sorted);
    return r;
}

static int selected(const timing_case *c, int filter_count, char **filters)
{
    for (int i = 0; i < filter_count; i++) {
        if (strncmp(c->name, filters[i], strlen(filters[i])) == 0) {
            return 1;
        }
    }
    return filter_count == 0;
}

int main(int argc, char **argv)
{
    size_t measurements = 0;
    double threshold = 10;
    int list = 0, filter_count = 0, unexpected = 0;
    char **filters = argv;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--n") == 0 && i + 1 < argc) {
            measurements = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--threshold") == 0 && i + 1 < argc) {
            threshold = strtod(argv[++i], NULL);
        } else if (strcmp(argv[i], "--list") == 0) {
            list = 1;
        } else {
            filters[filter_count++] = argv[i];
        }
    }

    if (list) {
        for (size_t i = 0; i < CASE_COUNT; i++) {
            printf("%-34s%s\n", cases[i].name, cases[i].variable ? "Variable" : "Constant");
        }
        return 0;
    }

    timer_init();
    random_state = 5;
    for (int n = 0; n < N; n++) {
        other[n] = random_range(-(Q - 1), Q);
    }

#if defined(__clang__)
    printf("# clang %s, ", __clang_version__);
#elif defined(__GNUC__)
    printf("# gcc %s, ", __VERSION__);
#elif defined(_MSC_VER)
    printf("# MSVC %d, ", _MSC_VER);
#else
    printf("# ");
#endif
    printf("%d-bit, %.1f MHz timer, |t| threshold %g\n", (int)(8 * sizeof(void *)), ticks_per_microsecond, threshold);
    printf("%-34s%9s%11s%11s%10s  result\n", "case", "n", "fixed us", "random us", "max |t|");

    for (size_t i = 0; i < CASE_COUNT; i++) {
        const timing_case *c = &cases[i];
        if (!selected(c, filter_count, filters)) {
            continue;
        }
        size_t n = measurements ? measurements : (size_t)c->measurements;
        timing_result r = measure(c, n, 1);
        int leak = r.max_t >= threshold;
        const char *verdict = !leak && !c->variable ? "ok"
            : leak && !c->variable ? "LEAK"
            : leak ? "varies, as expected"
            : "NO DIFFERENCE, expected one";
        unexpected += leak != c->variable;
        printf("%-34s%9zu%11.3f%11.3f%10.2f  %s\n", c->name, n, r.mean_fixed, r.mean_random, r.max_t, verdict);
        fflush(stdout);
    }
    return unexpected != 0;
}
