/*
 * Inputs that FIPS 204 requires to be rejected, built by altering one field
 * of a valid signature or key, and the properties of signing that do not
 * need a known answer.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/mldsa.h"

#define SECRET_OFFSET (32 + 32 + 64)

static int failures;

#define CHECK(condition, what) \
    do { \
        if (!(condition)) { \
            failures++; \
            printf("FAIL %s:%d: %s: %s\n", __func__, __LINE__, p->name, what); \
        } \
    } while (0)

static void *allocate(size_t len)
{
    void *p = calloc(1, len);
    if (!p) {
        fputs("out of memory\n", stderr);
        exit(2);
    }
    return p;
}

static uint8_t *copy(const uint8_t *src, size_t len)
{
    uint8_t *dst = allocate(len);
    memcpy(dst, src, len);
    return dst;
}

static void generate(const pqc_mldsa_params *p, unsigned n, uint8_t *pk, uint8_t *sk)
{
    uint8_t seed[PQC_MLDSA_SEED_BYTES];
    for (unsigned i = 0; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(n * 31 + i);
    }
    pqc_mldsa_keygen(p, seed, pk, sk);
}

static int verify(const pqc_mldsa_params *p, const uint8_t *pk, const uint8_t *msg, size_t msg_len, const uint8_t *sig)
{
    return pqc_mldsa_verify(p, pk, p->public_key_bytes, msg, msg_len, NULL, 0, sig, p->signature_bytes);
}

static void deterministic_signing_is_repeatable_and_rnd_changes_the_signature(const pqc_mldsa_params *p)
{
    uint8_t *pk = allocate(p->public_key_bytes), *sk = allocate(p->private_key_bytes);
    uint8_t *sig1 = allocate(p->signature_bytes), *sig2 = allocate(p->signature_bytes);
    const uint8_t msg[100] = { 0 };
    uint8_t rnd[PQC_MLDSA_RND_BYTES];

    generate(p, 3, pk, sk);
    CHECK(pqc_mldsa_sign(p, sk, msg, sizeof(msg), NULL, 0, NULL, sig1) == PQC_OK, "sign");
    CHECK(pqc_mldsa_sign(p, sk, msg, sizeof(msg), NULL, 0, NULL, sig2) == PQC_OK, "sign");
    CHECK(memcmp(sig1, sig2, p->signature_bytes) == 0, "deterministic signatures differ");

    /* NULL and 32 zero bytes are the same rnd. */
    memset(rnd, 0, sizeof(rnd));
    CHECK(pqc_mldsa_sign(p, sk, msg, sizeof(msg), NULL, 0, rnd, sig2) == PQC_OK, "sign");
    CHECK(memcmp(sig1, sig2, p->signature_bytes) == 0, "zero rnd differs from NULL");

    memset(rnd, 1, sizeof(rnd));
    CHECK(pqc_mldsa_sign(p, sk, msg, sizeof(msg), NULL, 0, rnd, sig2) == PQC_OK, "sign");
    CHECK(memcmp(sig1, sig2, p->signature_bytes) != 0, "rnd did not change the signature");

    free(pk);
    free(sk);
    free(sig1);
    free(sig2);
}

static void any_flipped_signature_bit_region_fails_verification(const pqc_mldsa_params *p)
{
    uint8_t *pk = allocate(p->public_key_bytes), *sk = allocate(p->private_key_bytes);
    uint8_t *other_pk = allocate(p->public_key_bytes);
    uint8_t *sig = allocate(p->signature_bytes);
    const uint8_t msg[] = "tamper";

    generate(p, 4, pk, sk);
    CHECK(pqc_mldsa_sign(p, sk, msg, sizeof(msg), NULL, 0, NULL, sig) == PQC_OK, "sign");
    CHECK(verify(p, pk, msg, sizeof(msg), sig), "valid signature refused");

    for (size_t i = 0; i < p->signature_bytes; i += 17) {
        sig[i] ^= 0x01;
        CHECK(!verify(p, pk, msg, sizeof(msg), sig), "flipped bit accepted");
        sig[i] ^= 0x01;
    }
    CHECK(!pqc_mldsa_verify(p, pk, p->public_key_bytes, msg, sizeof(msg), NULL, 0, sig, p->signature_bytes - 1),
          "short signature accepted");

    generate(p, 5, other_pk, sk);
    CHECK(!verify(p, other_pk, msg, sizeof(msg), sig), "another key accepted");

    free(pk);
    free(sk);
    free(other_pk);
    free(sig);
}

/*
 * HintBitUnpack, FIPS 204 algorithm 21, returns an error in three places and
 * each has to hold for signatures to be strongly unforgeable.
 */
static void verify_rejects_each_kind_of_malformed_hint(const pqc_mldsa_params *p)
{
    uint8_t *pk = allocate(p->public_key_bytes), *sk = allocate(p->private_key_bytes);
    uint8_t *sig = allocate(p->signature_bytes);
    const size_t omega = (size_t)p->omega, k = (size_t)p->k;
    const size_t hints = p->signature_bytes - (omega + k);
    uint8_t msg[1];
    size_t poly = 0, start = 0;
    int found = 0;

    /* A signature with two hints in one polynomial, and where that polynomial's indices start. */
    generate(p, 30, pk, sk);
    for (unsigned n = 0; n < 100 && !found; n++) {
        msg[0] = (uint8_t)n;
        CHECK(pqc_mldsa_sign(p, sk, msg, 1, NULL, 0, NULL, sig) == PQC_OK, "sign");
        start = 0;
        for (poly = 0; poly < k; poly++) {
            size_t end = sig[hints + omega + poly];
            if (end - start >= 2) {
                found = 1;
                break;
            }
            start = end;
        }
    }
    CHECK(found, "no signature with two hints in one polynomial");
    if (found) {
        const size_t total = sig[hints + omega + k - 1];
        uint8_t *bad;
        CHECK(verify(p, pk, msg, 1, sig), "valid signature refused");

        bad = copy(sig, p->signature_bytes);
        bad[hints + start] = sig[hints + start + 1];
        bad[hints + start + 1] = sig[hints + start];
        CHECK(!verify(p, pk, msg, 1, bad), "indices in decreasing order");
        free(bad);

        bad = copy(sig, p->signature_bytes);
        bad[hints + start + 1] = bad[hints + start];
        CHECK(!verify(p, pk, msg, 1, bad), "repeated index");
        free(bad);

        bad = copy(sig, p->signature_bytes);
        bad[hints + omega + k - 1] = (uint8_t)(omega + 1);
        CHECK(!verify(p, pk, msg, 1, bad), "count above omega");
        free(bad);

        bad = copy(sig, p->signature_bytes);
        bad[hints + omega + poly] = (uint8_t)(start + 2);
        for (size_t i = poly + 1; i < k; i++) {
            bad[hints + omega + i] = (uint8_t)(start + 1);
        }
        CHECK(!verify(p, pk, msg, 1, bad), "count that decreases");
        free(bad);

        CHECK(total < omega, "the signature needs unused hint bytes for this check");
        bad = copy(sig, p->signature_bytes);
        bad[hints + total] = 1;
        CHECK(!verify(p, pk, msg, 1, bad), "non-zero padding");
        free(bad);

        bad = copy(sig, p->signature_bytes);
        bad[hints + omega - 1] = 255;
        CHECK(!verify(p, pk, msg, 1, bad), "non-zero last padding byte");
        free(bad);
    }

    free(pk);
    free(sk);
    free(sig);
}

static int sign_code(const pqc_mldsa_params *p, const uint8_t *sk, uint8_t *sig)
{
    const uint8_t msg[8] = { 0 };
    return pqc_mldsa_sign(p, sk, msg, sizeof(msg), NULL, 0, NULL, sig);
}

/*
 * Not required by FIPS 204; spec/README.md records that every implementation
 * here refuses a private key whose s1 or s2 coefficients are out of range.
 */
static void sign_rejects_a_private_key_with_out_of_range_coefficients(const pqc_mldsa_params *p)
{
    uint8_t *pk = allocate(p->public_key_bytes), *sk = allocate(p->private_key_bytes);
    uint8_t *sig = allocate(p->signature_bytes);
    const size_t size = (size_t)(32 * p->eta_bits);
    const uint8_t all_ones = (uint8_t)((1 << p->eta_bits) - 1);
    const size_t offsets[] = { SECRET_OFFSET, SECRET_OFFSET + (size_t)p->l * size };
    uint8_t *bad;

    generate(p, 31, pk, sk);

    /* First and last coefficient of s1, then of s2: the largest encodable value is above 2 * eta. */
    for (int i = 0; i < 2; i++) {
        bad = copy(sk, p->private_key_bytes);
        bad[offsets[i]] |= all_ones;
        CHECK(sign_code(p, bad, sig) == PQC_ERR_KEY, "first coefficient out of range");
        free(bad);

        bad = copy(sk, p->private_key_bytes);
        bad[offsets[i] + size - 1] |= (uint8_t)(all_ones << (8 - p->eta_bits));
        CHECK(sign_code(p, bad, sig) == PQC_ERR_KEY, "last coefficient out of range");
        free(bad);
    }

    /* The smallest out-of-range value, 2 * eta + 1, in the first coefficient. */
    bad = copy(sk, p->private_key_bytes);
    bad[SECRET_OFFSET] = (uint8_t)((bad[SECRET_OFFSET] & ~all_ones) | (2 * p->eta + 1));
    CHECK(sign_code(p, bad, sig) == PQC_ERR_KEY, "2 * eta + 1 accepted");

    /* And the largest in-range value is accepted. */
    bad[SECRET_OFFSET] = (uint8_t)((bad[SECRET_OFFSET] & ~all_ones) | (2 * p->eta));
    CHECK(sign_code(p, bad, sig) == PQC_OK, "2 * eta refused");
    free(bad);

    free(pk);
    free(sk);
    free(sig);
}

/* Key and signature buffers have no length in this interface, so there is less to refuse than in the others. */
static void wrong_lengths_are_refused(const pqc_mldsa_params *p)
{
    uint8_t *pk = allocate(p->public_key_bytes + 1), *sk = allocate(p->private_key_bytes);
    uint8_t *sig = allocate(p->signature_bytes);
    const uint8_t msg[8] = { 0 };
    uint8_t ctx[256] = { 0 };
    uint8_t rnd[PQC_MLDSA_RND_BYTES];

    generate(p, 32, pk, sk);
    CHECK(pqc_mldsa_sign(p, sk, msg, sizeof(msg), NULL, 0, NULL, sig) == PQC_OK, "sign");
    CHECK(pqc_mldsa_sign(p, sk, msg, sizeof(msg), ctx, 256, NULL, sig) == PQC_ERR_CONTEXT, "256 byte context signed");

    CHECK(pqc_mldsa_sign(p, sk, msg, sizeof(msg), NULL, 0, NULL, sig) == PQC_OK, "sign");
    CHECK(!pqc_mldsa_verify(p, pk, p->public_key_bytes + 1, msg, sizeof(msg), NULL, 0, sig, p->signature_bytes),
          "long public key accepted");
    CHECK(!pqc_mldsa_verify(p, pk, p->public_key_bytes, msg, sizeof(msg), NULL, 0, sig, p->signature_bytes - 1),
          "short signature accepted");
    CHECK(!pqc_mldsa_verify(p, pk, p->public_key_bytes, msg, sizeof(msg), ctx, 256, sig, p->signature_bytes),
          "256 byte context verified");

    /* A context of the largest length round trips. */
    memset(rnd, 7, sizeof(rnd));
    CHECK(pqc_mldsa_sign(p, sk, msg, sizeof(msg), ctx, 255, rnd, sig) == PQC_OK, "255 byte context refused");
    CHECK(pqc_mldsa_verify(p, pk, p->public_key_bytes, msg, sizeof(msg), ctx, 255, sig, p->signature_bytes),
          "255 byte context did not verify");

    free(pk);
    free(sk);
    free(sig);
}

int main(void)
{
    const pqc_mldsa_params *const sets[] = { &pqc_mldsa_44, &pqc_mldsa_65, &pqc_mldsa_87 };
    for (int i = 0; i < 3; i++) {
        deterministic_signing_is_repeatable_and_rnd_changes_the_signature(sets[i]);
        any_flipped_signature_bit_region_fails_verification(sets[i]);
        verify_rejects_each_kind_of_malformed_hint(sets[i]);
        sign_rejects_a_private_key_with_out_of_range_coefficients(sets[i]);
        wrong_lengths_are_refused(sets[i]);
    }

    printf("malformed: %s\n", failures ? "FAIL" : "ok");
    return failures != 0;
}
