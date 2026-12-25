#ifndef PQC_MLDSA_H
#define PQC_MLDSA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * ML-DSA (FIPS 204). Scalar implementation.
 * Tested for timing side channels as spec/README.md describes, and not
 * audited; do not use it to protect real keys.
 */

#define PQC_MLDSA_SEED_BYTES 32
#define PQC_MLDSA_RND_BYTES 32

#define PQC_OK 0
#define PQC_ERR_CONTEXT (-1) /* context longer than 255 bytes */
#define PQC_ERR_KEY (-2)     /* malformed private key */

/* A parameter set. Use the three instances below; only the sizes are for callers. */
typedef struct pqc_mldsa_params {
    const char *name;
    size_t public_key_bytes;
    size_t private_key_bytes;
    size_t signature_bytes;
    int k, l, eta, tau, beta;
    int gamma1_bits, gamma2, omega, ctilde_bytes;
    int eta_bits, z_bits, w1_bits;
} pqc_mldsa_params;

extern const pqc_mldsa_params pqc_mldsa_44;
extern const pqc_mldsa_params pqc_mldsa_65;
extern const pqc_mldsa_params pqc_mldsa_87;

/*
 * ML-DSA.KeyGen_internal, FIPS 204 algorithm 6. The seed must come from an
 * approved random bit generator. pk and sk are public_key_bytes and
 * private_key_bytes long.
 */
void pqc_mldsa_keygen(const pqc_mldsa_params *p, const uint8_t seed[PQC_MLDSA_SEED_BYTES],
                      uint8_t *pk, uint8_t *sk);

/*
 * ML-DSA.Sign, FIPS 204 algorithm 2, with rnd supplied by the caller: 32
 * fresh random bytes for the hedged variant, or NULL for the deterministic
 * one. sk is private_key_bytes long, sig is signature_bytes long.
 */
int pqc_mldsa_sign(const pqc_mldsa_params *p, const uint8_t *sk,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *ctx, size_t ctx_len,
                   const uint8_t *rnd, uint8_t *sig);

/* ML-DSA.Verify, FIPS 204 algorithm 3. Returns 1 for a valid signature, 0 otherwise. */
int pqc_mldsa_verify(const pqc_mldsa_params *p, const uint8_t *pk, size_t pk_len,
                     const uint8_t *msg, size_t msg_len,
                     const uint8_t *ctx, size_t ctx_len,
                     const uint8_t *sig, size_t sig_len);

#ifdef __cplusplus
}
#endif

#endif
