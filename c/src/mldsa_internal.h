#ifndef PQC_MLDSA_INTERNAL_H
#define PQC_MLDSA_INTERNAL_H

/*
 * Entry points below the public interface, for the conformance harness and
 * the tests. Not part of the library's interface.
 */

#include "pqc/mldsa.h"

#define PQC_MLDSA_MU_BYTES 64

/*
 * ML-DSA.Sign_internal, FIPS 204 algorithm 7, with the formatted message M'
 * given. rnd is as for pqc_mldsa_sign. If passes is not NULL it receives the
 * number of passes through the rejection loop.
 */
int pqc_mldsa_sign_internal(const pqc_mldsa_params *p, const uint8_t *sk,
                            const uint8_t *mprime, size_t mprime_len,
                            const uint8_t *rnd, uint8_t *sig, int *passes);

/* The same from the message representative mu, skipping its computation. */
int pqc_mldsa_sign_mu(const pqc_mldsa_params *p, const uint8_t *sk,
                      const uint8_t mu[PQC_MLDSA_MU_BYTES],
                      const uint8_t *rnd, uint8_t *sig, int *passes);

#endif
