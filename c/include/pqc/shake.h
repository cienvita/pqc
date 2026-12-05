#ifndef PQC_SHAKE_H
#define PQC_SHAKE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Keccak sponge for SHAKE128, SHAKE256 and the SHA-3 fixed-length hashes (FIPS 202). */
typedef struct pqc_shake {
    uint64_t state[25];
    unsigned rate;
    unsigned pos;
    uint8_t suffix;
    uint8_t squeezing;
} pqc_shake;

void pqc_shake128_init(pqc_shake *s);
void pqc_shake256_init(pqc_shake *s);
void pqc_sha3_256_init(pqc_shake *s);
void pqc_sha3_512_init(pqc_shake *s);

/* Absorbing after the first squeeze is not supported. */
void pqc_shake_absorb(pqc_shake *s, const uint8_t *data, size_t len);
void pqc_shake_squeeze(pqc_shake *s, uint8_t *out, size_t len);

#ifdef __cplusplus
}
#endif

#endif
