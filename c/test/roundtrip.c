/* Build smoke test. Conformance is checked by spec/tests/conformance.py. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/mldsa.h"

static int check(const pqc_mldsa_params *p)
{
    uint8_t seed[PQC_MLDSA_SEED_BYTES];
    uint8_t *pk = malloc(p->public_key_bytes);
    uint8_t *sk = malloc(p->private_key_bytes);
    uint8_t *sig = malloc(p->signature_bytes);
    const uint8_t msg[] = "round trip";
    const uint8_t ctx[] = "ctx";
    int failures = 0;

    if (!pk || !sk || !sig) {
        return 1;
    }
    for (size_t i = 0; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)i;
    }

    pqc_mldsa_keygen(p, seed, pk, sk);
    failures += pqc_mldsa_sign(p, sk, msg, sizeof(msg), ctx, sizeof(ctx), NULL, sig) != PQC_OK;
    failures += !pqc_mldsa_verify(p, pk, p->public_key_bytes, msg, sizeof(msg), ctx, sizeof(ctx), sig, p->signature_bytes);
    failures += pqc_mldsa_verify(p, pk, p->public_key_bytes, msg, sizeof(msg) - 1, ctx, sizeof(ctx), sig, p->signature_bytes);
    failures += pqc_mldsa_verify(p, pk, p->public_key_bytes, msg, sizeof(msg), ctx, 0, sig, p->signature_bytes);
    sig[p->signature_bytes / 2] ^= 1;
    failures += pqc_mldsa_verify(p, pk, p->public_key_bytes, msg, sizeof(msg), ctx, sizeof(ctx), sig, p->signature_bytes);
    failures += pqc_mldsa_sign(p, sk, msg, sizeof(msg), sig, 256, NULL, sig) != PQC_ERR_CONTEXT;
    memset(sk + 128, 0xFF, 32);
    failures += pqc_mldsa_sign(p, sk, msg, sizeof(msg), ctx, sizeof(ctx), NULL, sig) != PQC_ERR_KEY;

    printf("%s: %s\n", p->name, failures ? "FAIL" : "ok");
    free(pk);
    free(sk);
    free(sig);
    return failures;
}

int main(void)
{
    return (check(&pqc_mldsa_44) + check(&pqc_mldsa_65) + check(&pqc_mldsa_87)) != 0;
}
