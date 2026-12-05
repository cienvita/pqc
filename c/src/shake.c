#include "pqc/shake.h"

#include <string.h>

static const uint64_t round_constants[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL, 0x8000000080008000ULL,
    0x000000000000808BULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008AULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800AULL, 0x800000008000000AULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

/* Rotation offsets and lane order for the combined rho and pi step. */
static const unsigned rho[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
};
static const unsigned pi[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
};

static uint64_t rotl(uint64_t x, unsigned n)
{
    return (x << n) | (x >> (64 - n));
}

/* Keccak-f[1600], FIPS 202 section 3.3. */
static void keccak_permute(uint64_t a[25])
{
    for (int round = 0; round < 24; round++) {
        uint64_t c[5];
        for (int x = 0; x < 5; x++) {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for (int x = 0; x < 5; x++) {
            uint64_t d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
            for (int y = 0; y < 25; y += 5) {
                a[y + x] ^= d;
            }
        }

        uint64_t t = a[1];
        for (int i = 0; i < 24; i++) {
            uint64_t next = a[pi[i]];
            a[pi[i]] = rotl(t, rho[i]);
            t = next;
        }

        for (int y = 0; y < 25; y += 5) {
            for (int x = 0; x < 5; x++) {
                c[x] = a[y + x];
            }
            for (int x = 0; x < 5; x++) {
                a[y + x] = c[x] ^ (~c[(x + 1) % 5] & c[(x + 2) % 5]);
            }
        }

        a[0] ^= round_constants[round];
    }
}

static void init(pqc_shake *s, unsigned rate, uint8_t suffix)
{
    memset(s, 0, sizeof(*s));
    s->rate = rate;
    s->suffix = suffix;
}

void pqc_shake128_init(pqc_shake *s) { init(s, 168, 0x1F); }
void pqc_shake256_init(pqc_shake *s) { init(s, 136, 0x1F); }
void pqc_sha3_256_init(pqc_shake *s) { init(s, 136, 0x06); }
void pqc_sha3_512_init(pqc_shake *s) { init(s, 72, 0x06); }

/* Lanes are little-endian byte strings; indexing by shift keeps this portable. */
static void xor_byte(pqc_shake *s, unsigned pos, uint8_t b)
{
    s->state[pos / 8] ^= (uint64_t)b << (8 * (pos % 8));
}

void pqc_shake_absorb(pqc_shake *s, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        xor_byte(s, s->pos++, data[i]);
        if (s->pos == s->rate) {
            keccak_permute(s->state);
            s->pos = 0;
        }
    }
}

void pqc_shake_squeeze(pqc_shake *s, uint8_t *out, size_t len)
{
    if (!s->squeezing) {
        xor_byte(s, s->pos, s->suffix);
        xor_byte(s, s->rate - 1, 0x80);
        keccak_permute(s->state);
        s->pos = 0;
        s->squeezing = 1;
    }

    for (size_t i = 0; i < len; i++) {
        if (s->pos == s->rate) {
            keccak_permute(s->state);
            s->pos = 0;
        }
        out[i] = (uint8_t)(s->state[s->pos / 8] >> (8 * (s->pos % 8)));
        s->pos++;
    }
}
