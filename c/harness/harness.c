/*
 * Conformance harness. Reads one command per line on stdin and writes one
 * result line on stdout. The protocol is described in spec/README.md.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mldsa_internal.h"
#include "pqc/mldsa.h"
#include "pqc/shake.h"

#define MAX_ARGS 8

typedef struct {
    uint8_t *data;
    size_t len;
} bytes;

static char *read_line(void)
{
    size_t cap = 4096, len = 0;
    char *line = malloc(cap);
    int ch;
    if (!line) {
        return NULL;
    }
    while ((ch = getchar()) != EOF && ch != '\n') {
        if (len + 1 == cap) {
            char *grown = realloc(line, cap *= 2);
            if (!grown) {
                free(line);
                return NULL;
            }
            line = grown;
        }
        if (ch != '\r') {
            line[len++] = (char)ch;
        }
    }
    if (ch == EOF && len == 0) {
        free(line);
        return NULL;
    }
    line[len] = '\0';
    return line;
}

static int nibble(char ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

/* Decodes hex in place of a fresh buffer; "-" is the empty string. Returns 0 on bad input. */
static int from_hex(const char *text, bytes *out)
{
    size_t len = strcmp(text, "-") == 0 ? 0 : strlen(text);
    if (len % 2 != 0) {
        return 0;
    }
    out->len = len / 2;
    out->data = malloc(out->len + 1);
    if (!out->data) {
        return 0;
    }
    for (size_t i = 0; i < out->len; i++) {
        int hi = nibble(text[2 * i]), lo = nibble(text[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            free(out->data);
            out->data = NULL;
            return 0;
        }
        out->data[i] = (uint8_t)(hi << 4 | lo);
    }
    return 1;
}

static void put_hex(const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        printf("%02X", data[i]);
    }
}

static const pqc_mldsa_params *find_params(const char *name)
{
    const pqc_mldsa_params *all[] = { &pqc_mldsa_44, &pqc_mldsa_65, &pqc_mldsa_87 };
    for (size_t i = 0; i < 3; i++) {
        if (strcmp(all[i]->name, name) == 0) {
            return all[i];
        }
    }
    return NULL;
}

static const char *do_shake(char **argv, const bytes *in)
{
    pqc_shake s;
    char *end;
    unsigned long out_len = strtoul(argv[3], &end, 10);
    if (*end != '\0' || out_len > (1u << 20)) return "bad output length";

    if (strcmp(argv[1], "SHAKE128") == 0) pqc_shake128_init(&s);
    else if (strcmp(argv[1], "SHAKE256") == 0) pqc_shake256_init(&s);
    else if (strcmp(argv[1], "SHA3-256") == 0) pqc_sha3_256_init(&s);
    else if (strcmp(argv[1], "SHA3-512") == 0) pqc_sha3_512_init(&s);
    else return "unknown algorithm";

    uint8_t *out = malloc(out_len + 1);
    if (!out) return "out of memory";
    pqc_shake_absorb(&s, in[2].data, in[2].len);
    pqc_shake_squeeze(&s, out, out_len);
    put_hex(out, out_len);
    free(out);
    return NULL;
}

static const char *do_mldsa(const char *op, int argc, char **argv, const bytes *in)
{
    const pqc_mldsa_params *p = find_params(argv[1]);
    if (!p) return "unknown parameter set";

    if (strcmp(op, "keygen") == 0 && argc == 3) {
        if (in[2].len != PQC_MLDSA_SEED_BYTES) return "bad seed length";
        uint8_t *pk = malloc(p->public_key_bytes), *sk = malloc(p->private_key_bytes);
        if (!pk || !sk) return "out of memory";
        pqc_mldsa_keygen(p, in[2].data, pk, sk);
        put_hex(pk, p->public_key_bytes);
        putchar(' ');
        put_hex(sk, p->private_key_bytes);
        free(pk);
        free(sk);
        return NULL;
    }

    if (strcmp(op, "sign") == 0 && argc == 6) {
        if (in[2].len != p->private_key_bytes) return "bad private key length";
        if (in[5].len != PQC_MLDSA_RND_BYTES) return "bad rnd length";
        uint8_t *sig = malloc(p->signature_bytes);
        if (!sig) return "out of memory";
        int rc = pqc_mldsa_sign(p, in[2].data, in[3].data, in[3].len, in[4].data, in[4].len, in[5].data, sig);
        if (rc == PQC_OK) {
            put_hex(sig, p->signature_bytes);
        }
        free(sig);
        return rc == PQC_OK ? NULL : rc == PQC_ERR_CONTEXT ? "context too long" : "malformed private key";
    }

    if ((strcmp(op, "sign-internal") == 0 || strcmp(op, "sign-mu") == 0) && argc == 5) {
        int from_mu = strcmp(op, "sign-mu") == 0;
        int passes = 0;
        if (in[2].len != p->private_key_bytes) return "bad private key length";
        if (from_mu && in[3].len != PQC_MLDSA_MU_BYTES) return "bad mu length";
        if (in[4].len != PQC_MLDSA_RND_BYTES) return "bad rnd length";
        uint8_t *sig = malloc(p->signature_bytes);
        if (!sig) return "out of memory";
        int rc = from_mu
            ? pqc_mldsa_sign_mu(p, in[2].data, in[3].data, in[4].data, sig, &passes)
            : pqc_mldsa_sign_internal(p, in[2].data, in[3].data, in[3].len, in[4].data, sig, &passes);
        if (rc == PQC_OK) {
            put_hex(sig, p->signature_bytes);
            printf(" %d", passes);
        }
        free(sig);
        return rc == PQC_OK ? NULL : "malformed private key";
    }

    if (strcmp(op, "verify") == 0 && argc == 6) {
        int ok = pqc_mldsa_verify(p, in[2].data, in[2].len, in[3].data, in[3].len,
                                  in[4].data, in[4].len, in[5].data, in[5].len);
        fputs(ok ? "true" : "false", stdout);
        return NULL;
    }

    return "unknown command";
}

static const char *run(int argc, char **argv)
{
    bytes in[MAX_ARGS] = { { NULL, 0 } };
    const char *error = NULL;
    int is_shake = argc == 4 && strcmp(argv[0], "shake") == 0;

    if (argc < 3) {
        return "unknown command";
    }

    /* Argument 1 is always a name; a shake command ends with a decimal length. */
    for (int i = 2; i < argc - is_shake && !error; i++) {
        if (!from_hex(argv[i], &in[i])) {
            error = "bad hex";
        }
    }

    if (!error) {
        error = is_shake ? do_shake(argv, in) : do_mldsa(argv[0], argc, argv, in);
    }

    for (int i = 0; i < MAX_ARGS; i++) {
        free(in[i].data);
    }
    return error;
}

int main(void)
{
    char *line;
    while ((line = read_line()) != NULL) {
        char *argv[MAX_ARGS];
        int argc = 0;
        for (char *tok = strtok(line, " "); tok && argc < MAX_ARGS; tok = strtok(NULL, " ")) {
            argv[argc++] = tok;
        }
        if (argc > 0) {
            const char *error = run(argc, argv);
            if (error) {
                printf("error %s", error);
            }
            putchar('\n');
            fflush(stdout);
        }
        free(line);
    }
    return 0;
}
