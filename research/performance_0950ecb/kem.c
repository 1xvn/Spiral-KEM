/* Benchmark public-API exchanges with fresh keys. Print counts and times only. */
#define _POSIX_C_SOURCE 200809L
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include "spiral_native.h"
#include "api_frodo1344.h"

enum { WARMUP = 30, SAMPLES = 300, SS_BYTES = 32 };
struct exchange {
    uint64_t keygen, encaps, decaps;
    size_t pk_bytes, ct_bytes;
};

static void require(int condition, const char *operation)
{
    if (!condition) {
        fprintf(stderr, "KEM operation failed: %s\n", operation);
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }
}

static uint64_t tick(void)
{
    struct timespec now;
    require(clock_gettime(CLOCK_MONOTONIC, &now) == 0, "clock_gettime");
    return (uint64_t)now.tv_sec * UINT64_C(1000000000) + now.tv_nsec;
}

static void check_shared(uint8_t a[SS_BYTES], uint8_t b[SS_BYTES])
{
    int equal = CRYPTO_memcmp(a, b, SS_BYTES) == 0;
    OPENSSL_cleanse(a, SS_BYTES);
    OPENSSL_cleanse(b, SS_BYTES);
    require(equal, "shared secret mismatch");
}

static struct exchange opt2(void)
{
    uint8_t pk[SP_PK_BYTES], ct[SP_CT_BYTES], a[SS_BYTES], b[SS_BYTES];
    sp_key *key = NULL;
    uint64_t start = tick();
    require(sp_keygen(pk, &key) == SP_OK, "OPT2 keygen");
    uint64_t made = tick();
    require(sp_encaps(pk, sizeof(pk), ct, a) == SP_OK, "OPT2 encaps");
    uint64_t sent = tick();
    require(sp_decaps_once(key, ct, sizeof(ct), b) == SP_OK, "OPT2 decaps");
    uint64_t opened = tick();
    sp_key_destroy(&key);
    check_shared(a, b);
    return (struct exchange){made-start, sent-made, opened-sent, sizeof(pk), sizeof(ct)};
}

int perf_frodo_randombytes(unsigned char *out, unsigned long long bytes)
{
    return bytes <= INT_MAX && RAND_priv_bytes(out, (int)bytes) == 1 ? 0 : 1;
}

static struct exchange frodo(void)
{
    uint8_t pk[CRYPTO_PUBLICKEYBYTES], ct[CRYPTO_CIPHERTEXTBYTES], sk[CRYPTO_SECRETKEYBYTES];
    uint8_t a[SS_BYTES], b[SS_BYTES];
    uint64_t start = tick();
    require(crypto_kem_keypair_Frodo1344(pk, sk) == 0, "Frodo keygen");
    uint64_t made = tick();
    require(crypto_kem_enc_Frodo1344(ct, a, pk) == 0, "Frodo encaps");
    uint64_t sent = tick();
    require(crypto_kem_dec_Frodo1344(b, ct, sk) == 0, "Frodo decaps");
    uint64_t opened = tick();
    OPENSSL_cleanse(sk, sizeof(sk));
    check_shared(a, b);
    return (struct exchange){made-start, sent-made, opened-sent, sizeof(pk), sizeof(ct)};
}

static struct exchange mlkem(void)
{
    uint8_t pk[800], ct[768], a[SS_BYTES], b[SS_BYTES];
    size_t pk_bytes = sizeof(pk), ct_bytes = sizeof(ct), a_bytes = sizeof(a), b_bytes = sizeof(b);
    uint64_t start = tick();
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, "provider=default", "ML-KEM-512");
    require(key && EVP_PKEY_get_raw_public_key(key, pk, &pk_bytes) == 1 &&
            pk_bytes == sizeof(pk), "ML-KEM keygen and public export");
    uint64_t made = tick();
    EVP_PKEY *public_key = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-512", "provider=default", pk, pk_bytes);
    require(public_key != NULL, "ML-KEM public import");
    EVP_PKEY_CTX *enc = EVP_PKEY_CTX_new_from_pkey(NULL, public_key, "provider=default");
    require(enc && EVP_PKEY_encapsulate_init(enc, NULL) == 1 &&
            EVP_PKEY_encapsulate(enc, ct, &ct_bytes, a, &a_bytes) == 1 &&
            ct_bytes == sizeof(ct) && a_bytes == sizeof(a), "ML-KEM encaps");
    uint64_t sent = tick();
    EVP_PKEY_CTX *dec = EVP_PKEY_CTX_new_from_pkey(NULL, key, "provider=default");
    require(dec && EVP_PKEY_decapsulate_init(dec, NULL) == 1 &&
            EVP_PKEY_decapsulate(dec, b, &b_bytes, ct, ct_bytes) == 1 &&
            b_bytes == sizeof(b), "ML-KEM decaps");
    uint64_t opened = tick();
    EVP_PKEY_CTX_free(dec);
    EVP_PKEY_CTX_free(enc);
    EVP_PKEY_free(public_key);
    EVP_PKEY_free(key);
    check_shared(a, b);
    return (struct exchange){made-start, sent-made, opened-sent, pk_bytes, ct_bytes};
}

int main(void)
{
    const char *names[] = {"opt2", "ml-kem-512", "frodo1344-shake"};
    struct exchange (*const methods[])(void) = {opt2, mlkem, frodo};
    _Static_assert(CRYPTO_BYTES == SS_BYTES, "Frodo shared secret size");
    for (unsigned i = 0; i < WARMUP + SAMPLES; ++i) {
        /* Cycle through all six orders so each implementation sees each position. */
        unsigned first = i % 3;
        for (unsigned position = 0; position < 3; ++position) {
            unsigned which = (first + ((i % 6 < 3) ? position : 3-position)) % 3;
            struct exchange row = methods[which]();
            printf("{\"phase\":\"%s\",\"round\":%u,\"position\":%u,\"impl\":\"%s\","
                   "\"keygen_ns\":%" PRIu64 ",\"encaps_ns\":%" PRIu64 ",\"decaps_ns\":%" PRIu64 ","
                   "\"pk_bytes\":%zu,\"ct_bytes\":%zu,\"ss_match\":true}\n",
                   i < WARMUP ? "warmup" : "sample", i, position, names[which],
                   row.keygen, row.encaps, row.decaps, row.pk_bytes, row.ct_bytes);
            fflush(stdout);
        }
    }
}
