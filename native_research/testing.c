/* Observe the two static wire parsers only in libspiral_testing.so. */
#ifndef SPIRAL_TESTING
#error "This translation unit is for the test build only"
#endif
#include "spiral_native.c"

SP_API int sp_test_parse_pk(const uint8_t *wire, size_t length,
                            uint8_t seed[32], uint16_t t[2][256]) {
    if (seed == NULL || t == NULL) return SP_INPUT;
    public_key pk;
    _Static_assert(sizeof pk.seed == 32 && sizeof pk.t == 512 * sizeof(uint16_t),
                   "Review the profile 6 test buffers");
    memset(&pk, 0xff, sizeof pk);
    int status = parse_pk(&pk, wire, length);
    if (status != SP_OK) return status;
    memcpy(seed, pk.seed, sizeof pk.seed);
    memcpy(t, pk.t, sizeof pk.t);
    return SP_OK;
}

SP_API int sp_test_parse_ct(const uint8_t *wire, size_t length,
                            uint16_t u[2][256], uint16_t v[256]) {
    if (u == NULL || v == NULL) return SP_INPUT;
    ciphertext ct;
    _Static_assert(sizeof ct.u == 512 * sizeof(uint16_t) && sizeof ct.v == 256 * sizeof(uint16_t),
                   "Review the profile 6 ciphertext test buffers");
    memset(&ct, 0xff, sizeof ct);
    int status = parse_ct(&ct, wire, length);
    if (status != SP_OK) return status;
    memcpy(u, ct.u, sizeof ct.u);
    memcpy(v, ct.v, sizeof ct.v);
    return SP_OK;
}
