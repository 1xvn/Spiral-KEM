/* Expose the static parser used by sp_encaps only in libspiral_testing.so. */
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
