// Diagnostic tls_control only. Never dereference a TLS tag or alter its V bits.
#include <valgrind/memcheck.h>

static const char *state(const unsigned char *tag) {
    unsigned char metadata[16];
    if (VALGRIND_GET_VBITS(tag, metadata, sizeof metadata) != 1)
        return "unavailable";
    unsigned mask = 0;
    for (unsigned i = 0; i < sizeof metadata; i++)
        mask |= metadata[i];
    return mask ? "undefined" : "defined";
}

// Main task on block_on's thread, one socket. Decrypt and open are synchronous.
void probe_step(unsigned step, const unsigned char *received, const unsigned char *computed) {
    static _Thread_local unsigned active, call;
    if (step == 0) {
        active = 1;
        VALGRIND_PRINTF("TLS_PROBE shutdown_done errors=%u\n", VALGRIND_COUNT_ERRORS);
    } else if (active && step == 1) {
        call++;
        VALGRIND_PRINTF("TLS_PROBE entry call=%u received=%s errors=%u\n",
                        call, state(received), VALGRIND_COUNT_ERRORS);
    } else if (active && step == 2) {
        VALGRIND_PRINTF("TLS_PROBE compare call=%u received=%s computed=%s errors=%u\n",
                        call, state(received), state(computed), VALGRIND_COUNT_ERRORS);
    } else if (active && step == 3) {
        VALGRIND_PRINTF("TLS_PROBE accepted call=%u errors=%u\n", call, VALGRIND_COUNT_ERRORS);
    } else if (active && step == 4) {
        VALGRIND_PRINTF("TLS_PROBE eof errors=%u\n", VALGRIND_COUNT_ERRORS);
        active = 0;
    }
}
