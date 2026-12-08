// Compile in the pinned implementation's translation unit to call its
// deterministic key generation without replacing its entropy source.
#include "hqc-kem.c"
#include <unistd.h>

int citadel_hqc_public(uint8_t *pk, const uint8_t *seed) {
    uint8_t duplicate[CRYPTO_SECRETKEYBYTES];
    int result = hqc_kem_keygen_internal(pk, duplicate, seed);
    memset_zero(duplicate, sizeof duplicate);
    return result;
}

int randombytes(uint8_t *out, size_t len) {
    while (len) {
        size_t n = len > 256 ? 256 : len;
        if (getentropy(out, n)) return -1;
        out += n;
        len -= n;
    }
    return 0;
}
