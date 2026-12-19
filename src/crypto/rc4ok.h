// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef EMERCOIN_CRYPTO_RC4OK_H
#define EMERCOIN_CRYPTO_RC4OK_H

#include <stdint.h>

/*-----------------------------------------------------------------------------*/
// Cryptographic-secure PRNG, based on RC4 algorithm, and improved by Oleg Khovayko
// Contains additional functional: lock-free adding physical randomness (entropy)
// into PRNG state; see rc4ok_addentropy() in random.h.
//
// This header holds the algorithm only, so that besides the global generator
// (random.cpp) tests can run own deterministic instances: same seed, no
// added entropy - same output.

typedef struct {
    uint8_t           S[0x100]; // S-block
    volatile uint32_t j32;      // RC4 "j" and extra 1+2 bytes - entropy buffer
    uint8_t           i;        // RC4 "i"

} rc4ok;

/*-----------------------------------------------------------------------------*/
// Pseudo-Random Numbers generator
// Based on context [ctx], generates sequence of pseudo-random bytes length[n],
// and deploy it by pointer [p]
static inline void rc4ok_prng(rc4ok *ctx, uint8_t *p, int n) {
    uint8_t *p_end = p + n;
    while(p < p_end) {
        uint8_t    i = ctx->i += 11;
        uint32_t j32 = ctx->j32;
        uint8_t x = ctx->S[i];
        j32 = ((j32 << 1) | (j32 >> 31)) + x;
        ctx->j32  = j32;
        uint8_t j = j32;
        uint8_t y = ctx->S[j];
        ctx->S[j] = x;
        ctx->S[i] = y;
        *p++ = ctx->S[(uint8_t)(x + y)];
    } // while
} // rc4ok_prng

/*-----------------------------------------------------------------------------*/
// Key Scheduling Algorithm
// Inits rc4ok context [ctx] with byte-string [p] length [n]
// ctx->j32 is not reset here: keep undef/random. For a reproducible
// sequence, zero the whole context before the call.
static inline void rc4ok_ksa(rc4ok *ctx, const uint8_t *p, int n) {
    uint8_t i = 0;
    uint8_t j = 0;
    do {
        j += 233;
        ctx->S[i] = j;
    } while(++i);
    // After 256 iterations here, both (i, j) == 0 again
    do {
        j += ctx->S[i] + p[i % n];
        uint8_t x = ctx->S[i]; ctx->S[i] = ctx->S[j]; ctx->S[j] = x;
    } while(++i);

    ctx->i = ctx->S[j ^ 0x55]; // Randomize i
    uint8_t dummy[0x100]; // 256 empty iterations for remix S-block
    rc4ok_prng(ctx, dummy, sizeof(dummy));
} // rc4ok_ksa

#endif // EMERCOIN_CRYPTO_RC4OK_H
