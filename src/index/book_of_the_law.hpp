#pragma once

#include <stdint.h>

namespace index {

// BookOfTheLaw 法の書: the grimoire that nobody has ever deciphered. There are a hundred ways to read it, and
// whoever believes to have found the right one has found one more that is wrong. Here: random numbers.
//
// What nobody outside can know goes into a pool (BLAKE2s): what the machine has a source of its own for, what the boot
// loader has left in the device tree, the moments at which interrupts have come. Out of the pool comes a key, a new one every
// minute, and out of the key a stream of bytes (ChaCha20). However many of them somebody has seen, they do not tell the next
// ones. And every answer takes the key that it was made with along: whoever gets to see the kernel's memory
// afterwards cannot tell what it was. (Linux drivers/char/random.c)

// At boot, before any program. `given` is what the boot loader has left. Returns how many bits there were that nobody knows.
uint32_t law_begin(const uint8_t *given, uint32_t n);

// `n` random bytes. It never waits, whatever is locked.
void law_random(void *to, uint64_t n);

// Nothing of it is left in memory. (memset() at the end of something's life the compiler leaves out.)
void law_wipe(void *p, uint64_t n);

// Something goes into the pool: all that comes from the next key on is something else. (What is known outside does no harm.)
void law_mix(const void *what, uint32_t n);
void law_moment();        // an interrupt has come
void law_renew(bool now); // a new key, if it is time for one. (Nothing is locked.)

// A long answer: 64 bytes at a time, from a key of its own.
class LawStream {
public:
    LawStream();
    ~LawStream();
    LawStream(const LawStream &) = delete;
    LawStream &operator=(const LawStream &) = delete;
    void next(uint8_t *to);

private:
    uint32_t word_[16];
};

// Where it can be compared with what others have written down of the two (RFC 7693, RFC 8439).
void law_blake2s(uint8_t *to, uint32_t n, const uint8_t *key, uint32_t key_length, const uint8_t *text, uint64_t length);
void law_chacha20(uint8_t *to, const uint32_t *word);

} // namespace index
