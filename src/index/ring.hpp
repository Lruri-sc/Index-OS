#pragma once

#include <stdint.h>

// Bytes into a ring of `size` and out of it, in at most two blocks. `at`: where the first one
// goes or lies; what comes back is the place behind the last one. `n` is not more than `size`;
// how many there are, and who may look, is the caller's business.
namespace index {

inline uint32_t ring_in(uint8_t *ring, uint32_t size, uint32_t at, const void *from, uint32_t n) {
    const uint32_t first = n < size - at ? n : size - at;
    __builtin_memcpy(ring + at, from, first);
    __builtin_memcpy(ring, static_cast<const uint8_t *>(from) + first, n - first);
    return at + n >= size ? at + n - size : at + n;
}

inline uint32_t ring_out(const uint8_t *ring, uint32_t size, uint32_t at, void *to, uint32_t n) {
    const uint32_t first = n < size - at ? n : size - at;
    __builtin_memcpy(to, ring + at, first);
    __builtin_memcpy(static_cast<uint8_t *>(to) + first, ring, n - first);
    return at + n >= size ? at + n - size : at + n;
}

} // namespace index
