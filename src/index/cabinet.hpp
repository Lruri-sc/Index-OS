#pragma once

#include <stdint.h>

#include "index/dark_matter.hpp"

namespace index {

// Things that go by a number: at most `kMost`, and as many as are needed. They lie in drawers of
// 64, and a drawer that has been made stays: whoever has a number finds its thing without asking
// anybody. The lowest number that is free is taken, as with descriptors.
// (take() and leave() under a lock of its owner's.)
template <typename T, uint32_t kMost> class Cabinet {
    static_assert(kMost % 64 == 0);
    static constexpr uint32_t kDrawers = kMost / 64;
    T *drawer_[kDrawers] = {};
    uint64_t used_[kDrawers] = {};
    uint32_t count_ = 0;
    uint32_t low_ = 0; // the drawers below have no room
    uint32_t top_ = 0; // and from here on none has ever been used

public:
    // nullptr: there never was one with this number. (It may have been given back.)
    T *at(int n) const {
        if (n < 0 || static_cast<uint32_t>(n) >= kMost) return nullptr;
        T *const d = __atomic_load_n(&drawer_[n / 64], __ATOMIC_ACQUIRE);
        return d != nullptr ? d + n % 64 : nullptr;
    }
    bool taken(int n) const { return at(n) != nullptr && (used_[n / 64] >> (n % 64) & 1u) != 0; }
    // A number, and what goes by it as good as new; -23 (-ENFILE): they are all taken; -12: there is no memory.
    // `from`, `below`: the first free one between these two, or else the lowest there is.
    int take(uint32_t from = 0, uint32_t below = kMost) {
        while (low_ < kDrawers && used_[low_] == ~0ull) ++low_;
        if (low_ == kDrawers) return -23;
        uint32_t k = low_, i = static_cast<uint32_t>(__builtin_ctzll(~used_[k]));
        for (uint32_t d = from / 64, skip = from % 64; from != 0 && d * 64 < below; ++d, skip = 0) {
            const uint64_t free = ~used_[d] >> skip << skip;
            if (free == 0) continue;
            const uint32_t n = d * 64 + static_cast<uint32_t>(__builtin_ctzll(free));
            if (n < below) {
                k = d;
                i = n % 64;
            }
            break;
        }
        if (drawer_[k] == nullptr) {
            T *const d = static_cast<T *>(dark_matter_alloc(sizeof(T) * 64));
            if (d == nullptr) return -12;
            __builtin_memset(static_cast<void *>(d), 0, sizeof(T) * 64); // (a T may let go of what it had)
            for (uint32_t n = 0; n < 64; ++n) d[n] = T{};
            __atomic_store_n(&drawer_[k], d, __ATOMIC_RELEASE);
        }
        used_[k] |= 1ull << i;
        if (k >= top_) top_ = k + 1;
        ++count_;
        return static_cast<int>(k * 64 + i);
    }
    void leave(int n) {
        drawer_[n / 64][n % 64] = T{};
        vacate(n);
    }
    // Only the number: the thing has been cleared away by who had it (it has a lock, say, that others may
    // be at).
    void vacate(int n) {
        used_[n / 64] &= ~(1ull << (n % 64));
        if (static_cast<uint32_t>(n) / 64 < low_) low_ = static_cast<uint32_t>(n) / 64;
        --count_;
    }
    uint32_t count() const { return count_; }
    // The first one from `from` on (which may be kMost) that is taken, -1: there is none.
    int next(int from) const {
        for (uint32_t k = static_cast<uint32_t>(from) / 64, i = static_cast<uint32_t>(from) % 64; k < top_; ++k, i = 0)
            if (const uint64_t left = used_[k] >> i << i; left != 0) return static_cast<int>(k * 64) + __builtin_ctzll(left);
        return -1;
    }
};

} // namespace index
