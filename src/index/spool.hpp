#pragma once

#include <stdint.h>

namespace index {

// Bytes on their way from somebody who writes to somebody who reads, in pages that are there only while something
// lies in them. Every byte has a number, counted on from the first one, and the numbers wrap around: those of a TCP
// stream are its sequence numbers. Who may touch one, and when, is its owner's business.
struct SpoolFund {
    uint64_t pages = 0;    // what all of a kind hold together,
    uint64_t most = ~0ull; // and may hold
    uint64_t moved = 0;    // bytes copied
};

template <SpoolFund &kFund> struct SpoolOf {
    static constexpr uint32_t kPage = 4096;
    uint8_t **map = nullptr; // of `pages` pointers
    uint32_t pages = 0;      // a power of two, or none yet

    uint8_t *&page(uint32_t seq) const { return map[seq / kPage & (pages - 1)]; } // (the ring has to have been made)
    // For `bytes` that begin anywhere: what lies between `from` and `to` stays. false: no memory.
    bool make_room(uint32_t bytes, uint32_t from, uint32_t to);
    // How many they have taken: fewer if memory is short.
    uint32_t put(uint32_t seq, const uint8_t *data, uint32_t n);
    uint32_t put_from(uint32_t seq, const SpoolOf &other, uint32_t n); // the same numbers there
    void get(uint32_t seq, uint8_t *to, uint32_t n) const;
    void let_go(uint32_t from, uint32_t to, bool on); // all before `to`. `on`: something lies there, too
    void empty();
};

extern SpoolFund g_net_fund, g_pipe_fund;
using Spool = SpoolOf<g_net_fund>;      // under g_net_lock
using PipeSpool = SpoolOf<g_pipe_fund>; // each under its pipe's lock

} // namespace index
