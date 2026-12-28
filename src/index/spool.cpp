#include "index/spool.hpp"

#include "index/dark_matter.hpp"
#include "index/teleport.hpp"
#include "index/tree_diagram.hpp"

namespace index {

SpoolFund g_net_fund, g_pipe_fund;

namespace {

uint8_t *new_page(SpoolFund &fund) {
    if (__atomic_load_n(&fund.pages, __ATOMIC_RELAXED) >= fund.most) return nullptr;
    const uint64_t pa = tree_diagram_alloc_page();
    if (pa == 0) return nullptr;
    __atomic_add_fetch(&fund.pages, 1, __ATOMIC_RELAXED);
    return reinterpret_cast<uint8_t *>(teleport_high_alias(pa));
}
void page_back(SpoolFund &fund, uint8_t *&p) {
    if (p == nullptr) return;
    tree_diagram_free_page(reinterpret_cast<uint64_t>(p) & ~kHighHalfBase);
    p = nullptr;
    __atomic_sub_fetch(&fund.pages, 1, __ATOMIC_RELAXED);
}
void moved(SpoolFund &fund, uint32_t n) { __atomic_add_fetch(&fund.moved, n, __ATOMIC_RELAXED); }

} // namespace

template <SpoolFund &kFund> bool SpoolOf<kFund>::make_room(uint32_t bytes, uint32_t from, uint32_t to) {
    // (What begins in the middle of a page ends in one more: one of them is never used up.)
    uint32_t want = pages != 0 ? pages : 2;
    while ((want - 1) * static_cast<uint64_t>(kPage) < bytes) want *= 2;
    if (want == pages) return true;
    auto **const now = static_cast<uint8_t **>(dark_matter_alloc(want * sizeof(uint8_t *)));
    if (now == nullptr) return false;
    __builtin_memset(now, 0, want * sizeof *now);
    if (pages != 0) { // (from == to: the one that was kept)
        for (uint32_t seq = from / kPage * kPage, n = (to - seq) / kPage + 1; n != 0; --n, seq += kPage) {
            uint8_t *&p = page(seq);
            now[seq / kPage & (want - 1)] = p;
            p = nullptr;
        }
        for (uint32_t i = 0; i < pages; ++i) page_back(kFund, map[i]);
        dark_matter_free(map);
    }
    map = now;
    pages = want;
    return true;
}

template <SpoolFund &kFund> uint32_t SpoolOf<kFund>::put(uint32_t seq, const uint8_t *data, uint32_t n) {
    uint32_t done = 0;
    while (done < n) {
        uint8_t *&p = page(seq + done);
        if (p == nullptr && (p = new_page(kFund)) == nullptr) break;
        const uint32_t in = (seq + done) % kPage, k = kPage - in < n - done ? kPage - in : n - done;
        __builtin_memcpy(p + in, data + done, k);
        done += k;
    }
    moved(kFund, done);
    return done;
}
template <SpoolFund &kFund> uint32_t SpoolOf<kFund>::put_from(uint32_t seq, const SpoolOf &other, uint32_t n) {
    uint32_t done = 0;
    while (done < n) {
        uint8_t *&p = page(seq + done);
        if (p == nullptr && (p = new_page(kFund)) == nullptr) break;
        const uint32_t in = (seq + done) % kPage, k = kPage - in < n - done ? kPage - in : n - done;
        __builtin_memcpy(p + in, other.page(seq + done) + in, k);
        done += k;
    }
    moved(kFund, done);
    return done;
}
template <SpoolFund &kFund> void SpoolOf<kFund>::get(uint32_t seq, uint8_t *to, uint32_t n) const {
    moved(kFund, n);
    while (n != 0) {
        const uint32_t in = seq % kPage, k = kPage - in < n ? kPage - in : n;
        __builtin_memcpy(to, page(seq) + in, k);
        seq += k;
        to += k;
        n -= k;
    }
}
template <SpoolFund &kFund> void SpoolOf<kFund>::let_go(uint32_t from, uint32_t to, bool on) {
    if (pages == 0) return;
    for (uint32_t seq = from / kPage * kPage; seq != to / kPage * kPage; seq += kPage) page_back(kFund, page(seq));
    // The one at `to` is kept for what comes next, unless memory is getting short.
    if (!on && __atomic_load_n(&kFund.pages, __ATOMIC_RELAXED) > kFund.most / 2) page_back(kFund, page(to));
}
template <SpoolFund &kFund> void SpoolOf<kFund>::empty() {
    for (uint32_t i = 0; i < pages; ++i) page_back(kFund, map[i]);
    dark_matter_free(map);
    map = nullptr;
    pages = 0;
}

template struct SpoolOf<g_net_fund>;
template struct SpoolOf<g_pipe_fund>;

} // namespace index
