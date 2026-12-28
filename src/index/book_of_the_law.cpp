#include "index/book_of_the_law.hpp"

#include "arch/aarch64/cpu.hpp"
#include "drivers/random_vector.hpp"
#include "index/anti_skill.hpp"
#include "index/artificial_heaven.hpp"
#include "index/system_scan.hpp"

namespace index {

namespace {

uint32_t left(uint32_t x, int by) { return x << by | x >> (32 - by); }
uint32_t right(uint32_t x, int by) { return x >> by | x << (32 - by); }
uint32_t word_at(const uint8_t *p) {
    uint32_t w;
    __builtin_memcpy(&w, p, sizeof w);
    return w;
}
void put_word(uint8_t *p, uint32_t w) { __builtin_memcpy(p, &w, sizeof w); }
uint32_t least(uint64_t a, uint64_t b) { return static_cast<uint32_t>(a < b ? a : b); }


// ---- BLAKE2s (RFC 7693) ----------------------------------------------------------------------
constexpr uint32_t kBegin[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
constexpr uint8_t kOrder[10][16] = {{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
                                    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4}, {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
                                    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13}, {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
                                    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11}, {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
                                    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5}, {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}};
constexpr uint32_t kBlock = 64, kDigest = 32;

class Digest {
public:
    void begin(uint32_t size, const uint8_t *key, uint32_t key_length) {
        for (int i = 0; i < 8; ++i) state_[i] = kBegin[i];
        state_[0] ^= 0x01010000u ^ key_length << 8 ^ size;
        count_ = 0;
        kept_ = 0;
        if (key_length == 0) return;
        uint8_t block[kBlock] = {};
        __builtin_memcpy(block, key, key_length);
        add(block, kBlock);
        law_wipe(block, sizeof block);
    }
    void add(const void *text, uint64_t n) {
        const auto *p = static_cast<const uint8_t *>(text);
        while (n != 0) {
            // (The last block is another case: a full one waits until something comes behind it.)
            if (kept_ == kBlock) turn(false);
            const uint32_t some = least(n, kBlock - kept_);
            __builtin_memcpy(rest_ + kept_, p, some);
            kept_ += some;
            p += some;
            n -= some;
        }
    }
    void end(uint8_t *to, uint32_t size) {
        __builtin_memset(rest_ + kept_, 0, kBlock - kept_);
        turn(true);
        uint8_t all[kDigest];
        for (int i = 0; i < 8; ++i) put_word(all + 4 * i, state_[i]);
        __builtin_memcpy(to, all, size);
        law_wipe(all, sizeof all);
        law_wipe(this, sizeof *this);
    }

private:
    void turn(bool last) {
        count_ += kept_;
        kept_ = 0;
        uint32_t m[16], v[16];
        for (int i = 0; i < 16; ++i) m[i] = word_at(rest_ + 4 * i);
        for (int i = 0; i < 8; ++i) v[i] = state_[i], v[i + 8] = kBegin[i];
        v[12] ^= static_cast<uint32_t>(count_);
        v[13] ^= static_cast<uint32_t>(count_ >> 32);
        if (last) v[14] = ~v[14];
        const auto mix = [&](int a, int b, int c, int d, uint32_t x, uint32_t y) {
            v[a] += v[b] + x, v[d] = right(v[d] ^ v[a], 16), v[c] += v[d], v[b] = right(v[b] ^ v[c], 12);
            v[a] += v[b] + y, v[d] = right(v[d] ^ v[a], 8), v[c] += v[d], v[b] = right(v[b] ^ v[c], 7);
        };
        for (const uint8_t(&s)[16] : kOrder) {
            for (int i = 0; i < 4; ++i) mix(i, i + 4, i + 8, i + 12, m[s[2 * i]], m[s[2 * i + 1]]);
            for (int i = 0; i < 4; ++i) mix(i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4, m[s[2 * i + 8]], m[s[2 * i + 9]]);
        }
        for (int i = 0; i < 8; ++i) state_[i] ^= v[i] ^ v[i + 8];
        law_wipe(m, sizeof m);
        law_wipe(v, sizeof v);
    }

    uint32_t state_[8];
    uint64_t count_;
    uint8_t rest_[kBlock];
    uint32_t kept_;
};

// ---- ChaCha20 (RFC 8439) ----------------------------------------------------------------------
void begin_stream(uint32_t *word, const uint8_t *key) {
    constexpr uint32_t kSigma[4] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574}; // "expand 32-byte k"
    for (int i = 0; i < 4; ++i) word[i] = kSigma[i], word[i + 12] = 0;
    for (int i = 0; i < 8; ++i) word[i + 4] = word_at(key + 4 * i);
}

// ---- the pool, and the keys ---------------------------------------------------------------------
AntiSkill g_lock; // (a leaf: nothing at all is asked for under it)
Digest g_pool;
bool g_open = false;
uint8_t g_common[kDigest]; // from which every CPU makes one of its own
uint64_t g_renewals = 0;   // how often that has been another one
uint64_t g_renewed_at = 0;

struct alignas(64) Mine {
    uint8_t key[kDigest];
    uint64_t of = 0;                        // the renewal that it comes from
    uint64_t moments = 0x9e3779b97f4a7c15u; // when interrupts have come to this CPU, all of that in one word
};
Mine g_mine[kMaxCpus];

// 64 bytes come out of `key`. Half of them are the key from now on, the others the answer.
void answer(uint8_t *key, uint8_t *to) {
    uint32_t word[16];
    uint8_t block[kBlock];
    begin_stream(word, key);
    law_chacha20(block, word);
    __builtin_memcpy(key, block, kDigest);
    __builtin_memcpy(to, block + kDigest, kDigest);
    law_wipe(word, sizeof word);
    law_wipe(block, sizeof block);
}
// (With the lock.) What has gone into the pool up to now decides over a key, and the pool goes on from something else that
// it decides over, too: neither can be told from the other.
void renew_locked() {
    uint8_t seed[kDigest], next[kDigest];
    struct {
        uint64_t moments[kMaxCpus];
        uint64_t now, number;
    } more;
    for (uint32_t i = 0; i < kMaxCpus; ++i) more.moments[i] = __atomic_load_n(&g_mine[i].moments, __ATOMIC_RELAXED);
    more.now = arch::counter();
    more.number = 0;
    g_pool.end(seed, kDigest);
    law_blake2s(next, kDigest, seed, kDigest, reinterpret_cast<const uint8_t *>(&more), sizeof more);
    g_pool.begin(kDigest, next, kDigest);
    more.number = 1;
    law_blake2s(g_common, kDigest, seed, kDigest, reinterpret_cast<const uint8_t *>(&more), sizeof more);
    __atomic_store_n(&g_renewed_at, more.now, __ATOMIC_RELAXED);
    __atomic_store_n(&g_renewals, g_renewals + 1, __ATOMIC_RELEASE);
    law_wipe(seed, sizeof seed);
    law_wipe(next, sizeof next);
    law_wipe(&more, sizeof more);
}
void open_locked() {
    if (g_open) return;
    g_pool.begin(kDigest, nullptr, 0);
    g_open = true;
}

// 32 bytes for one answer.
void one_answer(uint8_t *to) {
    const uint64_t daif = arch::read_daif(); // (an interrupt must not take the same)
    arch::disable_irq();
    Mine &mine = g_mine[arch::this_cpu_id()];
    if (mine.of != __atomic_load_n(&g_renewals, __ATOMIC_ACQUIRE) || mine.of == 0) {
        const uint64_t flags = anti_skill_lock_irqsave(g_lock);
        if (g_renewals == 0) open_locked(), renew_locked(); // (before law_begin(): it is what the clock says, and no more)
        answer(g_common, mine.key);
        mine.of = g_renewals;
        anti_skill_unlock_irqrestore(g_lock, flags);
    }
    answer(mine.key, to);
    arch::write_daif(daif);
}

} // namespace

void law_wipe(void *p, uint64_t n) {
    __builtin_memset(p, 0, n);
    asm volatile("" ::"r"(p) : "memory");
}

void law_blake2s(uint8_t *to, uint32_t n, const uint8_t *key, uint32_t key_length, const uint8_t *text, uint64_t length) {
    Digest d;
    d.begin(n, key, key_length);
    d.add(text, length);
    d.end(to, n);
}

void law_chacha20(uint8_t *to, const uint32_t *word) {
    uint32_t v[16];
    __builtin_memcpy(v, word, sizeof v);
    const auto quarter = [&](int a, int b, int c, int d) {
        v[a] += v[b], v[d] = left(v[d] ^ v[a], 16), v[c] += v[d], v[b] = left(v[b] ^ v[c], 12);
        v[a] += v[b], v[d] = left(v[d] ^ v[a], 8), v[c] += v[d], v[b] = left(v[b] ^ v[c], 7);
    };
    for (int i = 0; i < 10; ++i) {
        quarter(0, 4, 8, 12), quarter(1, 5, 9, 13), quarter(2, 6, 10, 14), quarter(3, 7, 11, 15);
        quarter(0, 5, 10, 15), quarter(1, 6, 11, 12), quarter(2, 7, 8, 13), quarter(3, 4, 9, 14);
    }
    for (int i = 0; i < 16; ++i) put_word(to + 4 * i, v[i] + word[i]);
    law_wipe(v, sizeof v);
}

uint32_t law_begin(const uint8_t *given, uint32_t n) {
    uint8_t own[kBlock];
    const uint32_t got = drivers::random_vector_read(own, sizeof own);
    law_mix(given, n);
    law_mix(own, got);
    law_wipe(own, sizeof own);
    const uint32_t bits = 8 * (n + got);
    // Without either: how long the same work takes each time. A little of that nobody can know.
    for (uint32_t i = 0; bits < 8 * kDigest && i < 16384; ++i) {
        const uint64_t now = arch::counter();
        law_mix(&now, sizeof now);
    }
    const uint64_t flags = anti_skill_lock_irqsave(g_lock);
    renew_locked();
    anti_skill_unlock_irqrestore(g_lock, flags);
    return bits;
}

void law_mix(const void *what, uint32_t n) {
    const uint64_t flags = anti_skill_lock_irqsave(g_lock);
    open_locked();
    g_pool.add(what, n);
    anti_skill_unlock_irqrestore(g_lock, flags);
}

void law_moment() {
    uint64_t &m = g_mine[arch::this_cpu_id()].moments;
    const uint64_t x = (m ^ arch::counter()) * 0xff51afd7ed558ccdu;
    __atomic_store_n(&m, x ^ x >> 32, __ATOMIC_RELAXED);
}

void law_renew(bool now) {
    constexpr uint64_t kSeconds = 60; // (Linux CRNG_RESEED_INTERVAL)
    const auto old = [] { return arch::counter() - __atomic_load_n(&g_renewed_at, __ATOMIC_RELAXED) >= kSeconds * scan_frequency(); };
    if (!now && !old()) return;
    uint8_t own[kDigest];
    const uint32_t got = drivers::random_vector_read(own, sizeof own);
    const uint64_t flags = anti_skill_lock_irqsave(g_lock);
    open_locked();
    g_pool.add(own, got);
    if (now || old()) renew_locked(); // (perhaps another CPU has done it meanwhile)
    anti_skill_unlock_irqrestore(g_lock, flags);
    law_wipe(own, sizeof own);
}

LawStream::LawStream() {
    uint8_t key[kDigest];
    one_answer(key);
    begin_stream(word_, key);
    law_wipe(key, sizeof key);
}
LawStream::~LawStream() { law_wipe(word_, sizeof word_); }
void LawStream::next(uint8_t *to) {
    law_chacha20(to, word_);
    if (++word_[12] == 0) ++word_[13];
}

void law_random(void *to, uint64_t n) {
    auto *p = static_cast<uint8_t *>(to);
    uint8_t some[kBlock];
    if (n <= kDigest) {
        one_answer(some);
        __builtin_memcpy(p, some, n);
    } else {
        LawStream stream;
        for (; n >= kBlock; n -= kBlock, p += kBlock) stream.next(p);
        if (n != 0) stream.next(some);
        __builtin_memcpy(p, some, n);
    }
    law_wipe(some, sizeof some);
}

} // namespace index
