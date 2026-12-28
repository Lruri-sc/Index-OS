#include "index/mokuroku.hpp"

#include "index/dark_matter.hpp"

namespace index {

namespace {

constexpr uint32_t kPerSheet = 512, kFew = 64;
static_assert(sizeof(uintptr_t) * kPerSheet == 4096);

struct Sheet {
    // For each number the file, and in bit 0 FD_CLOEXEC. 0: it is closed, or, if it is taken, on its way.
    uintptr_t *entries = nullptr;
    uint64_t taken[kPerSheet / 64] = {};
    uint32_t count = 0; // of the ones in there
};

Genten *file_of(uintptr_t entry) { return reinterpret_cast<Genten *>(entry & ~uintptr_t{1}); }

} // namespace

struct Mokuroku {
    AntiSkill lock;
    uint32_t users = 1; // (atomic)
    uint32_t sheets = 1;
    uint32_t low = 0;   // every number below is taken
    Sheet *of = nullptr;
    Sheet own;          // the first sheet, as long as there is no other one
    uintptr_t first[kFew] = {}; // and its entries, as long as these are enough
};

namespace {

class Locked {
    Mokuroku &t_;
    const uint64_t flags_;

public:
    explicit Locked(Mokuroku &t) : t_(t), flags_(anti_skill_lock_irqsave(t.lock)) {}
    ~Locked() { anti_skill_unlock_irqrestore(t_.lock, flags_); }
    Locked(const Locked &) = delete;
    Locked &operator=(const Locked &) = delete;
};

uintptr_t *entry_of(const Mokuroku &t, uint32_t fd) { // nullptr: there is no room for it
    if (fd / kPerSheet >= t.sheets) return nullptr;
    uintptr_t *const entries = t.of[fd / kPerSheet].entries;
    return entries == nullptr || (entries == t.first && fd >= kFew) ? nullptr : entries + fd % kPerSheet;
}
bool is_taken(const Mokuroku &t, uint32_t fd) {
    return fd / kPerSheet < t.sheets && (t.of[fd / kPerSheet].taken[fd % kPerSheet / 64] >> (fd % 64) & 1u) != 0;
}
void mark(Mokuroku &t, uint32_t fd) {
    Sheet &s = t.of[fd / kPerSheet];
    s.taken[fd % kPerSheet / 64] |= 1ull << (fd % 64);
    ++s.count;
}
void unmark(Mokuroku &t, uint32_t fd) {
    Sheet &s = t.of[fd / kPerSheet];
    s.taken[fd % kPerSheet / 64] &= ~(1ull << (fd % 64));
    --s.count;
    if (fd < t.low) t.low = fd;
}

// The lowest one from there on that is not taken. (There need not be room for it yet.)
uint32_t free_from(const Mokuroku &t, uint32_t from) {
    if (from < t.low) from = t.low;
    while (from / kPerSheet < t.sheets) {
        const Sheet &s = t.of[from / kPerSheet];
        if (s.count != kPerSheet)
            for (uint32_t w = from % kPerSheet / 64, skip = from % 64; w < kPerSheet / 64; ++w, skip = 0)
                if (const uint64_t left = ~s.taken[w] >> skip << skip; left != 0)
                    return from / kPerSheet * kPerSheet + w * 64 + static_cast<uint32_t>(__builtin_ctzll(left));
        from = (from / kPerSheet + 1) * kPerSheet;
    }
    return from;
}

// Makes room for that number. False: there is no memory.
bool room_for(Mokuroku &t, uint32_t fd) {
    const uint32_t k = fd / kPerSheet;
    if (k >= t.sheets) {
        uint32_t sheets = t.sheets * 2;
        while (sheets <= k) sheets *= 2;
        auto *const of = static_cast<Sheet *>(dark_matter_alloc(sizeof(Sheet) * sheets));
        if (of == nullptr) return false;
        for (uint32_t i = 0; i < sheets; ++i) of[i] = i < t.sheets ? t.of[i] : Sheet{};
        if (t.of != &t.own) dark_matter_free(t.of);
        t.of = of;
        t.sheets = sheets;
    }
    if (entry_of(t, fd) != nullptr) return true;
    auto *const entries = static_cast<uintptr_t *>(dark_matter_alloc(sizeof(uintptr_t) * kPerSheet));
    if (entries == nullptr) return false;
    __builtin_memset(entries, 0, sizeof(uintptr_t) * kPerSheet);
    if (t.of[k].entries != nullptr) __builtin_memcpy(entries, t.first, sizeof(t.first));
    t.of[k].entries = entries;
    return true;
}

// The first one from there on that leads to a file.
int64_t next_open(const Mokuroku &t, uint32_t from) {
    for (uint32_t k = from / kPerSheet; k < t.sheets; ++k, from = k * kPerSheet) {
        const Sheet &s = t.of[k];
        if (s.count == 0) continue;
        for (uint32_t w = from % kPerSheet / 64, skip = from % 64; w < kPerSheet / 64; ++w, skip = 0)
            for (uint64_t left = s.taken[w] >> skip << skip; left != 0; left &= left - 1)
                if (const uint32_t i = w * 64 + static_cast<uint32_t>(__builtin_ctzll(left)); s.entries[i] != 0) return k * kPerSheet + i;
    }
    return -1;
}

} // namespace

Mokuroku *mokuroku_new() {
    auto *const t = static_cast<Mokuroku *>(dark_matter_alloc(sizeof(Mokuroku)));
    if (t == nullptr) return nullptr;
    *t = Mokuroku{};
    t->of = &t->own;
    t->own.entries = t->first;
    return t;
}
void mokuroku_hold(Mokuroku *t) { __atomic_fetch_add(&t->users, 1, __ATOMIC_RELAXED); }
bool mokuroku_shared(const Mokuroku &t) { return __atomic_load_n(&t.users, __ATOMIC_ACQUIRE) > 1; }

void mokuroku_drop(Mokuroku *t) {
    if (t == nullptr || __atomic_sub_fetch(&t->users, 1, __ATOMIC_ACQ_REL) != 0) return;
    for (int64_t fd = next_open(*t, 0); fd >= 0; fd = next_open(*t, static_cast<uint32_t>(fd) + 1))
        genten_drop(file_of(*entry_of(*t, static_cast<uint32_t>(fd))));
    for (uint32_t k = 0; k < t->sheets; ++k)
        if (t->of[k].entries != t->first) dark_matter_free(t->of[k].entries);
    if (t->of != &t->own) dark_matter_free(t->of);
    dark_matter_free(t);
}

Mokuroku *mokuroku_copy(Mokuroku &from) {
    Mokuroku *t = mokuroku_new();
    if (t == nullptr) return nullptr;
    bool room = true;
    {
        const Locked locked(from);
        for (int64_t i = next_open(from, 0); i >= 0 && room; i = next_open(from, static_cast<uint32_t>(i) + 1)) {
            const uint32_t fd = static_cast<uint32_t>(i);
            room = room_for(*t, fd);
            if (!room) break;
            const uintptr_t entry = *entry_of(from, fd);
            genten_hold(file_of(entry));
            *entry_of(*t, fd) = entry;
            mark(*t, fd);
        }
        t->low = free_from(*t, 0);
    }
    if (room) return t;
    mokuroku_drop(t);
    return nullptr;
}

Genten *mokuroku_get(Mokuroku &t, uint32_t fd) {
    const Locked locked(t);
    const uintptr_t *const e = entry_of(t, fd);
    return e == nullptr || *e == 0 ? nullptr : genten_hold(file_of(*e));
}

int mokuroku_reserve(Mokuroku &t, uint32_t from, uint32_t below) {
    const Locked locked(t);
    const uint32_t fd = free_from(t, from);
    if (fd >= below || fd >= kFilesMost) return -24;
    if (!room_for(t, fd)) return -12;
    mark(t, fd);
    if (from <= t.low) t.low = fd + 1;
    return static_cast<int>(fd);
}
void mokuroku_give_back(Mokuroku &t, uint32_t fd) {
    const Locked locked(t);
    unmark(t, fd);
}
void mokuroku_lead(Mokuroku &t, uint32_t fd, Genten *f, bool shut) {
    const Locked locked(t);
    *entry_of(t, fd) = reinterpret_cast<uintptr_t>(f) | (shut ? 1 : 0);
}

int mokuroku_replace(Mokuroku &t, uint32_t fd, Genten *f, bool shut, Genten **was) {
    const Locked locked(t);
    *was = nullptr;
    if (!room_for(t, fd)) return -12;
    uintptr_t &e = *entry_of(t, fd);
    if (e != 0) *was = file_of(e);
    else if (is_taken(t, fd)) return -16;
    else mark(t, fd);
    e = reinterpret_cast<uintptr_t>(f) | (shut ? 1 : 0);
    return 0;
}

Genten *mokuroku_take(Mokuroku &t, uint32_t fd) {
    const Locked locked(t);
    uintptr_t *const e = entry_of(t, fd);
    if (e == nullptr || *e == 0) return nullptr;
    Genten *const f = file_of(*e);
    *e = 0;
    unmark(t, fd);
    return f;
}

int mokuroku_shut(Mokuroku &t, uint32_t fd) {
    const Locked locked(t);
    const uintptr_t *const e = entry_of(t, fd);
    return e == nullptr || *e == 0 ? -9 : static_cast<int>(*e & 1u);
}
int mokuroku_set_shut(Mokuroku &t, uint32_t fd, bool on) {
    const Locked locked(t);
    uintptr_t *const e = entry_of(t, fd);
    if (e == nullptr || *e == 0) return -9;
    *e = (*e & ~uintptr_t{1}) | (on ? 1 : 0);
    return 0;
}

uint32_t mokuroku_room(Mokuroku &t) {
    const Locked locked(t);
    return t.sheets == 1 && t.of[0].entries == t.first ? kFew : t.sheets * kPerSheet;
}

MokurokuLook::MokurokuLook(Mokuroku *t) : t_(t) {
    if (t != nullptr) flags_ = anti_skill_lock_irqsave(t->lock);
}
MokurokuLook::~MokurokuLook() {
    if (t_ != nullptr) anti_skill_unlock_irqrestore(t_->lock, flags_);
}
Genten *MokurokuLook::at(uint32_t fd, bool *shut) const {
    const uintptr_t *const e = t_ != nullptr ? entry_of(*t_, fd) : nullptr;
    if (e == nullptr || *e == 0) return nullptr;
    if (shut != nullptr) *shut = (*e & 1u) != 0;
    return file_of(*e);
}
int64_t MokurokuLook::next(uint32_t from) const { return t_ != nullptr ? next_open(*t_, from) : -1; }

} // namespace index
