#include "index/ledger.hpp"

#include "index/anti_skill.hpp"
#include "index/dark_matter.hpp"

namespace index {

namespace {
struct Account {
    Account *chain = nullptr;
    uint32_t uid = 0;
    uint64_t has[static_cast<uint32_t>(Good::kinds)] = {};
};
constexpr uint32_t kLineBits = 6;
Account *g_accounts[1u << kLineBits];
uint32_t g_accounts_there = 0;
AntiSkill g_ledger_lock; // (nothing but the heap is asked under it)

Account **line_of(uint32_t uid) { return &g_accounts[(uid * 0x9E3779B1u) >> (32 - kLineBits)]; }
// Where the account stands, or where a new one would.
Account **place_of(uint32_t uid) {
    Account **a = line_of(uid);
    while (*a != nullptr && (*a)->uid != uid) a = &(*a)->chain;
    return a;
}
} // namespace

bool ledger_take(uint32_t uid, Good what, uint64_t n, uint64_t most) {
    const uint64_t flags = anti_skill_lock_irqsave(g_ledger_lock);
    Account *&a = *place_of(uid);
    if (a == nullptr && n <= most && (a = static_cast<Account *>(dark_matter_alloc(sizeof(Account)))) != nullptr) {
        *a = {};
        a->uid = uid;
        ++g_accounts_there;
    }
    uint64_t *const has = a != nullptr ? &a->has[static_cast<uint32_t>(what)] : nullptr;
    const bool room = has != nullptr && *has <= most && n <= most - *has;
    if (room) *has += n;
    anti_skill_unlock_irqrestore(g_ledger_lock, flags);
    return room;
}

void ledger_give(uint32_t uid, Good what, uint64_t n) {
    const uint64_t flags = anti_skill_lock_irqsave(g_ledger_lock);
    Account *&at = *place_of(uid);
    if (Account *const a = at; a != nullptr) {
        uint64_t &has = a->has[static_cast<uint32_t>(what)];
        has -= n < has ? n : has;
        uint64_t any = 0;
        for (const uint64_t x : a->has) any |= x;
        if (any == 0 && (a->chain != nullptr || &at != line_of(uid))) { // (the only one of its line stays: it comes back with the next signal)
            at = a->chain;
            dark_matter_free(a);
            --g_accounts_there;
        }
    }
    anti_skill_unlock_irqrestore(g_ledger_lock, flags);
}

uint32_t ledger_accounts() { return __atomic_load_n(&g_accounts_there, __ATOMIC_RELAXED); }

uint64_t ledger_has(uint32_t uid, Good what) {
    const uint64_t flags = anti_skill_lock_irqsave(g_ledger_lock);
    const Account *const a = *place_of(uid);
    const uint64_t has = a != nullptr ? a->has[static_cast<uint32_t>(what)] : 0;
    anti_skill_unlock_irqrestore(g_ledger_lock, flags);
    return has;
}

} // namespace index
