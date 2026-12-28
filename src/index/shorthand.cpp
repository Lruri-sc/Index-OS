#include "index/shorthand.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/book_of_the_law.hpp"
#include "index/dark_matter.hpp"
#include "index/personal_reality_v2.hpp"
#include "index/teleport.hpp"

namespace index {

namespace {
constexpr uint64_t kUserEnd = 0x8000000000ULL;
constexpr uint64_t kAtPlatform = 15, kAtRandom = 25, kAtExecfn = 31;
struct Heap { // memory of the kernel's for as long as this is there
    char *const p;
    explicit Heap(uint64_t n) : p(static_cast<char *>(dark_matter_alloc(n))) {}
    ~Heap() { dark_matter_free(p); }
    Heap(const Heap &) = delete;
    Heap &operator=(const Heap &) = delete;
};
} // namespace

// The memory of a program, a page at a time: what is looked at byte by byte is fetched once.
struct Shorthand::Reader {
    Esper *const e;
    char *const page;
    uint64_t held = 1; // which one is in there; 1: none
    // The bytes from `va` on, *n of them; nullptr: they cannot be read.
    const char *at(uint64_t va, uint64_t *n) {
        const uint64_t wanted = va & ~(kPage - 1);
        if (wanted != held) {
            held = 1;
            if (va >= kUserEnd || !pr2_copy_from_user(e, wanted, page, kPage)) return nullptr;
            held = wanted;
        }
        *n = kPage - (va - wanted);
        return page + (va - wanted);
    }
    bool pointer(uint64_t va, uint64_t *out) { // (it may lie across two pages)
        *out = 0;
        for (uint32_t i = 0; i < 8; ++i) {
            uint64_t n = 0;
            const char *c = at(va + i, &n);
            if (c == nullptr) return false;
            *out |= static_cast<uint64_t>(static_cast<uint8_t>(*c)) << (8 * i);
        }
        return true;
    }
};

Shorthand::~Shorthand() {
    for (uint32_t i = 0; i < count; ++i) page_unref(pages[i]);
    dark_matter_free(pages);
}

char *Shorthand::at(uint64_t place) const {
    return reinterpret_cast<char *>(teleport_high_alias(pages[place / kPage])) + place % kPage;
}

uint64_t Shorthand::after(uint64_t place) const {
    while (*at(place) != 0) ++place;
    return place + 1;
}

// Where the next bytes go, and how many have room there. nullptr: there is no memory.
char *Shorthand::room(uint64_t *bytes) {
    while (count <= end / kPage) {
        const uint64_t pa = count < most ? new_user_page(e) : 0;
        if (pa == 0) return nullptr;
        __builtin_memset(reinterpret_cast<void *>(teleport_high_alias(pa)), 0, kPage);
        pages[count++] = pa;
    }
    *bytes = kPage - end % kPage;
    return at(end);
}

bool Shorthand::bytes(const void *from, uint32_t n) {
    for (uint32_t i = 0; i < n; ++i, ++end) {
        uint64_t there = 0;
        char *to = room(&there);
        if (to == nullptr) return false;
        *to = static_cast<const char *>(from)[i];
    }
    return true;
}

int64_t Shorthand::text(Reader *user, uint64_t from) {
    for (uint64_t n = 0;;) {
        uint64_t some = kPage, there = 0;
        const char *const src = user != nullptr ? user->at(from + n, &some) : reinterpret_cast<const char *>(from + n);
        if (src == nullptr) return -14; // -EFAULT
        char *const to = room(&there);
        if (to == nullptr) return -12;
        if (some > there) some = there;
        if (some > left) some = left;
        if (some > kOneText - n) some = kOneText - n;
        if (some == 0) return -7; // -E2BIG
        uint64_t i = 0;
        while (i < some && (to[i] = src[i]) != 0) ++i;
        const bool whole = i < some;
        if (whole) ++i;
        end += i;
        left -= i;
        n += i;
        if (whole) return 0;
    }
}

int64_t Shorthand::begin(uint64_t n, uint64_t m) {
    constexpr uint64_t kLeast = 128 * 1024, kMost = 6 * 1024 * 1024;
    uint64_t limit = e->group->rlimits[3 /*RLIMIT_STACK*/].cur / 4;
    limit = limit < kLeast ? kLeast : limit > kMost ? kMost : limit;
    // A program has a first argument, if only an empty one: it is not to take its
    // environment for that.
    const uint64_t pointers = ((n != 0 ? n : 1) + m) * 8;
    if (limit <= pointers) return -7;
    left = limit - pointers;
    argc = static_cast<uint32_t>(n);
    envc = static_cast<uint32_t>(m);
    most = static_cast<uint32_t>(limit / kPage) + 4;
    pages = static_cast<uint64_t *>(dark_matter_alloc(most * sizeof(uint64_t)));
    if (pages == nullptr) return -12;
    if (n != 0) return 0;
    argc = 1;
    return text(nullptr, reinterpret_cast<uint64_t>(""));
}

int64_t Shorthand::take(uint64_t argv, uint64_t envp, const char *name) {
    const Heap memory(2 * kPage);
    if (memory.p == nullptr) return -12;
    Reader lists{e, memory.p}, texts{e, memory.p + kPage};
    const uint64_t list[2] = {argv, envp};
    uint64_t n[2] = {0, 0};
    constexpr uint64_t kTooMany = 6 * 1024 * 1024 / 8; // more than there is room for under any limit
    for (uint32_t k = 0; k < 2; ++k)
        for (uint64_t text = 1; list[k] != 0; ++n[k]) {
            if (!lists.pointer(list[k] + n[k] * 8, &text)) return -14;
            if (text == 0) break;
            if (n[k] == kTooMany) return -7;
        }
    if (const int64_t no = begin(n[0], n[1]); no != 0) return no;
    for (uint32_t k = 0; k < 2; ++k) {
        for (uint64_t i = 0; i < n[k]; ++i) {
            uint64_t from = 0; // (0 now, and not before: another thread is at it)
            if (!lists.pointer(list[k] + i * 8, &from) || from == 0) return -14;
            if (const int64_t no = text(&texts, from); no != 0) return no;
        }
        (k == 0 ? arguments_end : environment_end) = end;
    }
    return finish(name);
}

int64_t Shorthand::take(const char *const *argv, uint32_t n, const char *const *envp, uint32_t m, const char *name) {
    int64_t no = begin(n, m);
    for (uint32_t i = 0; i < n && no == 0; ++i) no = text(nullptr, reinterpret_cast<uint64_t>(argv[i]));
    arguments_end = end;
    for (uint32_t i = 0; i < m && no == 0; ++i) no = text(nullptr, reinterpret_cast<uint64_t>(envp[i]));
    environment_end = end;
    return no != 0 ? no : finish(name);
}

// What the kernel adds: the name, that of the machine, and 16 random bytes, from which the C
// library makes the value that guards its stack frames. Behind them is at least one zero.
int64_t Shorthand::finish(const char *name) {
    name_at = end;
    if (const int64_t no = text(nullptr, reinterpret_cast<uint64_t>(name)); no != 0) return no;
    platform_at = end;
    static constexpr char machine[] = "aarch64", zeros[16] = {};
    uint8_t random[16];
    law_random(random, sizeof random);
    if (!bytes(machine, sizeof(machine)) || !bytes(zeros, static_cast<uint32_t>(-end & 15))) return -12;
    random_at = end;
    return bytes(random, sizeof(random)) && bytes(zeros, 8) ? 0 : -12;
}

int64_t Shorthand::script(const char *interpreter, const char *argument, const char *called) {
    const char *const front[] = {interpreter, argument, called};
    uint64_t need = 0;
    for (const char *s : front)
        for (uint64_t i = 0; s != nullptr; ++i) {
            ++need;
            if (s[i] == 0) break;
        }
    const uint64_t behind = after(first);
    if (need > behind) return -7; // (there is room for as many scripts as can follow one another)
    first = behind - need;
    uint64_t to = first;
    for (const char *s : front)
        for (uint64_t i = 0; s != nullptr; ++i) {
            *at(to++) = s[i];
            if (s[i] == 0) break;
        }
    argc += argument != nullptr ? 2 : 1;
    return 0;
}

uint64_t Shorthand::write(uint64_t top, const uint64_t (*aux)[2], uint32_t pairs) {
    const uint64_t base = top - count * kPage;
    for (uint32_t i = 0; i < count; ++i)
        if (!pr2_write_user(e, base + i * kPage, at(i * kPage), kPage)) return 0;

    // Below the texts, from the stack pointer up: how many arguments, the pointers to them
    // and a null, those to the environment and a null, the auxiliary vector.
    struct Out {
        Esper *const e;
        uint64_t va;
        uint64_t words[64];
        uint32_t n = 0;
        bool good = true;
        void flush() {
            good = good && pr2_write_user(e, va, words, n * 8);
            va += n * 8;
            n = 0;
        }
        void put(uint64_t word) {
            words[n++] = word;
            if (n == 64) flush();
        }
    };
    const uint64_t words = argc + envc + 3ull + 2 * (pairs + kOwnPairs);
    const uint64_t sp = (base + first - words * 8) & ~uint64_t(15);
    Out out{e, sp, {}};
    out.put(argc);
    uint64_t place = first;
    for (uint32_t i = 0; i < argc; ++i, place = after(place)) out.put(base + place);
    out.put(0);
    for (uint32_t i = 0; i < envc; ++i, place = after(place)) out.put(base + place);
    out.put(0);
    for (uint32_t i = 0; i < pairs; ++i) {
        out.put(aux[i][0]);
        out.put(aux[i][1]);
    }
    const uint64_t own[kOwnPairs][2] = {
        {kAtPlatform, base + platform_at}, {kAtRandom, base + random_at}, {kAtExecfn, base + name_at}, {0, 0}};
    for (const auto &pair : own) {
        out.put(pair[0]);
        out.put(pair[1]);
    }
    out.flush();
    if (!out.good) return 0;
    e->mm->arg_start = base + first;
    e->mm->arg_end = e->mm->env_start = base + arguments_end;
    e->mm->env_end = base + environment_end;
    e->mm->aux_start = sp + 8 * (argc + envc + 3ull);
    e->mm->aux_end = e->mm->aux_start + 16 * (pairs + kOwnPairs);
    return sp;
}

} // namespace index
