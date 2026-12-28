#include "index/procfs.hpp"

#include "index/bank.hpp"
#include "index/usermode.hpp"
#include "index/walking_church.hpp"

namespace index {

const Esper *bank_reader() { return esper_running(); }
const NumberSpace &bank_space() {
    const Esper *const me = bank_reader();
    return me != nullptr ? esper_space(*me) : number_root();
}

bool bank_same(const char *a, const char *b) {
    for (; *a != 0 && *a == *b; ++a, ++b) {}
    return *a == *b;
}

bool bank_number(const char *text, uint32_t n, int64_t *v) {
    uint32_t i = 0;
    while (i < n && (text[i] == ' ' || text[i] == '\t')) ++i;
    const bool minus = i < n && text[i] == '-';
    if (minus || (i < n && text[i] == '+')) ++i;
    const uint32_t from = i;
    int64_t value = 0;
    for (; i < n && text[i] >= '0' && text[i] <= '9' && i - from < 18; ++i) value = value * 10 + (text[i] - '0');
    // (What follows has to be the end of a word.)
    if (i == from || (i < n && text[i] != 0 && text[i] != '\n' && text[i] != ' ' && text[i] != '\t')) return false;
    *v = minus ? -value : value;
    return true;
}

Esper *procfs_task_locked(uint32_t pid) {
    if (pid == 0) return esper_running();
    const Number *const n = number_find_locked(bank_space(), pid);
    return n != nullptr ? n->task : nullptr;
}
Esper *bank_task_locked(const Asked &a) {
    if (a.pid == 0) return nullptr;
    Esper *process = procfs_task_locked(a.pid);
    if (process == nullptr || a.tid == 0) return process;
    Esper *thread = procfs_task_locked(a.tid);
    return thread != nullptr && thread->group == process->group ? thread : nullptr;
}

// ---- paths ---------------------------------------------------------------------

namespace {

// Does `*p` begin with this name? Then it is behind it.
bool part(const char **p, const char *name) {
    const char *q = *p;
    for (; *name != 0; ++name, ++q) if (*q != *name) return false;
    if (*q != 0 && *q != '/') return false;
    *p = *q == '/' ? q + 1 : q;
    return true;
}
bool part(const char **p, uint32_t *number) {
    const char *q = *p;
    uint64_t v = 0;
    for (; *q >= '0' && *q <= '9' && v < 1ull << 32; ++q) v = v * 10 + static_cast<uint32_t>(*q - '0');
    if (q == *p || v >= 1ull << 32 || (**p == '0' && q != *p + 1) || (*q != 0 && *q != '/')) return false;
    *p = *q == '/' ? q + 1 : q;
    *number = static_cast<uint32_t>(v);
    return true;
}

// Takes the path apart. (Who goes along a path has had the links in it replaced; the kernel's
// own paths may still say "self".) false: there is no such process.
bool ask(const char *path, Asked *a) {
    *a = Asked{};
    a->rest = path + 1;
    const char *p = path + 1;
    if (!part(&p, "proc")) return true;
    const Esper *me = bank_reader();
    if (part(&p, "self")) {
        a->pid = me != nullptr ? bank_seen(me->group->number) : 0;
    } else if (part(&p, "thread-self")) {
        a->pid = me != nullptr ? bank_seen(me->group->number) : 0;
        a->tid = me != nullptr ? bank_seen(me->number) : 0;
    } else if (!part(&p, &a->pid)) {
        return true;
    }
    a->rest = p;
    if (a->tid == 0 && part(&p, "task") && part(&p, &a->tid)) {
        if (a->tid == 0) return false;
        a->rest = p;
    }
    return a->pid != 0;
}

// What there is under the name.
struct Entry {
    uint32_t mode = 0;               // 0: nothing
    const BankFile *file = nullptr;  // nullptr: a directory that others are in, or one of these:
    bool descriptor = false;         // fd/<n>, fdinfo/<n>
    uint32_t n = 0;
};
Entry entry_of(const Asked &a) {
    Entry e;
    const BankList &list = a.pid != 0 ? kBankTask : kBankSystem;
    const uint64_t not_here = a.pid == 0 ? 0 : a.tid != 0 ? kOfProcess : kOfThread;
    if (a.rest[0] == 0) e.mode = kModeDir | 0555u;
    for (uint32_t i = 0; i < list.count; ++i) {
        const BankFile &f = list.files[i];
        if ((f.arg & not_here) != 0) continue;
        uint32_t k = 0;
        while (a.rest[k] != 0 && f.name[k] == a.rest[k]) ++k;
        if (a.rest[k] != 0) continue;
        if (f.name[k] == '/' && e.mode == 0) e.mode = kModeDir | 0555u;
        if (f.name[k] != 0) continue;
        e.file = &f;
        e.mode = (f.mode & kModeType) != 0 ? f.mode : kModeFile | f.mode;
        return e;
    }
    const char *p = a.rest;
    const bool link = part(&p, "fd");
    if (a.pid != 0 && (link || part(&p, "fdinfo")) && part(&p, &e.n) && *p == 0) {
        e.descriptor = true;
        e.mode = link ? kModeLink : kModeFile | 0400u;
    }
    return e;
}

// st_ino: made of the name.
uint32_t number_of(const char *path, const char *name = nullptr) {
    uint32_t h = 2166136261u;
    const auto add = [&](const char *s) { for (; *s != 0; ++s) h = (h ^ static_cast<uint8_t>(*s)) * 16777619u; };
    add(path);
    if (name != nullptr) {
        add("/");
        add(name);
    }
    return h | 1u;
}

} // namespace

bool procfs_owns_path(const char *path) {
    // All of /proc and all of /sys. (What is mounted in there comes first at every dispatch in
    // Lateran.)
    if (path == nullptr || path[0] != '/') return false;
    const char *p = path + 1;
    return part(&p, "proc") || part(&p, "sys");
}

uint32_t procfs_text_link(const char *path, char *out, uint32_t cap) {
    if (path[0] != '/') return 0;
    const char *p = path + 1;
    if (!part(&p, "proc") || p == path + 1 + 4) return 0;
    char text[32];
    uint32_t n = 0;
    const auto put = [&](const char *s) { while (*s != 0) text[n++] = *s++; };
    const auto number = [&](uint32_t v) {
        char digits[12];
        uint32_t k = 0;
        do digits[k++] = static_cast<char>('0' + v % 10); while ((v /= 10) != 0);
        while (k != 0) text[n++] = digits[--k];
    };
    const Esper *me = bank_reader();
    if (bank_same(p, "mounts")) {
        put("self/mounts");
    } else if (bank_same(p, "net")) {
        put("self/net");
    } else if (me != nullptr && (bank_same(p, "self") || bank_same(p, "thread-self"))) {
        number(bank_seen(me->group->number));
        if (p[0] == 't') {
            put("/task/");
            number(bank_seen(me->number));
        }
    }
    for (uint32_t i = 0; i < n && i < cap; ++i) out[i] = text[i];
    if (n < cap) out[n] = 0;
    return n;
}

bool procfs_stat(const char *path, LateranEntry *out) {
    *out = LateranEntry{};
    out->ino = number_of(path);
    out->nlink = 1;
    if (procfs_text_link(path, nullptr, 0) != 0) {
        out->mode = kModeLink | 0777u;
        return true;
    }
    Asked a;
    if (!ask(path, &a)) return false;
    const Entry entry = entry_of(a);
    if (entry.mode == 0) return false;
    out->mode = entry.mode;
    out->is_dir = (entry.mode & kModeType) == kModeDir;
    if (out->is_dir) out->nlink = 2;
    if (a.pid == 0) return true;
    bool there = false;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (const Esper *e = bank_task_locked(a); e != nullptr) {
        MokurokuLook open(e->files);
        const Genten *const f = entry.descriptor ? open.at(entry.n) : nullptr;
        there = !entry.descriptor || f != nullptr;
        if (f != nullptr && (entry.mode & kModeType) == kModeLink) {
            const uint32_t access = f->flags & 3u; // what it is open for
            out->mode = kModeLink | (access != 1 && access != 3 ? 0500u : 0u) | (access == 1 || access == 2 ? 0300u : 0u);
            out->size = 64;
        }
        if (bank_same(a.rest, "fd")) // (how many there are: Linux proc_fd_getattr())
            for (int64_t n = open.next(0); n >= 0; n = open.next(static_cast<uint32_t>(n) + 1)) ++out->size;
        // What is in the memory of a process with secrets is root's; the directory itself is
        // not (Linux task_dump_owner()).
        if (entry.mode == (kModeDir | 0555u) || (e->mm != nullptr && !e->mm->sealed)) {
            out->uid = e->euid;
            out->gid = e->egid;
        }
        if (bank_same(a.rest, "task")) out->nlink += bank_threads_locked(*e->group);
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return there;
}

bool procfs_is_dir(const char *path) {
    LateranEntry st;
    return procfs_stat(path, &st) && st.is_dir;
}

// A position: the number of the next one in the list of files that directories are made from;
// and behind all of these the tasks and the descriptors, each at its own number.
uint32_t procfs_names(const char *path, uint64_t *at, LateranEntry *out, uint32_t max) {
    constexpr uint64_t kNumbers = 1ull << 32;
    uint32_t count = 0;
    const auto add = [&](const char *name, uint32_t length, uint32_t mode) { // (`*at` is behind it already)
        LateranEntry &e = out[count++];
        e = LateranEntry{};
        for (uint32_t k = 0; k < length && k + 1 < sizeof(e.name); ++k) e.name[k] = name[k];
        e.mode = mode;
        e.is_dir = (mode & kModeType) == kModeDir;
        e.ino = number_of(path, e.name);
        e.after = *at;
    };
    const auto add_number = [&](uint32_t v, uint32_t mode) { // in order
        if (count == max || kNumbers + v < *at) return;
        *at = kNumbers + v + 1;
        char digits[12];
        uint32_t k = sizeof(digits);
        do digits[--k] = static_cast<char>('0' + v % 10); while ((v /= 10) != 0);
        add(digits + k, sizeof(digits) - k, mode);
    };
    Asked a;
    if (procfs_text_link(path, nullptr, 0) != 0 || !ask(path, &a)) return 0;
    const Entry entry = entry_of(a);
    if ((entry.mode & kModeType) != kModeDir) return 0;

    // Those who are there, and what they have open: the next few numbers. More come with the next call.
    constexpr uint32_t kSome = 32;
    uint32_t some[kSome], n_some = 0;
    const bool links = a.pid != 0 && bank_same(a.rest, "fd"), infos = a.pid != 0 && bank_same(a.rest, "fdinfo");
    bool there = a.pid == 0;
    const bool everybody = bank_same(a.rest, "proc") && there, threads = a.pid != 0 && bank_same(a.rest, "task");
    const uint32_t from = *at > kNumbers ? static_cast<uint32_t>(*at - kNumbers) : 0;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (const Esper *const e = bank_task_locked(a); e != nullptr) {
        there = true;
        MokurokuLook look(links || infos ? e->files : nullptr);
        for (int64_t n = look.next(from); n >= 0 && n_some < kSome; n = look.next(static_cast<uint32_t>(n) + 1)) some[n_some++] = static_cast<uint32_t>(n);
        for (const Esper *t = threads ? e->group->tasks.first : nullptr; t != nullptr; t = t->in_group.after) {
            // (They stand in the order in which they have come. The lowest ones are wanted.)
            const uint32_t number = bank_seen(t->number);
            if (number < from || (n_some == kSome && some[kSome - 1] <= number)) continue;
            uint32_t k = n_some == kSome ? kSome - 1 : n_some++;
            for (; k != 0 && some[k - 1] > number; --k) some[k] = some[k - 1];
            some[k] = number;
        }
    }
    if (everybody) {
        uint32_t number = 0;
        for (const Number *n = number_next_locked(bank_space(), from, &number); n != nullptr && n_some < kSome; n = number_next_locked(bank_space(), number + 1, &number))
            if (n->process != nullptr) some[n_some++] = number;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (!there) return 0;

    const BankList &list = a.pid != 0 ? kBankTask : kBankSystem;
    const uint64_t not_here = a.pid == 0 ? 0 : a.tid != 0 ? kOfProcess : kOfThread;
    const char *last = nullptr;
    uint32_t last_n = 0;
    for (uint32_t i = 0; i < list.count && *at < list.count; ++i) {
        const BankFile &f = list.files[i];
        if ((f.arg & not_here) != 0) continue;
        const char *name = f.name;
        for (const char *r = a.rest; *r != 0 && *r == *name; ++r) ++name;
        const uint32_t depth = static_cast<uint32_t>(name - f.name);
        if (a.rest[depth] != 0 || (depth != 0 && *name++ != '/')) continue;
        uint32_t n = 0;
        while (name[n] != 0 && name[n] != '/') ++n;
        // (A directory comes by each of the files in it. They stand together in the list.)
        bool again = last != nullptr && last_n == n;
        for (uint32_t k = 0; k < n && again; ++k) again = last[k] == name[k];
        last = name;
        last_n = n;
        if (again || i < *at) continue;
        if (count == max) return count;
        *at = i + 1;
        add(name, n, name[n] == '/' ? kModeDir | 0555u : (f.mode & kModeType) != 0 ? f.mode : kModeFile | f.mode);
    }
    for (uint32_t i = 0; i < n_some; ++i) add_number(some[i], links ? kModeLink | 0777u : infos ? kModeFile | 0400u : kModeDir | 0555u);
    return count;
}

// ---- what is in them -----------------------------------------------------------

int64_t bank_fdinfo(Report &r, const Asked &a, uint32_t n); // procfs_task.cpp
int64_t bank_memory(const Asked &a, uint64_t at, char *buf, const char *text, uint64_t n); // the same

namespace {

int64_t make(const char *path, Report &r) {
    Asked a;
    if (!ask(path, &a)) return -2;
    const Entry e = entry_of(a);
    if ((e.mode & kModeType) == kModeDir) return -21; // -EISDIR
    int64_t no = -2;
    if (e.descriptor && (e.mode & kModeType) == kModeFile) {
        no = bank_fdinfo(r, a, e.n);
    } else if (e.file != nullptr) {
        a.arg = e.file->arg;
        if (e.file->says != nullptr) r.put(e.file->says);
        no = e.file->tell != nullptr ? e.file->tell(r, a) : e.file->says != nullptr ? 0 : -2;
    }
    return no != 0 ? no : r.whole() ? 0 : -12;
}
bool is_memory(const char *path, Asked *a) { return ask(path, a) && a->pid != 0 && bank_same(a->rest, "mem"); }

} // namespace

int64_t procfs_read(const char *path, uint64_t offset, char *buf, uint64_t n) {
    if (n == 0) return 0;
    if (Asked a; is_memory(path, &a)) return bank_memory(a, offset, buf, nullptr, n);
    Report r;
    if (const int64_t no = make(path, r); no != 0) return no;
    const uint64_t length = r.length(), pages = r.keep();
    const uint64_t got = Report::copy(pages, length, offset, buf, n);
    Report::let_go(pages);
    return static_cast<int64_t>(got);
}

int64_t procfs_read_on(const char *path, ProcReading &reading, uint64_t offset, char *buf, uint64_t n) {
    if (n == 0) return 0;
    if (Asked a; is_memory(path, &a)) return bank_memory(a, offset, buf, nullptr, n);
    if (offset != 0 && reading.pages == 0 && reading.ended && offset == reading.length) return 0;
    if (offset == 0 || reading.pages == 0) {
        procfs_let_go(reading);
        Report r;
        if (const int64_t no = make(path, r); no != 0) return no;
        reading.length = r.length();
        reading.pages = r.keep();
    }
    const uint64_t got = Report::copy(reading.pages, reading.length, offset, buf, n);
    if (offset + got >= reading.length) {
        procfs_let_go(reading);
        reading.ended = true;
    }
    return static_cast<int64_t>(got);
}

void procfs_let_go(ProcReading &reading) {
    Report::let_go(reading.pages);
    reading.pages = 0;
    reading.ended = false;
}

int64_t procfs_write(const char *path, uint64_t offset, const char *text, uint64_t n) {
    Asked a;
    if (is_memory(path, &a)) return bank_memory(a, offset, nullptr, text, n);
    if (!ask(path, &a)) return -3;
    const Entry e = entry_of(a);
    if (e.file == nullptr || e.file->told == nullptr) return -5; // -EIO
    char copy[512];
    if (n > sizeof(copy)) return -22;
    for (uint64_t i = 0; i < n; ++i) copy[i] = text[i];
    a.arg = e.file->arg;
    const int64_t no = e.file->told(a, copy, static_cast<uint32_t>(n));
    return no != 0 ? no : static_cast<int64_t>(n);
}

bool procfs_fixed(const char *path) {
    if (!procfs_owns_path(path)) return false;
    const char *p = path + 1;
    if (!part(&p, "proc") || !part(&p, "sys")) return false;
    Asked a;
    a.rest = path + 1;
    const Entry e = entry_of(a);
    return (e.mode & kModeType) == kModeFile && (e.mode & 0222u) == 0;
}

} // namespace index
