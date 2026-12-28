// [Bank] 書庫, the part about processes: the files of /proc/<pid> and /proc/<pid>/task/<tid>.
//
// The texts are Linux's, to the letter: ps, top, the JVM and many a shell script take them
// apart by columns and by names.

#include "index/bank.hpp"
#include "drivers/ramfb.hpp"
#include "index/cgroup.hpp"
#include "index/collar.hpp"
#include "index/event_queue.hpp"
#include "index/exterior.hpp"
#include "index/frenda.hpp"
#include "index/genten.hpp"
#include "index/hound_dog.hpp"
#include "index/imaginary_number_channel.hpp"
#include "index/kazakiri.hpp"
#include "index/ledger.hpp"
#include "index/linux_abi.hpp"
#include "index/personal_reality_v2.hpp"
#include "index/pilgrimage.hpp"
#include "index/procfs.hpp"
#include "index/shahon.hpp"
#include "index/tree_diagram.hpp"
#include "index/usermode.hpp"
#include "index/walking_church.hpp"

namespace index {
namespace {

constexpr uint64_t kPage = 4096;

// The memory of a process, held on to: it can be looked at without the scheduler's lock then,
// whatever becomes of the process meanwhile. (Not to be let go of with a lock held.)
struct Memory {
    PersonalReality *mm = nullptr;
    Memory() = default;
    Memory(const Memory &) = delete;
    Memory &operator=(const Memory &) = delete;
    ~Memory() { if (mm != nullptr) reality_unref_mm(mm); }
};

// A task at one moment, with the numbers the reader knows it by.
struct Facts {
    char name[sizeof(Esper::name)];
    char state;
    bool open;  // the reader may look into it
    bool ended;
    bool waits;
    uint32_t pid, tgid, ppid, tracer, threads;
    uint32_t group, session;
    uint32_t tty;
    int32_t tty_group;
    uint32_t uid[4], gid[4]; // real, effective, saved, for files
    uint32_t group_count, groups[Esper::kMaxGroups];
    uint32_t umask, room; // (how many descriptors there is room for as it is)
    Rlim limits[kRlimits];
    uint64_t pending, shared, blocked, ignored, caught, queued;
    uint64_t caps[5];
    bool no_new_privs, has_run;
    struct { uint8_t cpus, policy, urgency; int8_t nice; } turn; // [MeasureHeart]
    int oom;
    uint32_t cpu, persona;
    uint64_t began;
    int exit_signal;
    uint32_t status;
    Usage used, children;
};

char state_of(const Esper &e) {
    if (!esper_task_alive(e)) return 'Z';
    // (Who has had more than cpu.max allows would run if it could: Linux says so too.)
    if (e.state != EsperState::waiting || e.hardcap_park) return 'R';
    return e.puppet.stopped ? 't' : esper_lies_stopped(e) ? 'T' : esper_sleeps_deep(e) ? 'D' : 'S';
}

int64_t facts_of(const Asked &a, Facts &f, Memory *memory = nullptr) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Esper *e = bank_task_locked(a), *reader = bank_reader();
    if (e != nullptr) {
        const Esper &t = *e;
        const Group &g = *t.group;
        const bool whole = a.tid == 0;
        for (uint32_t i = 0; i < sizeof(f.name); ++i) f.name[i] = t.name[i];
        f.state = state_of(t);
        f.open = reader == nullptr || church_may_look(reader, e, /*attach=*/false);
        f.ended = !esper_task_alive(t);
        f.waits = t.state == EsperState::waiting;
        f.pid = bank_seen(t.number);
        f.tgid = bank_seen(g.number);
        f.ppid = g.father != nullptr ? bank_seen(g.father->group->number) : 0;
        f.tracer = t.tracer != nullptr ? bank_seen(t.tracer->number) : 0;
        f.threads = bank_threads_locked(g);
        f.queued = ledger_has(t.uid, Good::signals);
        f.group = bank_seen(g.pgrp);
        f.session = bank_seen(g.session);
        linux_terminal_locked(e, bank_space(), &f.tty, &f.tty_group);
        const uint32_t uids[4] = {t.uid, t.euid, t.suid, t.fsuid_eff()}, gids[4] = {t.gid, t.egid, t.sgid, t.fsgid_eff()};
        for (uint32_t i = 0; i < 4; ++i) {
            f.uid[i] = linux_id_seen(reader, uids[i], false);
            f.gid[i] = linux_id_seen(reader, gids[i], true);
        }
        f.group_count = t.group_count;
        for (uint32_t i = 0; i < t.group_count; ++i) f.groups[i] = linux_id_seen(reader, t.groups[i], true);
        f.umask = __atomic_load_n(&esper_fs(e).umask, __ATOMIC_RELAXED);
        for (uint32_t i = 0; i < kRlimits; ++i) f.limits[i] = g.rlimits[i];
        f.pending = t.own.set;
        f.shared = signals_of_process(&t).set;
        f.blocked = signals_blocked(&t);
        f.ignored = f.caught = 0;
        f.room = t.files != nullptr ? mokuroku_room(*t.files) : 0;
        if (t.actions != nullptr)
            for (uint32_t sig = 1; sig <= kSignals; ++sig) {
                const uint64_t handler = esper_sigh(const_cast<Esper *>(e))->sig_handler[sig];
                if (handler == 1) f.ignored |= 1ull << (sig - 1);
                if (handler > 1) f.caught |= 1ull << (sig - 1);
            }
        const uint64_t caps[5] = {t.cap_inh, t.cap_perm, t.cap_eff, t.cap_bnd, t.cap_amb};
        for (uint32_t i = 0; i < 5; ++i) f.caps[i] = caps[i] & kCapsKnown;
        f.no_new_privs = t.no_new_privs;
        f.has_run = g.has_run;
        f.turn = {t.turn.cpus, t.turn.policy, t.turn.urgency, t.turn.nice};
        f.cpu = t.last_cpu;
        f.persona = t.persona;
        f.began = t.start_tick + 100 * static_cast<uint64_t>(reader != nullptr ? reader->time_shift : 0);
        f.exit_signal = esper_is_group_leader(t) ? g.exit_signal : -1;
        f.status = g.term_signal != 0 ? static_cast<uint32_t>(g.term_signal) : (static_cast<uint32_t>(g.exit_code) & 0xffu) << 8; // (as wait4() has it)
        f.used = whole ? scan_process_locked(g) : scan_thread_locked(t);
        f.children = whole ? g.waited : Usage{};
        f.oom = g.oom_adj;
        if (memory != nullptr && t.mm != nullptr) {
            memory->mm = t.mm;
            ++memory->mm->refs;
        }
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return e != nullptr ? 0 : -3; // -ESRCH
}

// Its memory, for a file that says what is in there. Whoever has opened it was allowed to
// (proc_shut()); when the process has become somebody else's since -- it has run a
// set-user-ID program --, there is nothing in it any more.
int64_t memory_of(const Asked &a, Facts &f, Memory &m) {
    const int64_t no = facts_of(a, f, &m);
    if (no == 0 && !f.open && m.mm != nullptr) {
        reality_unref_mm(m.mm);
        m.mm = nullptr;
    }
    return no;
}

// ---- what a process's memory consists of ---------------------------------------

struct Layout {
    uint64_t size = 0, most = 0, data = 0, stack = 0, code = 0, locked = 0; // bytes
    uint64_t text = 0;          // of the program itself, by whole pages
    uint64_t rss = 0, peak = 0; // pages
    PagesSeen seen = {};
};

// Adds up what is in memory of [from, to). (The lock on all memory is let go of between two
// pieces: there may be millions of pages.)
void see_pages(const PersonalReality *mm, uint64_t from, uint64_t to, PagesSeen &seen) {
    constexpr uint64_t kPiece = 16ull << 20;
    while (from < to) {
        Pr2Section vm;
        const Vma *v = mm->maps.at(from);
        for (uint64_t left = kPiece; left != 0; v = v->after) {
            if (v == nullptr || v->start >= to) return;
            if (from < v->start) from = v->start;
            uint64_t n = (v->end < to ? v->end : to) - from;
            if (n > left) n = left;
            pr2_see(mm, *v, from, from + n, seen);
            from += n;
            left -= n;
        }
    }
}

Layout layout_of(const PersonalReality *mm, bool pages) {
    Layout l;
    if (mm == nullptr) return l;
    {
        Pr2Section vm;
        const Mappings &m = mm->maps;
        l.size = m.bytes;
        l.most = m.most;
        l.data = m.data;
        l.stack = m.stack;
        l.code = m.code;
        l.locked = m.locked;
        l.text = ((mm->code_end + kPage - 1) & ~(kPage - 1)) - (mm->code_start & ~(kPage - 1));
        l.rss = mm->rss_pages;
        l.peak = mm->rss_peak;
        l.seen.tables = mm->tables;
    }
    if (pages) see_pages(mm, 0, ~uint64_t(0), l.seen);
    return l;
}

// Bytes [from, to) of its memory, as far as they are there.
void put_memory(Report &r, const PersonalReality *mm, uint64_t from, uint64_t to) {
    char piece[512];
    while (from < to) {
        const uint64_t want = to - from < sizeof(piece) ? to - from : sizeof(piece);
        const uint64_t n = pr2_peek(mm, from, piece, want);
        r.put(piece, n);
        if (n != want) return;
        from += n;
    }
}

int64_t tell_cmdline(Report &r, const Asked &a) {
    Facts f;
    Memory m;
    const int64_t no = facts_of(a, f, &m);
    if (no != 0 || m.mm == nullptr) return no;
    const uint64_t from = m.mm->arg_start, to = m.mm->arg_end;
    char last = 0;
    if (from >= to || pr2_peek(m.mm, to - 1, &last, 1) != 1) return 0;
    if (last == 0) {
        put_memory(r, m.mm, from, to);
        return 0;
    }
    // It has written a title of its own over its arguments (setproctitle()), which may go on
    // into what was its environment. That ends with the first zero.
    for (uint64_t at = from; at < from + kPage && at < m.mm->env_end;) {
        char piece[128];
        const uint64_t n = pr2_peek(m.mm, at, piece, sizeof(piece));
        for (uint64_t i = 0; i < n; ++i) {
            r.put(piece[i]);
            if (piece[i] == 0) return 0;
        }
        if (n != sizeof(piece)) break;
        at += n;
    }
    return 0;
}
int64_t tell_environ(Report &r, const Asked &a) {
    Facts f;
    Memory m;
    const int64_t no = memory_of(a, f, m);
    if (no == 0 && m.mm != nullptr) put_memory(r, m.mm, m.mm->env_start, m.mm->env_end);
    return no;
}
int64_t tell_auxv(Report &r, const Asked &a) {
    Facts f;
    Memory m;
    const int64_t no = memory_of(a, f, m);
    if (no == 0 && m.mm != nullptr) put_memory(r, m.mm, m.mm->aux_start, m.mm->aux_end);
    return no;
}

// ---- maps, smaps ---------------------------------------------------------------

// What a process has mapped, one mapping after the other, each as it was at one moment. What a
// file is called now, to the reader, is looked up without the VM lock, and once only for the
// parts of it that follow each other.
class Mapped {
    const PersonalReality *const mm_;
    Genten *file_ = nullptr; // of the one at hand, held
    uint32_t dev_ = 0;
    uint64_t ino_ = 0, off_ = 0;
    char name_[4096 + 16];

    void call(const char *name) {
        uint32_t n = 0;
        for (; name[n] != 0; ++n) name_[n] = name[n];
        name_[n] = 0;
    }

public:
    Vma v; // (a copy: nothing that it points to is to be looked at)

    explicit Mapped(const PersonalReality *mm) : mm_(mm) { name_[0] = 0; }
    ~Mapped() { genten_drop(file_); }
    Mapped(const Mapped &) = delete;
    Mapped &operator=(const Mapped &) = delete;

    bool next() { // false: that was the last one
        Genten *const before = file_;
        const char *own = ""; // what the kernel itself calls it
        int32_t key = 0, id = -1;
        {
            Pr2Section vm;
            const Vma *const found = mm_->maps.at(v.end);
            if (found == nullptr) return false;
            v = *found;
            file_ = v.file != nullptr ? genten_hold(v.file) : nullptr;
            if (v.start == mm_->sigreturn_va) own = "[sigpage]";
            else if (v.kind == VmaKind::Shared) own = "/dev/zero (deleted)";
            else if (v.start < mm_->brk_cur && v.end > mm_->brk_start) own = "[heap]";
            else if (v.start <= mm_->stack_start && v.end >= mm_->stack_start) own = "[stack]";
            if (v.kind == VmaKind::Shared && v.object->segment != nullptr) exterior_known(v.object, &key, &id);
            else if (v.kind == VmaKind::Shared) ino_ = v.object->number;
        }
        off_ = v.file_off;
        if (file_ != nullptr) {
            const Esper *const reader = bank_reader();
            if (file_ != before) linux_mapped(reader, *file_, reader != nullptr ? esper_fs(reader).root : mounts_root(0), &dev_, &ino_, name_, sizeof(name_));
            uint64_t screen = 0;
            if (v.kind == VmaKind::Device && drivers::ramfb_info(&screen, nullptr, nullptr, nullptr)) off_ -= screen;
        } else {
            call(own);
            dev_ = v.kind == VmaKind::Shared ? 1 : 0;
            if (v.kind != VmaKind::Shared) ino_ = off_ = 0;
            if (id >= 0) {
                call("/SYSV00000000 (deleted)");
                for (uint32_t i = 0, k = static_cast<uint32_t>(key); i < 8; ++i, k >>= 4) name_[12 - i] = "0123456789abcdef"[k & 15u];
                ino_ = static_cast<uint32_t>(id);
            }
        }
        genten_drop(before);
        return true;
    }

    // glibc looks up the main thread's stack in this (pthread_getattr_np()), the JVM its libraries.
    void line(Report &r) const {
        const uint64_t line = r.length();
        r.say("%08lx-%08lx %c%c%c%c %08lx %02x:%02x %lu ", v.start, v.end, (v.prot & kVmaProtR) != 0 ? 'r' : '-',
              (v.prot & kVmaProtW) != 0 ? 'w' : '-', (v.prot & kVmaProtX) != 0 ? 'x' : '-', vma_is_shared(v) ? 's' : 'p',
              off_, dev_major(dev_), dev_minor(dev_), ino_);
        if (name_[0] != 0) {
            r.column(line, 72);
            r.put(' ');
            for (const char *c = name_; *c != 0; ++c) *c == '\n' ? r.put("\\012") : r.put(*c);
        }
        r.put('\n');
    }
};

int64_t tell_maps(Report &r, const Asked &a) {
    Facts f;
    Memory m;
    const int64_t no = memory_of(a, f, m);
    if (no != 0 || m.mm == nullptr) return no;
    for (Mapped it(m.mm); it.next();) it.line(r);
    return 0;
}

void put_seen(Report &r, const PagesSeen &s, bool locked) {
    const auto line = [&](const char *name, uint64_t kb) { r.say("%-16s%8lu kB\n", name, kb); };
    const uint64_t all = s.shared_clean + s.shared_dirty + s.private_clean + s.private_dirty;
    line("Rss:", 4 * all);
    line("Pss:", s.share / 1024);
    line("Shared_Clean:", 4 * s.shared_clean);
    line("Shared_Dirty:", 4 * s.shared_dirty);
    line("Private_Clean:", 4 * s.private_clean);
    line("Private_Dirty:", 4 * s.private_dirty);
    line("Referenced:", 4 * all); // (a page gets into a process's memory when it is used)
    line("Anonymous:", 4 * s.anonymous);
    line("LazyFree:", 0);
    line("AnonHugePages:", 0);
    line("ShmemPmdMapped:", 0);
    line("Shared_Hugetlb:", 0);
    r.say("Private_Hugetlb: %7d kB\n", 0);
    line("Swap:", 0);
    line("SwapPss:", 0);
    line("Locked:", locked ? s.share / 1024 : 0);
}

int64_t tell_smaps(Report &r, const Asked &a) {
    Facts f;
    Memory m;
    const int64_t no = memory_of(a, f, m);
    if (no != 0 || m.mm == nullptr) return no;
    for (Mapped it(m.mm); it.next();) {
        PagesSeen seen = {};
        const uint8_t prot = it.v.prot, flags = it.v.flags;
        const VmaKind kind = it.v.kind;
        const bool shared = vma_is_shared(it.v);
        it.line(r);
        see_pages(m.mm, it.v.start, it.v.end, seen);
        const bool locked = (flags & kVmaLocked) != 0;
        r.say("%-16s%8lu kB\n%-16s%8d kB\n%-16s%8d kB\n", "Size:", (it.v.end - it.v.start) / 1024, "KernelPageSize:", 4, "MMUPageSize:", 4);
        put_seen(r, seen, locked);
        r.say("%-16s%d\nVmFlags: ", "THPeligible:", 0);
        const auto flag = [&](bool is, const char *name) { if (is) r.put(name); };
        flag((prot & kVmaProtR) != 0, "rd ");
        flag((prot & kVmaProtW) != 0, "wr ");
        flag((prot & kVmaProtX) != 0, "ex ");
        flag(shared, "sh ");
        r.put("mr ");
        flag((flags & kVmaNoWrite) == 0, "mw ");
        flag((flags & kVmaNoExec) == 0, "me ");
        flag(shared, "ms ");
        flag(kind == VmaKind::Stack, "gd ");
        flag(locked, "lo ");
        flag(kind == VmaKind::Device, "io ");
        flag((flags & kVmaDontFork) != 0, "dc ");
        flag((flags & kVmaNoReserve) != 0, "nr ");
        flag((flags & kVmaWipeOnFork) != 0, "wf ");
        r.put('\n');
    }
    return 0;
}

int64_t tell_smaps_rollup(Report &r, const Asked &a) {
    Facts f;
    Memory m;
    const int64_t no = memory_of(a, f, m);
    if (no != 0 || m.mm == nullptr) return no;
    uint64_t from = 0, to = 0;
    {
        Pr2Section vm;
        if (const Mappings &all = m.mm->maps; all.first != nullptr) {
            from = all.first->start;
            to = all.last->end;
        }
    }
    const uint64_t line = r.length();
    r.say("%08lx-%08lx ---p 00000000 00:00 0 ", from, to);
    r.column(line, 72);
    r.put(" [rollup]\n");
    const Layout l = layout_of(m.mm, true);
    put_seen(r, l.seen, false);
    return 0;
}

// ---- status, stat, statm -------------------------------------------------------

int64_t tell_status(Report &r, const Asked &a) {
    Facts f;
    Memory m;
    if (const int64_t no = facts_of(a, f, &m); no != 0) return no;
    r.put("Name:\t");
    for (const char *c = f.name; *c != 0; ++c) *c == '\n' ? r.put("\\n") : *c == '\\' ? r.put("\\\\") : r.put(*c);
    r.say("\nUmask:\t%04o\n", f.umask);
    const char *state = f.state == 'R' ? "R (running)" : f.state == 'S' ? "S (sleeping)" : f.state == 'T' ? "T (stopped)"
                      : f.state == 't' ? "t (tracing stop)" : f.state == 'D' ? "D (disk sleep)" : "Z (zombie)";
    r.say("State:\t%s\nTgid:\t%u\nNgid:\t0\nPid:\t%u\nPPid:\t%u\nTracerPid:\t%u\n", state, f.tgid, f.pid, f.ppid, f.tracer);
    r.say("Uid:\t%u\t%u\t%u\t%u\n", f.uid[0], f.uid[1], f.uid[2], f.uid[3]);
    r.say("Gid:\t%u\t%u\t%u\t%u\n", f.gid[0], f.gid[1], f.gid[2], f.gid[3]);
    r.say("FDSize:\t%u\nGroups:\t", f.room);
    for (uint32_t i = 0; i < f.group_count; ++i) r.say("%u ", f.groups[i]);
    r.put('\n');
    // Its number, and those of its process, group and session, from the reader's pid namespace on
    // inwards to its own.
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (const Esper *const e = bank_task_locked(a); e != nullptr) {
        const Group &g = *e->group;
        const struct { const char *name; const Number *n; } lines[4] = {{"NStgid", g.number}, {"NSpid", e->number}, {"NSpgid", g.pgrp}, {"NSsid", g.session}};
        for (const auto &line : lines) {
            r.say("%s:", line.name);
            for (uint32_t level = bank_space().level; level <= e->number->level; ++level) r.say("\t%u", number_in(line.n, *e->number->at[level].space));
            r.put('\n');
        }
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (m.mm != nullptr) {
        const Layout l = layout_of(m.mm, true);
        const uint64_t text = l.text < l.code ? l.text : l.code;
        const auto line = [&](const char *name, uint64_t kb) { r.say("%s:\t%8lu kB\n", name, kb); };
        line("VmPeak", l.most / 1024);
        line("VmSize", l.size / 1024);
        line("VmLck", l.locked / 1024);
        line("VmPin", 0);
        line("VmHWM", 4 * (l.peak > l.rss ? l.peak : l.rss));
        line("VmRSS", 4 * (l.seen.anonymous + l.seen.of_files + l.seen.of_memory));
        line("RssAnon", 4 * l.seen.anonymous);
        line("RssFile", 4 * l.seen.of_files);
        line("RssShmem", 4 * l.seen.of_memory);
        line("VmData", l.data / 1024);
        line("VmStk", l.stack / 1024);
        line("VmExe", text / 1024);
        line("VmLib", (l.code - text) / 1024);
        line("VmPTE", 4 * l.seen.tables);
        line("VmSwap", 0);
        line("HugetlbPages", 0);
        r.say("CoreDumping:\t0\nTHP_enabled:\t0\n");
    }
    r.say("Threads:\t%u\nSigQ:\t%lu/%lu\n", f.threads, f.queued, f.limits[11 /*RLIMIT_SIGPENDING*/].cur);
    r.say("SigPnd:\t%016lx\nShdPnd:\t%016lx\nSigBlk:\t%016lx\nSigIgn:\t%016lx\nSigCgt:\t%016lx\n", f.pending, f.shared, f.blocked, f.ignored, f.caught);
    r.say("CapInh:\t%016lx\nCapPrm:\t%016lx\nCapEff:\t%016lx\nCapBnd:\t%016lx\nCapAmb:\t%016lx\n", f.caps[0], f.caps[1], f.caps[2], f.caps[3], f.caps[4]);
    const uint32_t cpus = bank_cpus();
    r.say("NoNewPrivs:\t%d\nSeccomp:\t0\nSpeculation_Store_Bypass:\tunknown\n", f.no_new_privs ? 1 : 0);
    const uint32_t may = f.turn.cpus & ((1u << cpus) - 1);
    r.say("Cpus_allowed:\t%0*x\nCpus_allowed_list:\t", static_cast<int>((cpus + 3) / 4), may);
    for (uint32_t c = 0, any = 0; c < cpus; ++c) {
        if ((may >> c & 1) == 0) continue;
        uint32_t last = c;
        while ((may >> (last + 1) & 1) != 0) ++last;
        r.say(any++ == 0 ? "%u" : ",%u", c);
        if (last != c) r.say("-%u", last);
        c = last;
    }
    // (The switches are this one thread's, in the directory of the process too.)
    Usage own = f.used;
    if (a.tid == 0) {
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        if (const Esper *e = bank_task_locked(a); e != nullptr) own = scan_thread_locked(*e);
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
    }
    r.say("\nMems_allowed:\t1\nMems_allowed_list:\t0\nvoluntary_ctxt_switches:\t%lu\nnonvoluntary_ctxt_switches:\t%lu\n", own.voluntary, own.involuntary);
    return 0;
}

int64_t tell_stat(Report &r, const Asked &a) {
    Facts f;
    Memory m;
    if (const int64_t no = facts_of(a, f, &m); no != 0) return no;
    const Layout l = layout_of(m.mm, false);
    const PersonalReality none, &mm = m.mm != nullptr ? *m.mm : none;
    const bool open = f.open && m.mm != nullptr;
    // Where things are in its memory is only for those who may look into it.
    const auto address = [&](uint64_t v) { return open ? v : 0; };
    r.say("%u (%s) %c %u %u %u %u %d %u ", f.pid, f.name, f.state, f.ppid, f.group, f.session, f.tty, f.tty_group, f.has_run ? 0u : 0x40u /*PF_FORKNOEXEC*/);
    r.say("%lu %lu %lu %lu ", f.used.minor(), f.children.minor(), f.used.major, f.children.major);
    r.say("%lu %lu %ld %ld ", scan_ticks(f.used.user), scan_ticks(f.used.system), static_cast<long>(scan_ticks(f.children.user)), static_cast<long>(scan_ticks(f.children.system)));
    r.say("%d %d %u 0 %lu ", f.turn.urgency != 0 ? -1 - f.turn.urgency : 20 + f.turn.nice, f.turn.nice, f.threads, f.began);
    r.say("%lu %lu %lu ", l.size, l.rss, f.limits[5 /*RLIMIT_RSS*/].cur);
    r.say("%lu %lu %lu 0 0 ", m.mm == nullptr ? 0 : open ? mm.code_start : 1, m.mm == nullptr ? 0 : open ? mm.code_end : 1, address(mm.stack_start));
    r.say("%lu %lu %lu %lu ", f.pending & 0x7fffffffu, f.blocked & 0x7fffffffu, f.ignored & 0x7fffffffu, f.caught & 0x7fffffffu);
    r.say("%d 0 0 %d %u %u %u 0 0 0 ", open && f.waits ? 1 : 0, f.exit_signal, f.cpu, f.turn.urgency, f.turn.policy);
    if (open) r.say("%lu %lu %lu %lu %lu %lu %lu ", mm.data_start, mm.data_end, mm.brk_start, mm.arg_start, mm.arg_end, mm.env_start, mm.env_end);
    else r.put("0 0 0 0 0 0 0 ");
    r.say("%u\n", f.open && f.ended ? f.status : 0);
    return 0;
}

int64_t tell_statm(Report &r, const Asked &a) {
    Facts f;
    Memory m;
    if (const int64_t no = facts_of(a, f, &m); no != 0) return no;
    const Layout l = layout_of(m.mm, true);
    r.say("%lu %lu %lu %lu 0 %lu 0\n", l.size / kPage, l.seen.anonymous + l.seen.of_files + l.seen.of_memory, l.seen.of_files + l.seen.of_memory,
          l.text / kPage, (l.data + l.stack) / kPage);
    return 0;
}

// ---- the rest ------------------------------------------------------------------

int64_t tell_comm(Report &r, const Asked &a) {
    Facts f;
    const int64_t no = facts_of(a, f);
    if (no == 0) r.say("%s\n", f.name);
    return no;
}
int64_t told_comm(const Asked &a, const char *text, uint32_t n) {
    int64_t no = -3;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (Esper *e = bank_task_locked(a); e != nullptr) {
        const Esper *me = bank_reader();
        no = me != nullptr && me->group == e->group ? 0 : -22; // a process names itself and its own threads
        uint32_t i = 0;
        for (; no == 0 && i < n && i < 15 && text[i] != 0; ++i) e->name[i] = text[i];
        if (no == 0) e->name[i] = 0;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return no;
}

int64_t tell_limits(Report &r, const Asked &a) {
    static const struct { const char *name, *unit; } kLimits[16] = {
        {"Max cpu time", "seconds"}, {"Max file size", "bytes"}, {"Max data size", "bytes"}, {"Max stack size", "bytes"},
        {"Max core file size", "bytes"}, {"Max resident set", "bytes"}, {"Max processes", "processes"}, {"Max open files", "files"},
        {"Max locked memory", "bytes"}, {"Max address space", "bytes"}, {"Max file locks", "locks"}, {"Max pending signals", "signals"},
        {"Max msgqueue size", "bytes"}, {"Max nice priority", nullptr}, {"Max realtime priority", nullptr}, {"Max realtime timeout", "us"}};
    Facts f;
    if (const int64_t no = facts_of(a, f); no != 0) return no;
    r.say("%-25s %-20s %-20s %-10s\n", "Limit", "Soft Limit", "Hard Limit", "Units");
    for (uint32_t i = 0; i < 16; ++i) {
        r.say("%-25s ", kLimits[i].name);
        const uint64_t values[2] = {f.limits[i].cur, f.limits[i].max};
        for (const uint64_t v : values) v == ~0ull ? r.say("%-20s ", "unlimited") : r.say("%-20lu ", v);
        if (kLimits[i].unit != nullptr) r.say("%-10s", kLimits[i].unit);
        r.put('\n');
    }
    return 0;
}

int64_t tell_io(Report &r, const Asked &a) {
    Facts f;
    const int64_t no = facts_of(a, f);
    if (no != 0 || !f.open) return no;
    r.say("rchar: %lu\nwchar: %lu\nsyscr: %lu\nsyscw: %lu\nread_bytes: %lu\nwrite_bytes: %lu\ncancelled_write_bytes: %lu\n", f.used.bytes_in, f.used.bytes_out,
          f.used.calls_in, f.used.calls_out, 512 * f.used.read, 512 * f.used.written, 512 * f.used.taken_back);
    return 0;
}

int64_t tell_cgroup(Report &r, const Asked &a) {
    char path[128] = {};
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Esper *e = bank_task_locked(a);
    if (e != nullptr) {
        const char *p = cgroup_path_for(e->group->cgroup);
        for (uint32_t i = 0; p[i] != 0 && i + 1 < sizeof(path); ++i) path[i] = p[i];
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (e == nullptr) return -3;
    constexpr char kTop[] = "/sys/fs/cgroup"; // (testament_group())
    uint32_t n = 0;
    while (kTop[n] != 0 && path[n] == kTop[n]) ++n;
    r.say("0::%s\n", kTop[n] != 0 ? path : path[n] == 0 ? "/" : path + n);
    return 0;
}

// What the thread sleeps for: Linux says in which of its functions.
const char *sleeps_in(const Esper &e) {
    using Kind = Esper::IpcWaitKind;
    const uint64_t nr = e.svc.nr;
    const bool in = (e.ear.what & kHearIn) != 0;
    switch (e.ipc_wait_kind) {
    case Kind::Thing: break;
    case Kind::Poll: return "do_sys_poll";
    case Kind::Futex: return "futex_wait_queue_me";
    case Kind::Signals: return "do_sigtimedwait";
    case Kind::VforkDone: return e.begins_late ? "begin_new_exec" : "wait_for_vfork_done";
    case Kind::ChildWait: return "do_wait";
    case Kind::PtraceStop: return "ptrace_stop";
    case Kind::JobStop: return "do_signal_stop";
    case Kind::Sleep: return nr == 133 ? "sigsuspend" : "hrtimer_nanosleep";
    case Kind::None: return "schedule";
    }
    switch (thing_of(e.ear.bell)) {
    case Thing::antenna:
        return nr == 202 || nr == 242 ? "inet_csk_accept" : nr == 203 ? "inet_stream_connect" : nr == 57 ? "tcp_close" : in ? "tcp_recvmsg" : "sk_stream_wait_memory";
    case Thing::keeper: return "netlink_recvmsg";
    case Thing::channel: return nr == 202 || nr == 242 ? "unix_accept" : in ? "unix_stream_read_generic" : "sock_alloc_send_pskb";
    case Thing::channel_room: return "unix_wait_for_peer";
    case Thing::pipe: return nr == 56 ? "wait_for_partner" : in ? "pipe_read" : "pipe_write";
    case Thing::eventfd: return in ? "eventfd_read" : "eventfd_write";
    case Thing::timerfd: return "timerfd_read";
    case Thing::inotify: return "inotify_read";
    case Thing::epoll: return "ep_poll";
    case Thing::signals: return "signalfd_dequeue";
    case Thing::master: case Thing::slave: return in ? "n_tty_read" : "n_tty_write";
    case Thing::lock: return nr == 32 ? "locks_lock_inode_wait" : "fcntl_setlk";
    case Thing::keys: return "evdev_read";
    case Thing::link: return nr == 188 ? "do_msgrcv" : nr == 189 ? "do_msgsnd" : "do_semtimedop";
    case Thing::disk: return in ? "jbd2_log_wait_commit" : "balance_dirty_pages";
    default: return "schedule";
    }
}
int64_t tell_wchan(Report &r, const Asked &a) {
    const char *name = "0";
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Esper *e = bank_task_locked(a);
    if (e != nullptr && e->state == EsperState::waiting && church_may_look(bank_reader(), e, false)) name = sleeps_in(*e);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (e == nullptr) return -3;
    r.put(name);
    return 0;
}

// Its children, those that this one thread has started.
int64_t tell_children(Report &r, const Asked &a) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Esper *const e = bank_task_locked(a);
    for (const Group *c = e != nullptr ? e->children.first : nullptr; c != nullptr; c = c->sibling.after)
        if (const uint32_t number = bank_seen(c->number); number != 0) r.say("%u ", number);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return e != nullptr ? 0 : -3;
}

// How much would be gained by ending it (hound_points_locked()), as Linux puts it: from 0, never, by way of 666, very
// little, to 1333, all there is.
int64_t tell_oom_score(Report &r, const Asked &a) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Esper *const e = bank_task_locked(a);
    const int64_t points = e != nullptr ? hound_points_locked(*e->group) : 0;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (e == nullptr) return -3;
    const auto all = static_cast<int64_t>(tree_diagram_total_pages());
    const int64_t score = points == kHoundNever ? 0 : (1000 + points * 1000 / all) * 2 / 3;
    r.say("%ld\n", score < 0 ? 0 : score);
    return 0;
}
int64_t tell_oom_adj(Report &r, const Asked &a) {
    Facts f;
    if (const int64_t no = facts_of(a, f); no != 0) return no;
    // (oom_adj, the older name for it, goes from -17 to 15.)
    r.say("%d\n", (a.arg & kOlder) == 0 ? f.oom : f.oom == 1000 ? 15 : f.oom * 17 / 1000);
    return 0;
}
int64_t told_oom_adj(const Asked &a, const char *text, uint32_t n) {
    int64_t v = 0;
    const bool older = (a.arg & kOlder) != 0;
    if (!bank_number(text, n, &v) || v < (older ? -17 : -1000) || v > (older ? 15 : 1000)) return -22;
    if (older) v = v == 15 ? 1000 : v * 1000 / 17;
    int64_t no = -3;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (const Esper *e = bank_task_locked(a), *me = bank_reader(); e != nullptr && me != nullptr) {
        Group &g = *e->group;
        no = v < g.oom_adj && (me->cap_eff >> kCapSysResource & 1u) == 0 ? -13 : 0;
        if (no == 0) g.oom_adj = static_cast<int16_t>(v);
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return no;
}

int64_t tell_personality(Report &r, const Asked &a) {
    Facts f;
    const int64_t no = facts_of(a, f);
    if (no == 0 && f.open) r.say("%08x\n", f.persona);
    return no;
}

// ---- its namespaces ------------------------------------------------------------

struct Spaces {
    int user = 0, time = 0, mount = 0;
    int64_t shift = 0; // of the clocks there, in seconds
};
int64_t spaces_of(const Asked &a, Spaces &s) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Esper *e = bank_task_locked(a);
    if (e != nullptr) {
        s.user = e->user_ns;
        s.time = e->time_ns;
        s.shift = e->time_shift;
        s.mount = e->mount_ns;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return e != nullptr ? 0 : -3;
}

int64_t tell_id_map(Report &r, const Asked &a) {
    Spaces s;
    if (const int64_t no = spaces_of(a, s); no != 0) return no;
    uint32_t first = 0, host = 0, count = ~0u;
    if (s.user == 0) r.say("%10u %10u %10u\n", first, host, count);
    for (uint32_t i = 0; linux_id_map(bank_reader(), s.user, (a.arg & kOfGroups) != 0, i, &first, &host, &count); ++i)
        r.say("%10u %10u %10u\n", first, host, count);
    return 0;
}
int64_t told_id_map(const Asked &a, const char *text, uint32_t n) {
    Spaces s;
    if (const int64_t no = spaces_of(a, s); no != 0) return no;
    return linux_set_id_map(bank_reader(), s.user, (a.arg & kOfGroups) != 0, text, n);
}
int64_t tell_setgroups(Report &r, const Asked &a) {
    Spaces s;
    const int64_t no = spaces_of(a, s);
    if (no == 0) r.say("%s\n", linux_setgroups_allowed(s.user) ? "allow" : "deny");
    return no;
}
int64_t told_setgroups(const Asked &a, const char *text, uint32_t n) {
    Spaces s;
    if (const int64_t no = spaces_of(a, s); no != 0) return no;
    while (n > 0 && (text[n - 1] == '\n' || text[n - 1] == ' ' || text[n - 1] == '\t' || text[n - 1] == 0)) --n;
    const bool allow = n == 5;
    const char *word = allow ? "allow" : "deny";
    if (n != 4 && n != 5) return -22;
    for (uint32_t i = 0; i < n; ++i) if (text[i] != word[i]) return -22;
    return linux_set_may_setgroups(bank_reader(), s.user, allow);
}
int64_t tell_timens(Report &r, const Asked &a) {
    Spaces s;
    if (const int64_t no = spaces_of(a, s); no != 0) return no;
    const long seconds = s.shift;
    r.say("%-10s %10ld %9d\n%-10s %10ld %9d\n", "monotonic", seconds, 0, "boottime", seconds, 0);
    return 0;
}
int64_t told_timens(const Asked &a, const char *text, uint32_t n) {
    Spaces s;
    if (const int64_t no = spaces_of(a, s); no != 0) return no;
    return linux_set_time_offset(bank_reader(), s.time, text, n);
}

int64_t tell_mounts(Report &r, const Asked &a) {
    // (As that process sees them, from its root on.)
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Esper *e = bank_task_locked(a);
    const int ns = e != nullptr ? e->mount_ns : 0;
    FsState *const fs = esper_fs_get_locked(e);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (e == nullptr) return -3;
    if (fs == nullptr) return -22; // it has ended
    Place root;
    {
        LateranSection section;
        root = fs->root;
    }
    mounts_text(r, ns, root, (a.arg & kInFull) != 0);
    esper_fs_put(fs);
    return 0;
}

} // namespace

// /proc/<pid>/fdinfo/<n>
int64_t bank_fdinfo(Report &r, const Asked &a, uint32_t n) {
    Behind behind;
    const Esper *me = bank_reader();
    ProcLink link;
    link.what = ProcLink::fd;
    link.pid = a.tid != 0 ? a.tid : a.pid;
    link.n = n;
    if (const int64_t no = behind.find(const_cast<Esper *>(me), link); no != 0) return no;
    const Genten &f = behind.f();
    bool shut = false; // (that is the number's, not the file's)
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (const Esper *e = bank_task_locked(a); e != nullptr) (void)MokurokuLook(e->files).at(n, &shut);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    r.say("pos:\t%lu\nflags:\t0%o\nmnt_id:\t%u\n", f.kind == FdKind::file ? f.tell() : 0,
          f.flags | (shut ? kOpenCloexec : 0u) | (f.is_dir ? 040000u : 0u), mount_of(f.place.mount).id);
    if (f.kind == FdKind::eventfd) {
        if (EventFd e; eventfd_look(f.sock_idx, &e))
            r.say("eventfd-count: %16lx\neventfd-id: %d\neventfd-semaphore: %d\n", e.counter, f.sock_idx, e.semaphore ? 1 : 0);
    } else if (f.kind == FdKind::signalfd) {
        if (uint64_t mask = 0; signalfd_get_mask(f.sock_idx, &mask)) r.say("sigmask:\t%016lx\n", mask);
    } else if (f.kind == FdKind::timerfd) {
        TimerFdSpec left;
        if (TimerFd t; timerfd_get_value(f.sock_idx, left, &t))
            r.say("clockid: %d\nticks: %lu\nsettime flags: 0%o\nit_value: (%lu, %lu)\nit_interval: (%lu, %lu)\n", t.clock, t.pending, t.wall ? 1 : 0,
                  left.value / 1000000000, left.value % 1000000000, left.interval / 1000000000, left.interval % 1000000000);
    } else if (f.kind == FdKind::epoll) {
        WireSeen some[16];
        for (uint32_t at = 0, n = 16; n == 16; at += n) {
            n = frenda_tell(f.sock_idx, at, some, 16);
            for (uint32_t i = 0; i < n; ++i) r.say("tfd: %8d events: %8x data: %16lx\n", some[i].fd, some[i].events, some[i].data);
        }
    } else if (f.kind == FdKind::inotify) {
        for (KazakiriSeen w; kazakiri_next(f.sock_idx, &w);) {
            LateranEntry st = {};
            const LateranHandle h = {static_cast<uint8_t>(w.key >> 32), static_cast<uint32_t>(w.key)};
            const bool known = (w.key >> 40) == 0 && lateran_handle_stat(h, &st);
            r.say("inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:0 \n", w.wd, known ? st.ino : w.key & 0xffffffffu, known ? dev_major(st.dev) << 20 | dev_minor(st.dev) : 0, w.mask);
        }
    } else if (f.kind == FdKind::unix_sock) {
        if (ChannelSeen s; inc_look(f.sock_idx, -1, &s)) r.say("scm_fds: %u\n", s.fds);
    } else if (f.kind == FdKind::pty_master) {
        r.say("tty-index:\t%d\n", f.sock_idx);
    } else if (const LateranHandle on = linux_lock_on(f); on.fs != 0) {
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        const Esper *e = bank_task_locked(a);
        const uint32_t tgid = e != nullptr ? e->tgid : 0;
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        collar_text(r, me, "lock:\t", on, f.identity, tgid);
    }
    return 0;
}

namespace {

constexpr uint32_t kFileLink = kModeLink | 0777u;

const BankFile kFiles[] = {
    {"auxv", 0400, 0, tell_auxv},
    {"cgroup", 0444, 0, tell_cgroup},
    {"children", 0444, kOfThread, tell_children},
    {"cmdline", 0444, 0, tell_cmdline},
    {"comm", 0644, 0, tell_comm, told_comm},
    {"cwd", kFileLink},
    {"environ", 0400, 0, tell_environ},
    {"exe", kFileLink},
    {"fd", kModeDir | 0500},
    {"fdinfo", kModeDir | 0500},
    {"gid_map", 0644, kOfGroups, tell_id_map, told_id_map},
    {"io", 0400, 0, tell_io},
    {"limits", 0444, 0, tell_limits},
    {"maps", 0444, 0, tell_maps},
    {"mem", 0600},
    {"mountinfo", 0444, kInFull, tell_mounts},
    {"mounts", 0444, 0, tell_mounts},
    {"net/arp", 0444, kNetArp, bank_net},
    {"net/dev", 0444, kNetDev, bank_net},
    {"net/icmp", 0444, kNetPing, bank_net},
    {"net/icmp6", 0444, kNetPing6, bank_net},
    {"net/if_inet6", 0444, kNetAddress6, bank_net},
    {"net/ipv6_route", 0444, kNetRoute6, bank_net},
    {"net/netlink", 0444, kNetNetlink, bank_net},
    {"net/raw", 0444, kNetRaw, bank_net},
    {"net/raw6", 0444, kNetRaw6, bank_net},
    {"net/route", 0444, kNetRoute, bank_net},
    {"net/snmp", 0444, kNetSnmp, bank_net},
    {"net/sockstat", 0444, kNetSockstat, bank_net},
    {"net/sockstat6", 0444, kNetSockstat6, bank_net},
    {"net/tcp", 0444, kNetTcp, bank_net},
    {"net/tcp6", 0444, kNetTcp6, bank_net},
    {"net/udp", 0444, kNetUdp, bank_net},
    {"net/udp6", 0444, kNetUdp6, bank_net},
    {"net/unix", 0444, kNetUnix, bank_net},
    {"ns", kModeDir | 0511},
    {"ns/cgroup", kFileLink},
    {"ns/ipc", kFileLink},
    {"ns/mnt", kFileLink},
    {"ns/net", kFileLink},
    {"ns/pid", kFileLink},
    {"ns/pid_for_children", kFileLink},
    {"ns/time", kFileLink},
    {"ns/time_for_children", kFileLink},
    {"ns/user", kFileLink},
    {"ns/uts", kFileLink},
    {"oom_adj", 0644, kOlder, tell_oom_adj, told_oom_adj},
    {"oom_score", 0444, 0, tell_oom_score},
    {"oom_score_adj", 0644, 0, tell_oom_adj, told_oom_adj},
    {"personality", 0400, 0, tell_personality},
    {"root", kFileLink},
    {"setgroups", 0644, 0, tell_setgroups, told_setgroups},
    {"smaps", 0444, 0, tell_smaps},
    {"smaps_rollup", 0444, 0, tell_smaps_rollup},
    {"stat", 0444, 0, tell_stat},
    {"statm", 0444, 0, tell_statm},
    {"status", 0444, 0, tell_status},
    {"task", kModeDir | 0555, kOfProcess},
    {"timens_offsets", 0644, kOfProcess, tell_timens, told_timens},
    {"uid_map", 0644, 0, tell_id_map, told_id_map},
    {"wchan", 0444, 0, tell_wchan},
};

} // namespace

// /proc/<pid>/mem, from the address `at` on, to `buf` or from `text`; whatever the process may do with it itself: that is ptrace(PTRACE_PEEKDATA)
// without its words, and the process need not lie there. How far it goes. (Linux mem_rw().)
int64_t bank_memory(const Asked &a, uint64_t at, char *buf, const char *text, uint64_t n) {
    const Esper *const me = bank_reader();
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    Esper *const t = bank_task_locked(a);
    // (It has ended since, or is somebody else's now: there is nothing in it.)
    const bool there = t != nullptr && t->mm != nullptr && esper_task_alive(*t) && (me == nullptr || church_may_look(me, t, /*attach=*/false));
    if (there) esper_look_locked(*t);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (!there) return 0;
    char piece[1024];
    uint64_t done = 0;
    while (done < n) {
        uint64_t some = kPage - (at + done) % kPage;
        if (some > sizeof piece) some = sizeof piece;
        if (some > n - done) some = n - done;
        if (text != nullptr) {
            __builtin_memcpy(piece, text + done, some);
            if (!pr2_write_user(t, at + done, piece, some)) break;
        } else {
            if (!pr2_read_user(t, at + done, piece, some)) break;
            __builtin_memcpy(buf + done, piece, some);
        }
        done += some;
    }
    esper_look_away();
    return done != 0 || n == 0 ? static_cast<int64_t>(done) : -5; // -EIO
}

void bank_memory_of(const PersonalReality *mm, uint64_t (&kb)[5]) {
    const Layout l = layout_of(mm, true);
    kb[0] = l.size / 1024;
    kb[1] = 4 * l.seen.anonymous;
    kb[2] = 4 * l.seen.of_files;
    kb[3] = 4 * l.seen.of_memory;
    kb[4] = 4 * l.seen.tables;
}

const BankList kBankTask = {kFiles, sizeof(kFiles) / sizeof(kFiles[0])};

} // namespace index
