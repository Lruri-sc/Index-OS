// [Bank] 書庫, the part about the machine: what is in /proc itself, /proc/sys and /sys.
//
// Linux has many more of these files. Those that are missing would have to say something the
// kernel does not know, or something that is not so: programs cope with a file that is not
// there. (/proc/cgroups and /proc/net/if_inet6 are of that kind: the JVM would count on
// controllers and on IPv6 sockets that are not there.)

#include "drivers/aleister.hpp"
#include "drivers/underline.hpp"
#include "index/exterior.hpp"
#include "index/aiwass.hpp"
#include "index/antenna.hpp"
#include "index/bank.hpp"
#include "index/book_of_the_law.hpp"
#include "index/collar.hpp"
#include "index/dark_matter.hpp"
#include "index/event_queue.hpp"
#include "index/frenda.hpp"
#include "index/hound_dog.hpp"
#include "index/imaginary_number_channel.hpp"
#include "index/kazakiri.hpp"
#include "index/ext2.hpp"
#include "index/imaginary_number_district.hpp"
#include "index/jikanwari.hpp"
#include "index/ledger.hpp"
#include "index/last_order.hpp"
#include "index/linux_abi.hpp"
#include "index/misaka_network.hpp"
#include "index/perfect_memory.hpp"
#include "index/personal_reality_v2.hpp"
#include "index/shahon.hpp"
#include "index/sister_relay.hpp"
#include "index/tree_diagram.hpp"
#include "index/usermode.hpp"

namespace index {

uint32_t bank_cpus() {
    const uint32_t n = misaka_network_online_cpus();
    return n == 0 ? 1 : n < kMaxCpus ? n : kMaxCpus;
}

namespace {

// ---- the machine ---------------------------------------------------------------

int64_t tell_cpuinfo(Report &r, const Asked &) {
    static const char *const kNames[] = {"fp", "asimd", "evtstrm", "aes", "pmull", "sha1", "sha2", "crc32", "atomics", "fphp", "asimdhp"};
    uint64_t midr = 0;
    asm volatile("mrs %0, midr_el1" : "=r"(midr)); // (they are all of one kind)
    const uint64_t can = linux_hwcap(), f = scan_frequency();
    for (uint32_t cpu = 0; cpu < bank_cpus(); ++cpu) {
        r.say("processor\t: %u\nBogoMIPS\t: %lu.%02lu\nFeatures\t:", cpu, f / 500000, f / 5000 % 100);
        for (uint32_t i = 0; i < sizeof(kNames) / sizeof(kNames[0]); ++i) if ((can >> i & 1u) != 0) r.say(" %s", kNames[i]);
        r.say("\nCPU implementer\t: 0x%02x\nCPU architecture: 8\nCPU variant\t: 0x%x\nCPU part\t: 0x%03x\nCPU revision\t: %u\n\n", static_cast<uint32_t>(midr >> 24 & 0xffu),
              static_cast<uint32_t>(midr >> 20 & 0xfu), static_cast<uint32_t>(midr >> 4 & 0xfffu), static_cast<uint32_t>(midr & 0xfu));
    }
    return 0;
}

int64_t tell_interrupts(Report &r, const Asked &) {
    const uint32_t cpus = bank_cpus();
    r.say("%*s", 11, "");
    for (uint32_t cpu = 0; cpu < cpus; ++cpu) r.say("CPU%-8u", cpu);
    r.put('\n');
    for (uint32_t i = 16; i < drivers::kMaxHandlers; ++i) {
        const char *name = drivers::aleister_name(i);
        if (name == nullptr) continue;
        r.say("%3u: ", i);
        for (uint32_t cpu = 0; cpu < cpus; ++cpu) r.say("%10u ", drivers::aleister_irq_count(cpu, i));
        r.say(" %8s %3u %-8s  %s", drivers::aleister_chip(), i, "Level", name);
        for (uint32_t n = 1; (name = drivers::aleister_name(i, n)) != nullptr; ++n) r.say(", %s", name);
        r.put('\n');
    }
    r.put("IPI0:");
    for (uint32_t cpu = 0; cpu < cpus; ++cpu) r.say("%10u ", drivers::aleister_irq_count(cpu, 0));
    r.put("      Rescheduling interrupts\n");
    return 0;
}

int64_t tell_stat(Report &r, const Asked &) {
    const uint32_t cpus = bank_cpus();
    CpuTime all, each[kMaxCpus];
    for (uint32_t cpu = 0; cpu < cpus; ++cpu) {
        each[cpu] = scan_cpu(cpu);
        all.user += each[cpu].user;
        all.nice += each[cpu].nice;
        all.system += each[cpu].system;
        all.idle += each[cpu].idle;
        all.switches += each[cpu].switches;
    }
    const auto times = [&](const CpuTime &t) { r.say(" %lu %lu %lu %lu 0 0 0 0 0 0\n", scan_ticks(t.user), scan_ticks(t.nice), scan_ticks(t.system), scan_ticks(t.idle)); };
    r.put("cpu ");
    times(all);
    for (uint32_t cpu = 0; cpu < cpus; ++cpu) {
        r.say("cpu%u", cpu);
        times(each[cpu]);
    }
    uint64_t sum = 0, of[drivers::kMaxHandlers] = {};
    for (uint32_t i = 0; i < drivers::kMaxHandlers; ++i) {
        for (uint32_t cpu = 0; cpu < cpus; ++cpu) of[i] += drivers::aleister_irq_count(cpu, i);
        sum += of[i];
    }
    r.say("intr %lu", sum);
    for (const uint64_t n : of) r.say(" %lu", n);
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const uint32_t running = esper_able_locked();
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    const uint64_t up = linux_timerfd_now_ns(false), now = linux_timerfd_now_ns(true); // (in this order: see the division)
    r.say("\nctxt %lu\nbtime %lu\nprocesses %lu\nprocs_running %u\nprocs_blocked 0\n", all.switches, now > up ? (now - up) / 1000000000u : 0, esper_births(), running);
    return 0;
}

int64_t tell_uptime(Report &r, const Asked &) {
    const Esper *me = bank_reader();
    uint64_t idle = 0;
    for (uint32_t cpu = 0; cpu < bank_cpus(); ++cpu) idle += scan_cpu(cpu).idle;
    idle = scan_ticks(idle);
    // (The clock the programs have: CLOCK_BOOTTIME.)
    const uint64_t up = linux_timerfd_now_ns(false) / 10000000 + 100 * static_cast<uint64_t>(me != nullptr ? me->time_shift : 0);
    r.say("%lu.%02lu %lu.%02lu\n", up / 100, up % 100, idle / 100, idle % 100);
    return 0;
}

int64_t tell_loadavg(Report &r, const Asked &) {
    uint64_t load[3];
    scan_load(load);
    for (uint64_t v : load) {
        v += 2048 / 200; // (rounded as Linux rounds it)
        r.say("%lu.%02lu ", v >> 11, (v & 2047) * 100 >> 11);
    }
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const uint32_t running = esper_able_locked(), last = bank_space().last;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    r.say("%u/%u %u\n", running, esper_count(), last);
    return 0;
}

int64_t tell_meminfo(Report &r, const Asked &) {
    const uint64_t all = tree_diagram_total_pages(), used = tree_diagram_used_pages();
    uint64_t files = 0, memory = 0;
    shahon_pages(&files, &memory);
    // (What has been read from the disk goes when somebody asks for the memory, and so do the pages of files that are
    // mapped, but for some that they keep. A page of a tmpfs stays until the file goes.)
    const uint64_t left = all > used ? all - used : 0;
    const FoliosState l = folios_state();
    const struct { const char *name; uint64_t pages; } lines[] = {{"MemTotal:", all}, {"MemFree:", left}, {"MemAvailable:", folios_memory_left() + (files > shahon_keeps() ? files - shahon_keeps() : 0)}, {"Buffers:", l.pages}, {"Cached:", files + memory},
        {"SwapCached:", 0}, {"SwapTotal:", 0}, {"SwapFree:", 0}, {"Dirty:", (l.wet + 4095) / 4096}, {"Writeback:", (l.on_way + 4095) / 4096}, {"Shmem:", memory}};
    for (const auto &line : lines) r.say("%-16s%8lu kB\n", line.name, 4 * line.pages);
    return 0;
}

int64_t tell_vmstat(Report &r, const Asked &) {
    const uint64_t all = tree_diagram_total_pages(), used = tree_diagram_used_pages();
    uint64_t files = 0, memory = 0;
    shahon_pages(&files, &memory);
    CpuTime sum;
    for (uint32_t cpu = 0; cpu < bank_cpus(); ++cpu) {
        const CpuTime t = scan_cpu(cpu);
        sum.placed += t.placed;
        sum.major += t.major;
    }
    const FoliosState l = folios_state();
    const HoundState hound = hound_state();
    const ShahonSpared spared = shahon_spared();
    r.say("nr_free_pages %lu\nnr_file_pages %lu\nnr_dirty %lu\nnr_writeback %lu\nnr_shmem %lu\npgpgin %lu\npgpgout %lu\npswpin 0\npswpout 0\npgfault %lu\npgmajfault %lu\n", all > used ? all - used : 0,
          l.pages + files + memory, (l.wet + 4095) / 4096, (l.on_way + 4095) / 4096, memory, scan_disk_use(false).sectors / 2, scan_disk_use(true).sectors / 2, sum.placed, sum.major);
    r.say("allocstall_normal %lu\npgscan_direct %lu\npgsteal_direct %lu\noom_kill %lu\n", hound.stalls, spared.looked, spared.given, hound.killed);
    return 0;
}

// (The file system on it begins with the disk itself. The one partition is all of the disk.)
int64_t tell_partitions(Report &r, const Asked &) {
    const uint64_t kb = drivers::underline_status().capacity_sectors / 2;
    r.put("major minor  #blocks  name\n\n");
    if (kb != 0) r.say("%4d  %7d %10lu %s\n%4d  %7d %10lu %s\n", 254, 0, kb, "vda", 254, 1, kb, "vda1");
    return 0;
}
int64_t tell_diskstats(Report &r, const Asked &) {
    if (drivers::underline_status().capacity_sectors == 0) return 0;
    const DiskUse in = scan_disk_use(false), out = scan_disk_use(true);
    const uint64_t ms[2] = {scan_ns(in.cycles) / 1000000, scan_ns(out.cycles) / 1000000};
    for (int i = 0; i < 2; ++i)
        r.say("%4d %7d %s %lu 0 %lu %lu %lu 0 %lu %lu 0 %lu %lu 0 0 0 0\n", 254, i, i == 0 ? "vda" : "vda1", in.requests, in.sectors, ms[0], out.requests, out.sectors, ms[1],
              ms[0] + ms[1], ms[0] + ms[1]);
    return 0;
}

int64_t tell_kmsg(Report &r, const Asked &) {
    char piece[256];
    for (uint32_t at = 0;;) {
        const uint32_t n = imaginary_number_district::kmsg_read(piece, sizeof(piece), at);
        r.put(piece, n);
        at += n;
        if (n < sizeof(piece)) return 0;
    }
}

int64_t tell_locks(Report &r, const Asked &) {
    collar_text(r, bank_reader(), "");
    return 0;
}

// What the kernel itself holds, for whoever looks for something that is never given back:
// after the same work done once more every line has to be what it was.
int64_t tell_resources(Report &r, const Asked &) {
    const DarkMatterStats h = dark_matter_stats();
    r.say("heap_used_bytes: %lu\nheap_free_bytes: %lu\nheap_allocs: %lu\nheap_frees: %lu\nheap_inflight: %lu\n", static_cast<uint64_t>(h.used), static_cast<uint64_t>(h.free_bytes),
          static_cast<uint64_t>(h.allocations), static_cast<uint64_t>(h.frees), static_cast<uint64_t>(h.allocations - h.frees));
    // (What has been read from the disk is no loss.)
    const FoliosState l = folios_state();
    r.say("pages_used: %lu\npages_total: %lu\nfolios: %lu\n", tree_diagram_used_pages() - l.pages, tree_diagram_total_pages(), l.pages);
    uint32_t n[5] = {};
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    for (const Esper *e = esper_next_locked(0); e != nullptr; e = esper_next_locked(e->slot + 1)) ++n[static_cast<uint32_t>(e->state)];
    const uint32_t numbers = number_root().count;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    r.say("esper_making: %u\nesper_ready: %u\nesper_running: %u\nesper_waiting: %u\nesper_dead: %u\nesper_live: %u\nnumbers: %u\n", n[0], n[1], n[2], n[3], n[4], n[1] + n[2] + n[3], numbers);
    uint32_t open = 0, odd = 0;
    genten_counts(&open, &odd);
    r.say("as_refs_active: %lu\nmapped_objects: %u\nopen_files: %u\nopen_file_oddities: %u\n", static_cast<uint64_t>(as_ref_active_count()), shahon_live(), open, odd);
    r.say("pipes: %u\npipe_pages: %lu\nstream_pages: %lu\n", aiwass_live(), g_pipe_fund.pages, g_net_fund.pages);
    r.say("terminals: %u\ntimers: %u\nfile_locks: %u\nsysv_objects: %u\naccounts: %u\n", sr_count(), jikanwari_live(), collar_live(), exterior_live(), ledger_accounts());
    return 0;
}

// ---- /proc/sys -----------------------------------------------------------------

int64_t tell_number(Report &r, const Asked &a) {
    r.say("%lu\n", a.arg);
    return 0;
}

int reader_uts() {
    const Esper *me = bank_reader();
    return me != nullptr ? me->uts_ns : 0;
}
int64_t tell_uts(Report &r, const Asked &a) {
    r.say("%s\n", linux_uts_name(reader_uts(), a.arg != 0));
    return 0;
}
int64_t told_uts(const Asked &a, const char *text, uint32_t n) {
    const Esper *me = bank_reader();
    if (me != nullptr && (me->cap_eff >> 21 /*CAP_SYS_ADMIN*/ & 1u) == 0) return -1;
    uint32_t len = 0;
    while (len < n && len < 64 && text[len] != 0 && text[len] != '\n') ++len;
    linux_uts_rename(reader_uts(), a.arg != 0, text, len);
    return 0;
}

int64_t tell_most_maps(Report &r, const Asked &) {
    r.say("%u\n", pr2_most_maps());
    return 0;
}
// A setting that somebody writes: a whole number, of at most `most`.
bool setting(const char *text, uint32_t n, uint32_t most, uint32_t *v) {
    uint64_t value = 0;
    uint32_t i = 0;
    while (i < n && (text[i] == ' ' || text[i] == '\t' || text[i] == '\n')) ++i;
    const uint32_t first = i;
    for (; i < n && text[i] >= '0' && text[i] <= '9' && value <= most; ++i) value = value * 10 + static_cast<uint32_t>(text[i] - '0');
    if (i == first || value > most || (i < n && text[i] != ' ' && text[i] != '\t' && text[i] != '\n' && text[i] != 0)) return false;
    *v = static_cast<uint32_t>(value);
    return true;
}
// (Whoever has more by now keeps them.)
int64_t told_most_maps(const Asked &, const char *text, uint32_t n) {
    uint32_t v = 0;
    if (!setting(text, n, 0x7fffffffu, &v)) return -22;
    (void)pr2_most_maps(&v);
    return 0;
}
int64_t tell_keeps(Report &r, const Asked &) {
    r.say("%lu\n", 4 * shahon_keeps());
    return 0;
}
int64_t tell_the_caller(Report &r, const Asked &) {
    r.say("%d\n", hound_takes_the_caller(nullptr) ? 1 : 0);
    return 0;
}
int64_t told_the_caller(const Asked &, const char *text, uint32_t n) {
    uint32_t v = 0;
    if (!setting(text, n, 0x7fffffffu, &v)) return -22;
    const bool set = v != 0;
    (void)hound_takes_the_caller(&set);
    return 0;
}
// drop_caches: 1 is what has been read of files, 2 what is known of names and inodes, 3 both. Here it is all the same.
int64_t tell_nothing(Report &, const Asked &) { return 0; }
int64_t told_drop(const Asked &, const char *text, uint32_t n) {
    uint32_t v = 0;
    if (!setting(text, n, 7, &v) || v == 0) return -22;
    folios_forget();
    return 0;
}
int64_t tell_most_tasks(Report &r, const Asked &) {
    r.say("%u\n", esper_most());
    return 0;
}
int64_t told_most_tasks(const Asked &, const char *text, uint32_t n) {
    uint32_t v = 0;
    return setting(text, n, 0x7fffffffu, &v) && esper_set_most(v) ? 0 : -22;
}
int64_t tell_number_max(Report &r, const Asked &) {
    r.say("%u\n", number_max());
    return 0;
}
int64_t told_number_max(const Asked &, const char *text, uint32_t n) {
    uint32_t v = 0;
    return setting(text, n, 0x7fffffffu, &v) && number_set_max(v) ? 0 : -22;
}

// Whose turn it is [MeasureHeart]: SCHED_RR's round, and so many microseconds of each period for those who are urgent (-1: all).
int64_t tell_turns(Report &r, const Asked &a) {
    const TurnRules rules = esper_turn_rules();
    if (a.arg == 2 && rules.most == ~0ull) r.put("-1\n");
    else r.say("%lu\n", a.arg == 0 ? rules.round / 1000 : a.arg == 1 ? rules.period : rules.most);
    return 0;
}
int64_t told_turns(const Asked &a, const char *text, uint32_t n) {
    static constexpr uint64_t TurnRules::*kWhich[] = {&TurnRules::round, &TurnRules::period, &TurnRules::most};
    uint32_t v = 0;
    const bool less = a.arg != 1 && n >= 2 && text[0] == '-' && text[1] == '1' && (n == 2 || text[2] == '\n' || text[2] == 0);
    if (!less && !setting(text, n, 0x7fffffffu, &v)) return -22;
    const uint64_t us = a.arg != 0 ? (less ? ~0ull : v) : less || v == 0 ? 100000 : uint64_t{v} * 1000; // (a round that is none: as it was at first)
    return esper_set_turn_rule(kWhich[a.arg], us) ? 0 : -22;
}

int64_t tell_randomizes(Report &r, const Asked &) {
    r.say("%u\n", __atomic_load_n(&g_randomizes, __ATOMIC_RELAXED));
    return 0;
}
int64_t told_randomizes(const Asked &, const char *text, uint32_t n) {
    uint32_t v = 0;
    if (!setting(text, n, 2, &v)) return -22;
    __atomic_store_n(&g_randomizes, v, __ATOMIC_RELAXED);
    return 0;
}

int64_t tell_uuid(Report &r, const Asked &a) {
    static uint8_t boot[16];
    static bool made = false;
    static AntiSkill lock{};
    uint8_t id[16];
    law_random(id, sizeof(id));
    id[6] = static_cast<uint8_t>((id[6] & 0x0fu) | 0x40u); // (a random one)
    id[8] = static_cast<uint8_t>((id[8] & 0x3fu) | 0x80u);
    if (a.arg != 0) { // of this run of the machine
        const uint64_t flags = anti_skill_lock_irqsave(lock);
        for (uint32_t i = 0; i < 16; ++i) made ? id[i] = boot[i] : boot[i] = id[i];
        made = true;
        anti_skill_unlock_irqrestore(lock, flags);
    }
    for (uint32_t i = 0; i < 16; ++i) r.say(i == 4 || i == 6 || i == 8 || i == 10 ? "-%02x" : "%02x", id[i]);
    r.put('\n');
    return 0;
}

int64_t tell_most_wires(Report &r, const Asked &) {
    r.say("%lu\n", frenda_most_wires());
    return 0;
}
int64_t tell_most_watches(Report &r, const Asked &) {
    r.say("%lu\n", kazakiri_most_watches());
    return 0;
}
int64_t tell_terminals(Report &r, const Asked &) {
    r.say("%u\n", sr_count());
    return 0;
}

int64_t tell_file_max(Report &r, const Asked &) {
    r.say("%u\n", genten_most());
    return 0;
}
int64_t tell_file_nr(Report &r, const Asked &) {
    uint32_t open = 0, odd = 0;
    genten_counts(&open, &odd);
    r.say("%u\t0\t%u\n", open, genten_most());
    return 0;
}

// ---- /sys ----------------------------------------------------------------------

int64_t tell_cpu_range(Report &r, const Asked &) {
    r.put('0');
    if (const uint32_t n = bank_cpus(); n > 1) r.say("-%u", n - 1);
    r.put('\n');
    return 0;
}
constexpr BankFile says(const char *name, const char *text) { return {name, 0444, 0, nullptr, nullptr, text}; }
constexpr BankFile number(const char *name, uint64_t v) { return {name, 0444, v, tell_number}; }

const BankFile kFiles[] = {
    says("proc/cmdline", "console=ttyAMA0 root=/dev/vda1 rw\n"),
    {"proc/cpuinfo", 0444, 0, tell_cpuinfo},
    says("proc/devices", "Character devices:\n  1 mem\n  5 /dev/tty\n  5 /dev/console\n  5 /dev/ptmx\n 13 input\n 29 fb\n136 pts\n\nBlock devices:\n254 virtblk\n"),
    {"proc/diskstats", 0444, 0, tell_diskstats},
    says("proc/filesystems", "nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\nnodev\tcgroup2\nnodev\tdevtmpfs\nnodev\tdevpts\n\text2\nnodev\toverlay\nnodev\t9p\n"),
    {"proc/hostname", 0444, 0, tell_uts},
    {"proc/index_resources", 0444, 0, tell_resources},
    {"proc/interrupts", 0444, 0, tell_interrupts},
    {"proc/kmsg", 0400, 0, tell_kmsg},
    {"proc/loadavg", 0444, 0, tell_loadavg},
    {"proc/locks", 0444, 0, tell_locks},
    {"proc/meminfo", 0444, 0, tell_meminfo},
    says("proc/modules", ""),
    {"proc/mounts", kModeLink | 0777u}, // (procfs_text_link())
    {"proc/net", kModeLink | 0777u},
    {"proc/partitions", 0444, 0, tell_partitions},
    {"proc/self", kModeLink | 0777u},
    {"proc/stat", 0444, 0, tell_stat},
    says("proc/swaps", "Filename\t\t\t\tType\t\tSize\tUsed\tPriority\n"),
    {"proc/thread-self", kModeLink | 0777u},
    // (ps has the names of terminals from here.)
    says("proc/tty/drivers",
         "/dev/tty             /dev/tty        5       0 system:/dev/tty\n/dev/console         /dev/console    5       1 system:console\n"
         "/dev/ptmx            /dev/ptmx       5       2 system\npty_slave            /dev/pts      136 0-1048575 pty:slave\n"),
    {"proc/uptime", 0444, 0, tell_uptime},
    // "Linux version " and the numbers are what programs look at.
    says("proc/version", "Linux version 5.0.0-Index (crowley@index) (Index C++ kernel) #1 SMP\n"),
    {"proc/vmstat", 0444, 0, tell_vmstat},

    // Settings, as they are. None can be changed, but for the names of the machine, how much an
    // address space may have mapped, how many tasks there may be and how high their numbers go: the
    // file says so before anybody has written to it.
    {"proc/sys/fs/epoll/max_user_watches", 0444, 0, tell_most_wires},
    {"proc/sys/fs/file-max", 0444, 0, tell_file_max},
    {"proc/sys/fs/file-nr", 0444, 0, tell_file_nr},
    number("proc/sys/fs/inotify/max_queued_events", kKazakiriEvents),
    number("proc/sys/fs/inotify/max_user_instances", kKazakiriOfAUser),
    {"proc/sys/fs/inotify/max_user_watches", 0444, 0, tell_most_watches},
    number("proc/sys/fs/nr_open", kFilesMost),
    number("proc/sys/fs/pipe-max-size", kPipeMostRoom),
    number("proc/sys/fs/pipe-user-pages-hard", 0),
    number("proc/sys/fs/pipe-user-pages-soft", kPipeUserPages),
    number("proc/sys/fs/protected_hardlinks", 0),
    number("proc/sys/fs/protected_symlinks", 0),
    number("proc/sys/fs/suid_dumpable", 0),
    number("proc/sys/kernel/cap_last_cap", 37),
    says("proc/sys/kernel/core_pattern", "core\n"),
    number("proc/sys/kernel/core_uses_pid", 0),
    {"proc/sys/kernel/domainname", 0644, 1, tell_uts, told_uts},
    {"proc/sys/kernel/hostname", 0644, 0, tell_uts, told_uts},
    number("proc/sys/kernel/msgmax", kMsgMax),
    number("proc/sys/kernel/msgmnb", kMsgRoom),
    number("proc/sys/kernel/msgmni", kMsgMost),
    number("proc/sys/kernel/ngroups_max", Esper::kMaxGroups),
    says("proc/sys/kernel/osrelease", "5.0.0-Index\n"),
    says("proc/sys/kernel/ostype", "Linux\n"),
    number("proc/sys/kernel/overflowgid", 65534),
    number("proc/sys/kernel/overflowuid", 65534),
    {"proc/sys/kernel/pid_max", 0644, 0, tell_number_max, told_number_max},
    number("proc/sys/kernel/pty/max", kMostRelays),
    {"proc/sys/kernel/pty/nr", 0444, 0, tell_terminals},
    number("proc/sys/kernel/pty/reserve", 1024),
    {"proc/sys/kernel/random/boot_id", 0444, 1, tell_uuid},
    number("proc/sys/kernel/random/entropy_avail", 256), // (bits; there is always enough)
    number("proc/sys/kernel/random/poolsize", 256),
    number("proc/sys/kernel/random/urandom_min_reseed_secs", 60),
    {"proc/sys/kernel/random/uuid", 0444, 0, tell_uuid},
    number("proc/sys/kernel/random/write_wakeup_threshold", 256),
    {"proc/sys/kernel/randomize_va_space", 0644, 0, tell_randomizes, told_randomizes},
    {"proc/sys/kernel/sched_rr_timeslice_ms", 0644, 0, tell_turns, told_turns},
    {"proc/sys/kernel/sched_rt_period_us", 0644, 1, tell_turns, told_turns},
    {"proc/sys/kernel/sched_rt_runtime_us", 0644, 2, tell_turns, told_turns},
    says("proc/sys/kernel/sem", "32000\t1024000000\t500\t32000\n"),
    number("proc/sys/kernel/shmall", kShmMax),
    number("proc/sys/kernel/shmmax", kShmMax),
    number("proc/sys/kernel/shmmni", kShmMost),
    number("proc/sys/kernel/tainted", 0),
    {"proc/sys/kernel/threads-max", 0644, 0, tell_most_tasks, told_most_tasks},
    says("proc/sys/kernel/version", "#1\n"),
    // (What Antenna, QueensFleet and Railgun do; none of it can be changed.)
    number("proc/sys/net/core/rmem_default", 212992),
    number("proc/sys/net/core/rmem_max", 212992),
    number("proc/sys/net/core/somaxconn", kChannelMostListen),
    number("proc/sys/net/core/wmem_default", kChannelRoom),
    number("proc/sys/net/core/wmem_max", kChannelMostRoom),
    number("proc/sys/net/ipv4/ip_default_ttl", 64),
    number("proc/sys/net/ipv4/ip_forward", 0),
    says("proc/sys/net/ipv4/ip_local_port_range", "32768\t60999\n"),
    number("proc/sys/net/ipv4/ip_unprivileged_port_start", 1024),
    says("proc/sys/net/ipv4/ping_group_range", "0\t2147483647\n"),
    says("proc/sys/net/ipv4/tcp_available_congestion_control", "reno\n"),
    says("proc/sys/net/ipv4/tcp_congestion_control", "reno\n"),
    number("proc/sys/net/ipv4/tcp_fin_timeout", 60),
    number("proc/sys/net/ipv4/tcp_keepalive_intvl", 75),
    number("proc/sys/net/ipv4/tcp_keepalive_probes", 9),
    number("proc/sys/net/ipv4/tcp_keepalive_time", 7200),
    number("proc/sys/net/ipv4/tcp_retries2", 15),
    says("proc/sys/net/ipv4/tcp_rmem", "4096\t131072\t6291456\n"),
    number("proc/sys/net/ipv4/tcp_sack", 1),
    number("proc/sys/net/ipv4/tcp_syn_retries", 6),
    number("proc/sys/net/ipv4/tcp_synack_retries", 5),
    number("proc/sys/net/ipv4/tcp_timestamps", 1),
    number("proc/sys/net/ipv4/tcp_window_scaling", 1),
    says("proc/sys/net/ipv4/tcp_wmem", "4096\t16384\t4194304\n"),
    number("proc/sys/net/ipv6/bindv6only", 0),
    number("proc/sys/net/ipv6/conf/all/disable_ipv6", 0),
    number("proc/sys/net/unix/max_dgram_qlen", kChannelQueue),
    number("proc/sys/vm/dirty_background_ratio", kPenSoon),
    number("proc/sys/vm/dirty_ratio", kPenCrowded),
    number("proc/sys/vm/dirty_writeback_centisecs", 100 * kPenSeconds),
    {"proc/sys/vm/drop_caches", 0200, 0, tell_nothing, told_drop},
    {"proc/sys/vm/max_map_count", 0644, 0, tell_most_maps, told_most_maps},
    {"proc/sys/vm/min_free_kbytes", 0444, 0, tell_keeps},
    number("proc/sys/vm/mmap_min_addr", 4096),
    {"proc/sys/vm/oom_kill_allocating_task", 0644, 0, tell_the_caller, told_the_caller},
    number("proc/sys/vm/overcommit_memory", 0),
    number("proc/sys/vm/panic_on_oom", 0),
    number("proc/sys/vm/swappiness", 0),
    {"proc/sysvipc/msg", 0444, kExteriorMsg, exterior_tell},
    {"proc/sysvipc/sem", 0444, kExteriorSem, exterior_tell},
    {"proc/sysvipc/shm", 0444, kExteriorShm, exterior_tell},

    // What programs look for in /sys: glibc and libuv how many CPUs there are, HotSpot how
    // large pages are to be had (the word in brackets counts).
    {"sys/class/net/eth0/address", 0444, kLinkCard | kLinkAddress, bank_link},
    {"sys/class/net/eth0/carrier", 0444, kLinkCard | kLinkCarrier, bank_link},
    {"sys/class/net/eth0/flags", 0444, kLinkCard | kLinkFlags, bank_link},
    {"sys/class/net/eth0/ifindex", 0444, kLinkCard | kLinkIndex, bank_link},
    {"sys/class/net/eth0/mtu", 0444, kLinkCard | kLinkMtu, bank_link},
    {"sys/class/net/eth0/operstate", 0444, kLinkCard | kLinkState, bank_link},
    {"sys/class/net/eth0/statistics/rx_bytes", 0444, kLinkCard | kLinkBytesIn, bank_link},
    {"sys/class/net/eth0/statistics/rx_dropped", 0444, kLinkCard | kLinkDroppedIn, bank_link},
    {"sys/class/net/eth0/statistics/rx_packets", 0444, kLinkCard | kLinkPacketsIn, bank_link},
    {"sys/class/net/eth0/statistics/tx_bytes", 0444, kLinkCard | kLinkBytesOut, bank_link},
    {"sys/class/net/eth0/statistics/tx_dropped", 0444, kLinkCard | kLinkDroppedOut, bank_link},
    {"sys/class/net/eth0/statistics/tx_packets", 0444, kLinkCard | kLinkPacketsOut, bank_link},
    {"sys/class/net/eth0/type", 0444, kLinkCard | kLinkType, bank_link},
    {"sys/class/net/lo/address", 0444, kLinkAddress, bank_link},
    {"sys/class/net/lo/carrier", 0444, kLinkCarrier, bank_link},
    {"sys/class/net/lo/flags", 0444, kLinkFlags, bank_link},
    {"sys/class/net/lo/ifindex", 0444, kLinkIndex, bank_link},
    {"sys/class/net/lo/mtu", 0444, kLinkMtu, bank_link},
    {"sys/class/net/lo/operstate", 0444, kLinkState, bank_link},
    {"sys/class/net/lo/statistics/rx_bytes", 0444, kLinkBytesIn, bank_link},
    {"sys/class/net/lo/statistics/rx_dropped", 0444, kLinkDroppedIn, bank_link},
    {"sys/class/net/lo/statistics/rx_packets", 0444, kLinkPacketsIn, bank_link},
    {"sys/class/net/lo/statistics/tx_bytes", 0444, kLinkBytesOut, bank_link},
    {"sys/class/net/lo/statistics/tx_dropped", 0444, kLinkDroppedOut, bank_link},
    {"sys/class/net/lo/statistics/tx_packets", 0444, kLinkPacketsOut, bank_link},
    {"sys/class/net/lo/type", 0444, kLinkType, bank_link},
    {"sys/devices/system/cpu/online", 0444, 0, tell_cpu_range},
    {"sys/devices/system/cpu/possible", 0444, 0, tell_cpu_range},
    {"sys/devices/system/cpu/present", 0444, 0, tell_cpu_range},
    {"sys/fs/cgroup", kModeDir | 0555u}, // (a tmpfs lies on it)
    says("sys/kernel/mm/transparent_hugepage/enabled", "always madvise [never]\n"),
};

} // namespace

const BankList kBankSystem = {kFiles, sizeof(kFiles) / sizeof(kFiles[0])};

} // namespace index
