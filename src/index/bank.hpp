#pragma once

#include <stdint.h>

#include "index/esper.hpp"
#include "index/report.hpp"
#include "index/walking_church.hpp" // kCapsKnown, NsKind

namespace index {

// Between the parts of [Bank] (procfs.hpp): procfs.cpp knows the paths, procfs_task.cpp the
// processes, procfs_net.cpp the network, procfs_system.cpp the rest.

constexpr uint32_t kModeDir = 0040000u, kModeLink = 0120000u, kModeFile = 0100000u, kModeType = 0170000u;

// What a path asks for.
struct Asked {
    uint32_t pid = 0;      // the process, as the reader counts them; 0: it is of nobody's
    uint32_t tid = 0;      // this one of its threads alone (/proc/<pid>/task/<tid>)
    const char *rest = ""; // what is behind that, or behind the first "/"
    uint64_t arg = 0;      // (BankFile::arg)
};

// A file: what it says, and what becomes of that which is written to it. Both give 0 or an
// errno. A directory is there because something is in it, or has an entry of its own.
struct BankFile {
    const char *name;
    uint32_t mode;     // no type: a regular file
    uint64_t arg = 0;
    int64_t (*tell)(Report &r, const Asked &a) = nullptr;
    int64_t (*told)(const Asked &a, const char *text, uint32_t n) = nullptr;
    const char *says = nullptr; // it says the same for ever
};
struct BankList {
    const BankFile *files;
    uint32_t count;
};
// Of a process (behind /proc/<pid>/), and of the system (behind the first "/").
extern const BankList kBankTask, kBankSystem;
// BankFile::arg of a process's files:
constexpr uint64_t kOfProcess = 1; // not in the directory of a thread,
constexpr uint64_t kOfThread = 2;  // or only there
constexpr uint64_t kOlder = 4;     // the way an older name for it has it
constexpr uint64_t kOfGroups = 4;  // of gids, not of uids
constexpr uint64_t kInFull = 4;    // mountinfo, not mounts

uint32_t bank_cpus(); // how many CPUs run

// The task running here, which reads; nullptr: the kernel does.
const Esper *bank_reader();
// The numbers that one knows are those of its pid namespace. (The kernel: the machine's.)
const NumberSpace &bank_space();
inline uint32_t bank_seen(const Number *n) { return number_in(n, bank_space()); } // 0: it does not know that one
// How many threads /proc says that it has: a leader that has ended counts for as long as the process is there.
inline uint32_t bank_threads_locked(const Group &g) { return g.living + (esper_task_alive(*g.leader) ? 0 : 1); }
// Whom it is about. g_esper_lock is held.
Esper *bank_task_locked(const Asked &a);

// The files of net/, for the network namespace of `a.pid`. a.arg: which one.
int64_t bank_net(Report &r, const Asked &a);
// (By eights: the bits below belong to kOfProcess and its kind.)
enum BankNet : uint64_t {
    kNetDev = 8, kNetRoute = 16, kNetArp = 24, kNetTcp = 32, kNetTcp6 = 40, kNetUdp = 48, kNetUdp6 = 56, kNetUnix = 64, kNetNetlink = 72,
    kNetSockstat = 80, kNetSockstat6 = 88, kNetRoute6 = 96, kNetAddress6 = 104, kNetPing = 112, kNetPing6 = 120, kNetRaw = 128, kNetRaw6 = 136, kNetSnmp = 144
};
// The same without a process. `reader`: whose ids they are, or null.
void bank_net_text(Report &r, int ns, uint64_t which, const Esper *reader);
// The files of /sys/class/net/lo and (kLinkCard) eth0.
int64_t bank_link(Report &r, const Asked &a);
enum BankLink : uint64_t {
    kLinkAddress, kLinkMtu, kLinkState, kLinkCarrier, kLinkFlags, kLinkIndex, kLinkType,
    kLinkBytesIn, kLinkBytesOut, kLinkPacketsIn, kLinkPacketsOut, kLinkDroppedIn, kLinkDroppedOut, kLinkCard = 64
};

bool bank_same(const char *a, const char *b);
// The number a text begins with (with a sign); false: it does not.
bool bank_number(const char *text, uint32_t n, int64_t *v);

} // namespace index
