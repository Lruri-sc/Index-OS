#pragma once

#include <stdint.h>

#include "index/serial_number.hpp"

// [SystemScan] 身体検査: the city examines every one of its students, and the result is a number
// nobody argues with. Here: what every task has used of the CPUs.
//
// Each CPU knows since when it has been doing what it does now, and for whom: a program (user),
// the kernel (for a task, or for nobody), or nothing at all (idle). When that changes -- an
// exception from EL0, the return to it, another task, the idle loop -- the time that ends there
// is added to the task's account and to the CPU's. Nothing is sampled. (A sample every 10 ms
// told the kernel's time from the program's no better than "all of it is the program's", missed
// whoever sleeps between two samples, and could not see less than 10 ms.)
//
// Time is counted in cycles of CNTVCT_EL0: reading that one never leaves the machine, while a
// hypervisor may catch every read of the physical counter, and it is read twice in every system
// call.
//
// Accounts are written by the CPU that runs the task and by nobody else. Who reads one has
// g_esper_lock, so that no task changes its place, and gets the time that is still running too.

namespace index {

struct Esper;
struct Group;
struct Number;
struct PersonalReality;

struct Usage {
    uint64_t user = 0, system = 0;           // cycles
    uint64_t placed = 0, major = 0;          // pages put into its memory; those the disk had to be asked for
    uint64_t read = 0;                       // what the disk did for it, in sectors
    uint64_t written = 0;                    // what it has given to be written there
    uint64_t voluntary = 0, involuntary = 0; // it gave up its CPU to wait; somebody else had a turn
    uint64_t max_rss = 0;                    // the most memory it ever had, in pages
    uint64_t bytes_in = 0, bytes_out = 0;    // what its read()s and write()s (and their kind) gave back
    uint64_t calls_in = 0, calls_out = 0;    // and how many of those there were
    uint64_t taken_back = 0;                 // of `written`: files that it has removed before the disk had them
    uint64_t time() const { return user + system; }
    uint64_t minor() const { return placed > major ? placed - major : 0; }
    void add(const Usage &u);
};

// One of a process's timers that go by a clock of its own (setitimer()).
struct IntervalTimer {
    uint64_t at = 0;    // when it runs out next; 0: it is not running
    uint64_t every = 0; // and how long after that again; 0: that was all
};

enum class Doing : uint8_t { idle, user, kernel };

// From now on this CPU does `what`. Returns what it did before. Interrupts are off.
Doing scan_now(Doing what);
// The idle loop, which has them on: this CPU lies down, and gets up again.
void scan_rest(bool resting);
// This CPU works for this task now, or for nobody. Called where g_running[] is written.
void scan_switch_locked(Esper *e, uint64_t now);
// The task running here got a page into its memory; the disk had to be asked for one.
void scan_page_placed();
void scan_page_read();
// The task running here sends for so many sectors; and so many it has sent for.
void scan_asks(uint64_t sectors);
uint64_t scan_has_read();
// The task running here has read, or written, `bytes` with one system call.
void scan_io(bool out, uint64_t bytes);
// The disk has done a request, in so many cycles. (The driver's lock is held. Whoever finds the answer need not be the one who asked.)
void scan_disk(bool written, uint64_t sectors, uint64_t cycles);
// The task running here has given so many sectors to be written some time, or has given such ones up.
void scan_wrote(uint32_t sectors);
void scan_took_back(uint32_t sectors);
struct DiskUse {
    uint64_t requests = 0, sectors = 0, cycles = 0;
};
DiskUse scan_disk_use(bool written);

Usage scan_thread_locked(const Esper &e);
Usage scan_process_locked(const Group &g); // all its threads, those that have ended too
// The thread has ended, and has let go of everything: what it had used is the process's.
void scan_thread_over_locked(Esper &e);
// `mm` is not the memory of `e` any more (its end, or an exec): how much that was at most is kept.
void scan_memory_gone_locked(const Esper &e, const PersonalReality *mm);
// Linux's struct rusage, as getrusage() and wait4() hand it out.
void scan_rusage(const Usage &u, uint64_t record[18]);

// A clock that shows what a process or one thread has used (clock_gettime(), timer_create()).
struct CpuClock {
    NumberRef who;          // that of the process, or
    bool thread = false;    // of the thread
    bool user_only = false; // without the kernel's time
};
bool scan_clock_locked(const CpuClock &clock, uint64_t *cycles); // false: there is nobody of that number any more

struct CpuTime {
    uint64_t user = 0, nice = 0, system = 0, idle = 0; // cycles
    uint64_t switches = 0;                             // times it took up a task
    uint64_t placed = 0, major = 0;                    // pages, as in Usage
};
CpuTime scan_cpu(uint32_t cpu);

uint64_t scan_cycles();           // the counter
uint64_t scan_frequency();        // and how many of its cycles make a second
uint64_t scan_ns(uint64_t cycles);
uint64_t scan_ticks(uint64_t cycles); // in 1/100 s, the unit of times() and /proc

// CPU 0, from its interrupts before they wake anybody: the load is the number of tasks that run
// or could, looked at every five seconds, averaged over 1, 5 and 15 minutes (Linux
// kernel/sched/loadavg.c).
void scan_load_tick();
void scan_load(uint64_t average[3]); // in 1/2048

// CPU 0, 100 times a second: processes that have reached a limit on their CPU time
// (RLIMIT_CPU), or the end of a timer that counts it (ITIMER_VIRTUAL, ITIMER_PROF).
void scan_limits_locked();

} // namespace index
