#pragma once

#include <stdint.h>

#include "index/sister_relay.hpp"
#include "index/anti_skill.hpp"
#include "index/calendar.hpp"
#include "index/eleven_dimensions.hpp"
#include "index/group.hpp"
#include "index/imaginary_number_channel.hpp"
#include "index/item.hpp"
#include "index/measure_heart.hpp"
#include "index/mental_out.hpp"
#include "index/pilgrimage.hpp"
#include "index/row.hpp"
#include "index/serial_number.hpp"
#include "index/system_scan.hpp"
#include "index/way_out.hpp"

namespace index {

// The single global scheduler spinlock. Exposed for callers that need to do
// a compound operation across multiple Esper-state writes -- e.g. linux_futex
// WAIT must hold one lock across the *uaddr==val check AND the state=waiting
// + queue-insert, otherwise a FUTEX_WAKE between the check and the insert
// goes lost (the classic lost-wakeup race). For the common case of "one
// state transition + reschedule" the helper functions below already take
// the lock internally and callers should NOT take it themselves.
extern AntiSkill g_esper_lock;

// Esper: an Academy City ability-user. Here it is a task: a program's thread, with an EL0
// context of its own, that runs on some CPU, or waits for one, or for something else. The
// threads of one process have a Group in common (group.hpp). Kernel threads are Sisters.
//
// There are as many as are asked for, until an eighth of the memory would go into their kernel
// stacks on Linux (esper_most(), kernel.threads-max: some 7700 with 1 GiB). Each has a slot, by
// which the CPUs and the scheduler hand it around; the number is free for the next one when
// nobody refers to the task any more.
enum class EsperState : uint8_t {
    making,  // only who makes it knows of it (esper_create())
    ready,   // it waits for a CPU
    running, // it has one
    waiting, // for anything else: Esper::ipc_wait_kind
    dead,
};

// Which syscall ABI this Esper presents to its EL0 code. Index is the native
// 1..15 svc table that all userprog/*.cpp targets. Linux is the AArch64 Linux
// numbering (write=64, exit_group=94, ...) used by binaries built with a
// stock Linux toolchain. The dispatcher branches on this once per svc; the
// two tables never share numbers, so cross-ABI calls are impossible.
enum class Abi { Index, Linux };

// PersonalReality (パーソナルリアリティ): an esper's private, self-consistent
// world -- the very source of its power. Here it is an address space (Linux's
// mm_struct), which all tasks have in common that were made with CLONE_VM: what one of
// them maps is there for the others at once. `refs` says how many have it, and with the
// last of them it goes, with its page tables and all that is mapped (reality_unref_mm).
// There are as many as are needed: a fork() makes one, and so does execve().
struct PersonalReality {
    uint64_t ttbr0 = 0;           // the physical address of its topmost page table
    uint32_t number = 0;          // by which the TLB knows it (teleport.hpp)
    int32_t refs = 0;             // g_esper_lock
    // What is mapped. Changed only by the [MovePoint] operations of
    // personal_reality_v2.cpp, under the VM lock.
    Mappings maps;
    uint64_t brk_start = 0;       // where the heap begins
    uint64_t brk_cur = 0;         // current program break: [brk_start, brk_cur) is mapped, by whole pages
    uint64_t mmap_next = 0;       // where the next mapping goes that nobody placed, if it is free there
    uint64_t mmap_top = 0;        // and the end of the area for those: above it is the stack's
    uint64_t tables = 0;          // of how many pages those are
    bool prey = false;            // somebody has been ended to get at it (hound_has_it())
    uint64_t rss_pages = 0;       // pages present in the tables, now and at most
    uint64_t rss_peak = 0;
    uint8_t lock_future = 0;      // mlockall(MCL_FUTURE): new mappings are locked (1), but not populated (2)
    // Linux's "not dumpable": what is in this memory is not for others with the
    // same user id -- the process took on or gave up an identity while it had
    // it, or asked (PR_SET_DUMPABLE). Nobody attaches to it without
    // CAP_SYS_PTRACE and no core file is written. A fork copies it.
    bool sealed = false;
    uint32_t barriers = 0; // what it has registered for with membarrier(); an execve() begins with nothing again
    uint64_t sigreturn_va = 0;    // RX signal-return entry for this Linux image
    // Where the program's code and its data lie, as its file has them: from the first byte of what can be
    // run to the end of that, and from the last segment to where the file has no more.
    uint64_t code_start = 0, code_end = 0, data_start = 0, data_end = 0;
    // Where its stack was when it began, and where on it the arguments and the environment lay ([Shorthand]).
    uint64_t stack_start = 0;
    uint64_t arg_start = 0, arg_end = 0, env_start = 0, env_end = 0, aux_start = 0, aux_end = 0;
    // The program it runs: the open file (/proc/<pid>/exe; nullptr: it is one of those in the
    // kernel), and its contents, which nobody may change for as long as this address space lives
    // (Shahon::running). Both held; nullptr: it was not loaded by exec().
    Genten *exe = nullptr;
    Shahon *program = nullptr;
};

struct Genten;   // genten.hpp: an open file
struct Mokuroku; // mokuroku.hpp: the numbers that lead to them

// Room for a path as Lateran has it.
constexpr uint32_t kCwdCap = kLateranPath;

// Where a process is in the file system: its root, the directory it works in, and the
// permission bits that what it makes does not get. The threads of one share all three
// (CLONE_FS), and fork() gives the child its own. The places are the file system's lock's.
struct FsState {
    uint32_t users = 1; // (atomic)
    uint32_t umask = 0022;
    Place root, cwd;
    FsState *next = nullptr, **link = nullptr; // all there are; the file system's lock's, too
};
// What a process does about each signal: the threads of one share it (CLONE_SIGHAND).
struct SighandTable {
    uint32_t users = 1; // (atomic)
    uint32_t sig_flags[kSignals + 1] = {};
    uint64_t sig_handler[kSignals + 1] = {};
    uint64_t sig_restorer[kSignals + 1] = {};
    uint64_t sig_act_mask[kSignals + 1] = {};
};

struct Esper {
    // ---- the scheduler's (esper.cpp) ----
    uint32_t slot = 0;        // esper_at() leads here from this number
    EsperState state = EsperState::making;
    bool deep = false; // it has been counted: esper_deep_locked()
    bool born = false;        // everybody can find it now
    bool on_cpu = false;      // some CPU has it in its hands
    bool begins_late = false; // it has another program, and something is left of a thread of the old one still (group_exec_locked())
    uint8_t last_cpu = 0;     // where it ran last
    // Whose turn it is [MeasureHeart]: how far it has come, on which CPUs it may be, how urgent it is. It
    // stands in a line there while it is ready and no CPU has it.
    Turn turn;
    uint64_t paid = 0;        // so much of what it has used of the CPUs its cgroup knows of,
    uint64_t up_since = 0;    // and so much it was when it could run again: RLIMIT_RTTIME
    // It sleeps until then, on the counter (CNTVCT); 0: until something happens. Set before it
    // is marked as waiting, or with esper_sleep_until_locked(). `sleep` is its entry in the calendar.
    uint64_t wake_cntpct = 0;
    Date sleep;

    // ---- who it is ----
    // `pid` is what the machine calls it and `tgid` what it calls its process: for the kernel's
    // own messages. What a program is told, and what it says, goes through number_seen() and
    // number_meant_locked().
    uint32_t pid = 0, tgid = 0;
    Number *number = nullptr;       // held
    NumberSpace *births = nullptr;  // where the processes it makes get their numbers; held. Not where it is
                                    // itself after unshare(CLONE_NEWPID).
    Group *group = nullptr;         // its process
    Beside<Esper> in_group;
    Row<Group> children;            // the processes that it has made, or taken in: Group::father
    // ptrace(): who traces it, and whom it traces.
    Esper *tracer = nullptr;
    Beside<Esper> traced;
    Row<Esper> tracees;
    // vfork(): whom it waits for, and who waits for it to have another program, or to end.
    Esper *vfork_child = nullptr, *vfork_parent = nullptr;
    Number *vfork_number = nullptr; // that child's, until its tracer has heard of the end of the wait
    // It is making a process, and these signals have been sent to its process group since it
    // began to: the child shall not miss them (Linux struct multiprocess_signals).
    bool making_process = false;
    uint64_t for_child = 0;
    Esper *maker = nullptr;         // ... and of the child, until it is there: who makes it
    // It counts, from when it begins to be made until it is gone, for this user (RLIMIT_NPROC),
    // and in this cgroup (pids.max). -1: for none.
    int64_t counts_for = -1;
    int counts_in = -1;
    // PR_SET_PDEATHSIG: the signal this task's process gets when the thread ends that made it.
    uint8_t pdeath_signal = 0;

    // [Lethe] What a dead task still has: its descriptors, its address space, a copied
    // vector. `owing` from the moment it is marked dead, `leaving` while one CPU lets go of
    // them (the task is that CPU's alone then), `none` afterwards -- and before it ever had any.
    enum class Remains : uint8_t { none, owing, leaving };
    Remains remains = Remains::none;
    Beside<Esper> owing;

    // What the threads of a process have in common, each with a count of who has it: what it
    // has open, what it does about signals, where it is in the file system. These pointers
    // change under g_esper_lock, and whoever looks at another task's holds that. nullptr: it
    // has none, not yet or not any more.
    Mokuroku *files = nullptr;
    SighandTable *actions = nullptr;
    FsState *fs = nullptr;
    // [Genten] The open file that its system call works with: looked up by its number when the
    // call begins, and that same one until the call is over, however often it sleeps in the
    // middle and is made again from its svc. (On Linux the call holds it just so.) And a number
    // that has been put aside for what the call is going to open; and a message to a unix socket
    // that is made, and waits for a place in front of the receiver. Only the task itself has to
    // do with these, and when it is dead let_go(). See linux_file().
    struct Call {
        Genten *file = nullptr;
        int number = -1;
        Parcel *parcel = nullptr;
        Genten *blank = nullptr; // what will be its open file (genten_blank())
        uint32_t fd = 0;         // as which it was looked up
        // sendfile(): the file that it takes the bytes from, from where on, and where the program wants to be told
        // how far that has come (0: the file's own place is moved). And a room for what is on its way.
        Genten *source = nullptr;
        uint64_t from = 0, told = 0;
        uint8_t *room = nullptr;
        // A read() of a file, and the like, that has been left in the middle: it goes from `from` to `goal`, and has `got`
        // so many bytes. `ahead`: the file's own place is at the goal already.
        uint64_t goal = 0, got = 0;
        bool reads = false, ahead = false;
    } call;
    // The system call it is in, and what is left to do when that is over: way_out.hpp. All of it is
    // the task's own business; but whoever wakes it with an answer writes that down for it
    // (call_answers_locked()), and all of it goes when it dies.
    SystemCall svc;
    WayOut out;
    Later later;
    Lent lent;
    char name[24] = {};

    // Phase H identity. uid 0 = crowley (Aleister Crowley, Academy City's
    // hidden supreme authority; not called "root" -- the user explicitly asked
    // for this). real / effective / saved uids and gids are tracked separately
    // so setresuid/setresgid can mutate them independently. fork/clone inherit
    // all three pairs; execve(set-uid binaries) would adjust them but we
    // don't honour the setuid mode bit yet.
    uint32_t uid = 0, euid = 0, suid = 0;
    uint32_t gid = 0, egid = 0, sgid = 0;
    // Filesystem uid/gid (setfsuid/setfsgid). -1 = "follow euid/egid" (the common
    // case); dpkg/apt set these to drop fs privilege while installing so created
    // files get the target owner. fsuid_eff()/fsgid_eff() resolve the effective
    // value used for file-creation ownership + access checks.
    int64_t fsuid = -1, fsgid = -1;
    uint32_t fsuid_eff() const { return fsuid >= 0 ? static_cast<uint32_t>(fsuid) : euid; }
    uint32_t fsgid_eff() const { return fsgid >= 0 ? static_cast<uint32_t>(fsgid) : egid; }
    // POSIX capabilities. Checked all over the system-call layer, so they must
    // follow the user IDs the way Linux's do (security/commoncap.c): a process
    // that has no root ID left loses them, and execve recomputes them -- root gets
    // the bounding set, anyone else only what is ambient (metamorphose.hpp).
    // Default: all (the first process is root); fork inherits. securebits says
    // where they do not go by the IDs (prctl(PR_SET_SECUREBITS), PR_SET_KEEPCAPS).
    uint64_t cap_eff = ~0ull, cap_perm = ~0ull, cap_inh = 0, cap_bnd = ~0ull, cap_amb = 0;
    uint8_t securebits = 0;
    // PR_SET_NO_NEW_PRIVS: no execve gives this process, or a child of it, more
    // than it has. Cannot be taken back; fork and execve keep it.
    bool no_new_privs = false;
    // It has become somebody who had more tasks than RLIMIT_NPROC allows: its next execve()
    // fails if that is still so (Linux PF_NPROC_EXCEEDED).
    bool too_many = false;
    // The supplementary groups (setgroups): as good as the group id wherever a
    // file's group bits are asked. fork and execve keep them. (32: NGROUPS_MAX
    // of the C library here.)
    static constexpr uint32_t kMaxGroups = 32;
    uint32_t group_count = 0;
    uint32_t groups[kMaxGroups] = {};

    // UTS namespace membership (hostname/domainname isolation). Index of a slot in
    // the kernel UTS-namespace table; 0 = the initial/global namespace. fork/clone
    // inherit the parent's (shared); unshare(CLONE_NEWUTS)/clone(CLONE_NEWUTS) give
    // a private copy. This is the first container-isolation primitive (goal #3).
    int uts_ns = 0;
    int user_ns = 0;          // user namespace index (uid/gid mapping); 0 = initial
    int mount_ns = 0;         // mount namespace id; 0 = initial (global mounts)
    int ipc_ns = 0;           // IPC namespace (CLONE_NEWIPC): SysV shm/sem/msg isolation; 0 = initial
    int net_ns = 0;           // network namespace (CLONE_NEWNET): a net_ns != 0 socket is isolated
    int time_ns = 0;          // time namespace (CLONE_NEWTIME); 0 = initial
    int64_t time_shift = 0;   // by so many seconds CLOCK_MONOTONIC and _BOOTTIME are ahead there: everybody in it has the same
    // [SystemScan] What this thread has used of the machine.
    Usage used;
    uint64_t timer_slack = 50000, timer_slack_usual = 50000; // PR_SET_TIMERSLACK, in ns
    uint32_t persona = 0;     // personality(): metamorphose.hpp
    uint32_t space = 0;       // of a program of the native ABI: the number of its address space (personal_reality.hpp)

    // EL0 execution context, valid once `started`.
    bool started = false;
    uint64_t entry = 0;      // initial PC
    uint64_t stack_top = 0;  // initial SP_EL0
    uint64_t ttbr0 = 0;      // this process's address space (private page table)
    uint64_t regs[31] = {};  // x0..x30
    uint64_t sp_el0 = 0;
    uint64_t elr = 0;        // resume PC
    uint64_t spsr = 0;       // resume PSTATE
    // FP/SIMD (NEON) state: q0..q31 (512 bytes) then FPSR, FPCR (8 bytes).
    // The kernel is built -mgeneral-regs-only so it never touches these; only
    // EL0 does. They must still be saved/restored on every EL0<->EL0 switch
    // (preempt + park + resume), or a process preempted mid-NEON (e.g. OpenSSL
    // SHA/curve25519/chacha20 during the SSH KEX) resumes with another Esper's
    // vector registers and computes a corrupted result. See fpsimd_save /
    // fpsimd_restore (user_switch.S). alignas(16) for the stp/ldp q pairs.
    alignas(16) uint8_t fpsimd[528] = {};

    // A program of the native ABI in its wait(): the number of the child is its result already,
    // and how that has ended is written there when its address space is there the next time.
    uint64_t wait_status_ptr = 0;
    bool has_pending_status = false;
    int64_t pending_status = 0;
    // The address space (Linux mm_struct analogue): the VMA list, brk/mmap
    // bookkeeping and the authoritative ttbr0 all live in this shared,
    // refcounted PersonalReality. Every thread that shares the space (CLONE_VM)
    // points at the SAME PersonalReality, so they all see one consistent VMA
    // map. nullptr for an Index legacy-pool Esper, which has no VMA list --
    // ensure_user treats a null mm as "already fully mapped". e->ttbr0 mirrors mm->ttbr0 as a fast-path
    // cache so the context-switch path needn't dereference mm.
    PersonalReality *mm = nullptr;
    // Thread bookkeeping (Wave F4). clear_child_tid: if non-zero, on exit the
    // kernel writes 0 to *clear_child_tid and futex-wakes it (waking a joiner
    // in pthread_join).
    uint64_t clear_child_tid = 0;
    uint64_t robust_list = 0; // the list of the locks that it has, for the case that it ends with them (set_robust_list())
    // The futex word this task waits on (IpcWaitKind::Futex). Private memory is identified the way
    // Linux does it, by (address space, virtual address): wait_futex_mm is the
    // PersonalReality and wait_futex_key the user VA. Memory that address
    // spaces genuinely share (MAP_SHARED, SysV shm, a shared file mapping) goes by
    // what is mapped there (a Shahon) and the offset in that; a device by the physical address.
    // Keying private memory by its physical page lost wakeups: after a fork
    // the page is copy-on-write, the first write moves the word to another
    // page, and the waiter was still listed under the old one.
    uint64_t wait_futex_key = 0;
    const void *wait_futex_mm = nullptr;
    // FUTEX_WAIT_BITSET's bitset (FUTEX_WAIT waits with all bits): a
    // FUTEX_WAKE_BITSET wakes only the waiters whose bitset meets its own.
    uint32_t wait_futex_bitset = 0;
    // The signals that it waits for in rt_sigtimedwait(): it takes them although it may block them. 0: none.
    uint64_t awaits = 0;
    // wait4(), waitid(): the child, or the process group, that it asks for (held); nullptr: any.
    Number *childwait_for = nullptr;

    // Thread-local storage base (TPIDR_EL0). Set by clone(CLONE_SETTLS) and
    // restored on every context load so each thread sees its own TLS.
    uint64_t tpidr = 0;

    // [SpellIntercept] The address the hardware complained about last: a handler finds it in
    // uc_mcontext.fault_address.
    uint64_t fault_address = 0;
    uint32_t page_naps = 0; // so often it has waited for a page from the disk that was gone again when it came (orsola.hpp)
    // [Uaccess] The kernel took a fault on user memory while serving this
    // task's system call and could not resolve it (el1_sync_fixup skipped the
    // access): the call fails with EFAULT when it returns. Set and consumed on
    // the task's own CPU, between one kernel entry and its exit.
    bool uaccess_fault = false;
    bool uaccess_write = false;   // the first such access was a store
    uint8_t uaccess_logged = 0;   // console lines already spent on this task
    uint32_t uaccess_count = 0;   // accesses skipped during this entry
    uint64_t uaccess_pc = 0;      // kernel PC and user address of the first one
    uint64_t uaccess_far = 0;
    // Its cgroup has had its share of the CPUs, or of the disk: it rests wherever the timer has
    // found it, in no call, and only its cgroup wakes it.
    bool hardcap_park = false;

    // last_order_ticks() when the slot was created: /proc/<pid>/stat field 22
    // (starttime). It was always 0, so ps/top showed every process as old as
    // the machine.
    uint64_t start_tick = 0;

    // How a task sleeps that is `waiting`. A call that waits does so on its way out: its context is
    // saved with the PC on the svc, and when it is woken the call is made again from the top
    // (way_out.hpp). Nobody who wakes it has to know what it was about to do; who has the answer
    // for it says so with call_answers_locked(). What it waits for has a bell, and it an ear on that:
    // see item.hpp.
    enum class IpcWaitKind : uint8_t {
        None,                // Of a running task: always. A program of the native ABI waits for a child;
                             // one of a cgroup that has had its share rests (hardcap_park).
        Sleep,               // nothing but the time (wake_cntpct), or a signal: nanosleep(), sigsuspend()
        Thing,               // `ear` hangs on a bell: something to read, room to write, a lock...
        Poll,                // all of `ears` do: it has asked for several things at once
        Futex,               // `ear` hangs on the bell of the word wait_futex_*
        Signals,             // rt_sigtimedwait()
        VforkDone,           // vfork() until `vfork_child` has another program or is over; and some others that wait
                             // until another task has come to a certain point: nothing but SIGKILL ends that
        ChildWait,           // wait4(), waitid(): it looks for itself, whoever wakes it
        PtraceStop,          // Its tracer has it: nobody else lets it go on (mental_out.hpp)
        JobStop,             // SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU have stopped it: only SIGCONT does
    };
    IpcWaitKind ipc_wait_kind = IpcWaitKind::None;
    // [Item] The ear with which it sleeps for one thing; those of a poll, which stay where they
    // are until the call looks again or is over; and has one of these heard something since?
    Ear ear;
    Ear *ears = nullptr;
    uint32_t ears_room = 0, ears_used = 0;
    bool rung = false;
    // It has been called alone of all that hear this bell. If it does not come to look, somebody
    // else has to (item_pass_on_locked()).
    uint64_t owes_bell = 0;
    Esper *rung_next = nullptr; // (while a bell rings: the next one that it calls)
    // [JohannsPen] What this call has done it tells only when the disk has it: fsync(), or a write() with O_SYNC. It
    // sleeps until then (esper_sleeps_deep()), and is made again; here is what it will say.
    struct Keeps {
        bool on = false;
        bool known = false;    // it has been made: `answer` is what it says
        bool in_place = false; // it waits for pen_settled(), not for pen_counts()
        uint32_t ticket = 0;
        uint64_t answer = 0;
        // This transaction, and all of it in its place if `all`.
        void until(uint32_t t, bool all = false) {
            if (!on || static_cast<int32_t>(t - ticket) > 0) ticket = t;
            on = true;
            in_place |= all;
        }
    } keeps;
    // A timed I/O can be woken repeatedly. Socket timeouts and a tty
    // first-byte wait keep one absolute deadline. Only real input renews
    // the inter-byte timer of a noncanonical tty read. Timerfd follows
    // the timer itself, including rearms by another holder.
    struct IoWait {
        uint64_t deadline = 0; // absolute CNTVCT, 0 = sampled unlimited
        uint64_t identity = 0; // of `call.file`, 0 = no call
        // Nonzero only while a specific eventfd increment cannot fit.
        uint64_t event_increment = 0;
        bool terminal = false;
        bool my_turn = false;      // ... whose foreground group it was in when it began, or since the last stop
        uint32_t era = 0;          // ... Genten::era of the file
        bool timed_socket = false; // only socket timeouts prevent SA_RESTART
        uint8_t minimum = 0, tenths = 0; // slave PTY settings at read entry
    } io_wait;
    // DarkMatter copy of the PTY, eventfd or timerfd vector. The current task owns
    // it across parks. A group kill can clear the replay record while the
    // task still runs on another CPU: SkillOut reclaims this separately.
    void *io_iov = nullptr;
    // What ties it to the semaphores and message queues that it waits at (exterior.cpp). nullptr: nothing.
    struct Cord *cord = nullptr;
    // [Accelerator] A stream write, eventfd writev, MSG_WAITALL or PTY read that has
    // transferred part of its request and sleeps for the rest: the count so far, from which the call
    // goes on when it is made again. See the [Accelerator] block in usermode.cpp.
    bool xfer_active = false;
    bool xfer_sigpipe = false; // one shot: a PIPE lost its reader after part was written
    uint64_t xfer_done = 0;
    uint64_t xfer_control = 0; // recvmsg(MSG_WAITALL): its msg_controllen, which the first pass overwrites,
    bool xfer_knows = false;   // and who has written what it has so far, if the socket wants to know that
    ChannelCred xfer_writer;   // (what somebody else has written does not come behind it)
    // sendmmsg, recvmmsg: the messages that came before the one xfer_done is
    // about, and when recvmmsg's timeout ends (CNTVCT; 0: it was given none).
    uint32_t xfer_messages = 0;
    uint64_t xfer_until = 0;
    bool epipe_quiet = false;  // this call's EPIPE raises no SIGPIPE (it sent a datagram)
    uint32_t last_syscall = 0xffffffff; // [WD] most recent EL0 syscall nr (hang diag)
    // The mask that a call has brought with it for as long as it waits: ppoll(), pselect6(),
    // epoll_pwait(), rt_sigsuspend(). It counts as long as `poll_armed` (signals_poll_begin(),
    // signals_poll_over()): until the call is over, or, if a signal has cut it short, until that has been seen to.
    bool poll_armed = false;
    uint64_t poll_eff_mask = 0;

    // Which syscall table this Esper presents to EL0. Set by sniff_abi at
    // exec time; defaults to Index so any code path that hasn't been taught
    // about ABIs keeps the existing behaviour. Phase A only switches the
    // svc dispatch on this; Phases C/D/E build the Linux startup stack and
    // syscall surface on top of the same field.
    Abi abi = Abi::Index;
    // ELF metadata captured at load time, used by Phase C's startup-stack
    // builder to fill AT_PHDR/AT_PHNUM/AT_PHENT and AT_BASE/AT_ENTRY in the
    // Linux aux vector. Zero for Index processes (the existing layout has
    // no such concept).
    uint64_t elf_phdr_va = 0;
    uint16_t elf_phnum = 0;
    uint16_t elf_phentsize = 0;
    uint64_t elf_base = 0;
    uint64_t elf_entry = 0;

    // (The per-process VMA list now lives in the shared PersonalReality `mm`
    // above -- see struct PersonalReality. A null mm == an Index legacy-pool
    // Esper with no VMA list.)
    // (brk/mmap bookkeeping -- brk_start/brk_cur/mmap_next -- moved into the
    // shared PersonalReality `mm` so all threads share one heap + mmap arena.)

    // sig_mask is the set of the signals it blocks (bit i - 1 for signal i), never SIGKILL
    // and SIGSTOP; only the task itself changes it. What waits for it is in `own`, and in
    // the store of its process, Group::signals.
    uint64_t sig_mask = 0;
    SignalsWaiting own;
    // The record lock it waits for: on which file, from when, and the process that has it (0: it waits
    // for none). collar_circle().
    struct LockWait {
        LateranHandle on;
        uint32_t seen = 0, holder = 0;
    } lock_wait;

    // sigaltstack (alternate signal stack). When a signal whose handler set
    // SA_ONSTACK fires and ss_flags lacks SS_DISABLE, the sigframe is built on
    // [ss_sp, ss_sp+ss_size) instead of the interrupted SP -- so a handler can
    // run after a stack overflow (the canonical use). ss_flags==SS_DISABLE(2)
    // means "no alt stack"; CLONE_VM threads each get their own (per-task here).
    uint64_t ss_sp = 0;
    uint64_t ss_size = 0;
    uint32_t ss_flags = 2; // SS_DISABLE

    Puppet puppet; // `tracer` has it in its hands: mental_out.hpp

    // ---- Job control ----
    // A stop signal that nobody catches stops the process, SIGCONT continues it. Every thread stops by
    // itself, on its way out of the kernel (job_pending_stop: because of this signal), and has taken its
    // part in it then: job_stopped, until SIGCONT comes. (One that is traced stops for its tracer
    // instead, who may let it go on although its process has stopped.) See Group::all_stopped.
    bool job_stopped = false;
    uint8_t job_stop_sig = 0;
    uint8_t job_pending_stop = 0;
};

inline SignalsWaiting &signals_of_process(const Esper *e) { return e->group->signals; }
inline uint64_t signals_waiting(const Esper *e) {
    return __atomic_load_n(&e->own.set, __ATOMIC_ACQUIRE) | __atomic_load_n(&signals_of_process(e).set, __ATOMIC_ACQUIRE);
}
// What it blocks now: ppoll(), pselect(), epoll_pwait() and sigsuspend() bring a mask of their own.
inline uint64_t signals_blocked(const Esper *e) { return e->poll_armed ? e->poll_eff_mask : e->sig_mask; }

// ---- numbers, as they are known where `who` is [SerialNumber] ----
inline NumberSpace &esper_space(const Esper &e) { return *e.number->at[e.number->level].space; }
inline uint32_t number_seen(const Number *n, const Esper *who) { return number_in(n, esper_space(*who)); }
inline uint32_t NumberRef::seen(const Esper *who) const { return number_seen(n_, who); }
// Whom, or what process group, `who` means by this number. nullptr: nothing goes by it there.
inline Number *number_meant_locked(const Esper *who, int64_t n) {
    return n > 0 && n <= UINT32_MAX ? number_find_locked(esper_space(*who), static_cast<uint32_t>(n)) : nullptr;
}
// What `who` calls the process that is `pid` to the machine. 0: it is not to be seen from there, or gone.
uint32_t esper_seen(uint32_t pid, const Esper *who);
// The thread, and the process, with that number.
inline Esper *esper_meant_locked(const Esper *who, int64_t n) {
    const Number *const m = number_meant_locked(who, n);
    return m != nullptr ? m->task : nullptr;
}
inline Group *group_meant_locked(const Esper *who, int64_t n) {
    const Number *const m = number_meant_locked(who, n);
    return m != nullptr ? m->process : nullptr;
}

// ---- the beginning of a task ----
constexpr uint64_t kCloneParent = 0x8000, kCloneThread = 0x10000, kCloneNewPid = 0x20000000;
// How many there are, those that nobody has asked about yet included, and how many there can be.
uint32_t esper_count();
uint32_t esper_most();
bool esper_set_most(uint32_t most); // kernel.threads-max. false: not so many, or none at all
// A new one, that nobody but the caller knows of: made by `parent`, which runs here, or by the
// kernel (nullptr). `flags` are clone()'s: whether it belongs to the caller's process, and whether
// a new pid namespace begins with it. Its slot, or what clone() says: -11 (-EAGAIN), there are
// too many, altogether, or of this user (RLIMIT_NPROC), or in this cgroup (pids.max), or all numbers
// are given; -12 (-ENOMEM); -28 (-ENOSPC), a pid namespace too deep inside others.
// Or kSignalFirst: nothing has been begun, for something waits for the parent that it has to see to
// before (Linux copy_process(): -ERESTARTNOINTR). What is sent to a whole process group must not
// miss a child: either it comes before the call, or the child gets it as well (Esper::for_child).
int esper_create(const char *name, Esper *parent = nullptr, uint64_t flags = 0);
constexpr int kSignalFirst = -513;
// It is not going to be: what it has already goes the way of what a dead task has.
void esper_abort_create(int slot);
// All that is to be known of it has been said: everybody finds it from now on, and it can run.
// `flags` as above. Else what clone() says: its parent has been ended meanwhile (-4), or the pid
// namespace that it was to be in (-12). It is not to be, then: esper_abort_create().
int esper_born_locked(Esper &e, Esper *parent, uint64_t flags);
int esper_born(int slot, Esper *parent = nullptr, uint64_t flags = 0);
// It is somebody else's from now on: `uid`, its real user id, has one task more, and the one before
// one less. false: there is no memory to count them. (`too_many`: see there.)
bool esper_owned_by(Esper &me, uint32_t uid);

uint64_t esper_births(); // how many tasks there have been so far
// nullptr: there is no task in this slot. (Under g_esper_lock, or the caller's own.)
Esper *esper_at(uint32_t slot);
// The first one from this slot on, also one that is being made:
//     for (Esper *e = esper_next_locked(0); e != nullptr; e = esper_next_locked(e->slot + 1))
Esper *esper_next_locked(uint32_t slot);

// Is there anybody alive of whom this is so? (Under g_esper_lock.)
template <typename F> bool esper_any_locked(F is) {
    for (Esper *e = esper_next_locked(0); e != nullptr; e = esper_next_locked(e->slot + 1))
        if (e->state != EsperState::making && e->state != EsperState::dead && is(*e)) return true;
    return false;
}

// It sleeps until then (0: until something happens), or, if it is not asleep yet, will.
void esper_sleep_until_locked(Esper &e, uint64_t deadline);

// It has stopped, for its tracer or with its process, and is not to be woken but by them.
inline bool esper_lies_stopped(const Esper &e) {
    return e.state == EsperState::waiting && (e.ipc_wait_kind == Esper::IpcWaitKind::PtraceStop || e.ipc_wait_kind == Esper::IpcWaitKind::JobStop);
}

// Nothing ends this sleep but what it waits for, or SIGKILL: that of a vfork(), until the child has another program, and
// that of whoever waits for the disk (Linux TASK_KILLABLE and TASK_UNINTERRUPTIBLE, 'D' for ps).
inline bool esper_sleeps_deep(const Esper &e) {
    return e.ipc_wait_kind == Esper::IpcWaitKind::VforkDone ||
           (e.ipc_wait_kind == Esper::IpcWaitKind::Thing && thing_is_deep(thing_of(e.ear.bell)));
}

// A program of the native ABI in its wait(): nothing at all is said of what it waits for.
inline bool esper_waiting_for_child(const Esper &p) {
    return p.state == EsperState::waiting && p.ipc_wait_kind == Esper::IpcWaitKind::None && p.abi == Abi::Index && !p.hardcap_park;
}

inline bool esper_task_alive(const Esper &e) {
    return e.state == EsperState::ready || e.state == EsperState::running || e.state == EsperState::waiting;
}
inline bool esper_is_group_leader(const Esper &e) { return e.group->leader == &e; }
// The caller is the only thread of its process that lives. (Nobody else can change that.)
inline bool esper_alone(const Esper *me) { return __atomic_load_n(&me->group->living, __ATOMIC_ACQUIRE) == 1; }
// The CPUs that run this task, or any thread of this process (a bit for each): with
// esper_kick_cpus() they come into the kernel now, not at their next beat, and see what has become
// of it.
uint32_t esper_cpus_of_locked(const Esper &e);
uint32_t esper_cpus_of_locked(const Group &g);
void esper_kick_cpus(uint32_t cpus);
// On which CPUs there is a task with this memory; or (nullptr) with any that has registered for one of `barriers`, or, if that is 0, with any at all.
uint32_t esper_cpus_with_locked(const PersonalReality *mm, uint32_t barriers);

// ---- [Lethe] (忘却の河: who has died drinks from it, and lets go of everything it had.)
// A death has two halves. MARKED: under g_esper_lock, by whoever ends the task -- status
// recorded, never picked again, `remains` owing. LET GO OF: outside every lock, by the CPU
// that leaves the task, or by any CPU on its way back to user mode or to its idle loop once
// no CPU refers to the task (skill_out_reap, usermode.cpp). Only when every task of a
// process has been through both is the process over: then its session, its children, its
// parent hear of it. So whoever has waited for a child finds its locks, ports, pipes and
// memory free. (The parent used to be woken by the first half.)
bool esper_remains(); // somebody may still have some: look (no lock needed)
bool esper_leaving(); // and: has somebody some, or is a CPU letting go of it just now?
// The next dead task whose remains can be let go of now: it is the caller's until
// esper_settle_locked(). nullptr: there is none.
Esper *esper_take_remains_locked();
// Nothing is left of it. Unless it is the leader of its process, it is gone after this.
void esper_settle_locked(Esper &e);
// Marks it, and nothing else: whoever calls this sees to its process. And: it is gone, nobody
// finds it any more, or its numbers. (Both for group.cpp.)
void esper_bury_locked(Esper &e);
void esper_vanish_locked(Esper &e);
// The running task ends (exit(2)): it alone, and with the last one its process. It is only
// marked; the caller goes on with skill_out_leave().
void esper_exit_task(Esper &me, int32_t code);
// ... with its whole thread group (exit_group, a fatal signal, a fatal fault) -- NOT every
// sharer of its address space. term_sig = the fatal signal, so that the parent's wait says
// WIFSIGNALED(term_sig); 0 for a voluntary exit_group (WIFEXITED).
void esper_group_exit(Esper &me, int32_t code, int32_t term_sig);
// The same in the scheduler's loop, before the task has been resumed: this CPU has left it
// with that, too, and the caller just returns to the loop.
void esper_fault_current(Esper &e, int32_t term_sig);
// It has another program now, or is over: the parent that has made it with vfork() may go on,
// nobody uses its stack any more.
void esper_vfork_over_locked(Esper &child);
// This CPU has nothing more to do with this task. (If that is dead it may be gone right after this.)
void esper_left(Esper &e);
// [SkillOut] Does any CPU still refer to it: the scheduler's claim, the hardware's truth, a look at
// it? What a dead task had is not taken from it before.
bool esper_in_use_locked(const Esper &e);
// This CPU looks at a task that is not its own (a tracer at its tracee): until it looks away
// nobody takes the task's memory from it, nor is the task gone. One at a time; interrupts stay
// off, and the system call does not go to sleep meanwhile.
void esper_look_locked(Esper &e);
void esper_look_away();
// The memory of tasks that were gone while a CPU still looked at them. (skill_out_reap)
void esper_sweep_locked();

// For a task that has none of its own these say what is usual, and are not to be changed.
SighandTable *esper_sigh(Esper *e);
FsState &esper_fs(const Esper *e);
// Another task's (g_esper_lock is held): it stays until esper_fs_put(), which takes the locks
// it needs. nullptr: that one has none any more.
FsState *esper_fs_get_locked(const Esper *e);
void esper_fs_put(FsState *fs);
// pivot_root(): whoever has `was` for a root or works in it has `now`. (In a LateranSection.)
void esper_fs_replace(const Place &was, const Place &now);
// What a program has that the kernel starts itself: the console for 0, 1 and 2, nothing
// special about signals, and the root of everything. false: there is no memory.
bool esper_tables_begin(Esper *e);
// fork(), clone(): the child has the same ones, or copies. 0, -12, or -3: one of the two has been killed.
int esper_tables_clone(Esper *parent, Esper *child, bool share_files, bool share_actions, bool share_fs);
// unshare(), by the task itself: 0 or -12.
int esper_fs_unshare(Esper *e);
int esper_files_unshare(Esper *e);
// execve() leaves to the others what it has in common with them. The copies are made while
// it can still fail, and take effect when nothing can go wrong any more; whatever is left in
// here at the end is let go of.
struct ExecTables {
    Mokuroku *files = nullptr;
    SighandTable *actions = nullptr;
    bool prepare(const Esper *e); // false: there is no memory
    void commit(Esper *e);
    ExecTables() = default;
    ~ExecTables();
    ExecTables(const ExecTables &) = delete;
    ExecTables &operator=(const ExecTables &) = delete;
};
// All of it, of a dead task or one that was never finished.
struct EsperTables {
    Mokuroku *files = nullptr;
    SighandTable *actions = nullptr;
    FsState *fs = nullptr;
};
EsperTables esper_tables_take_locked(Esper *e);
void esper_tables_put(const EsperTables &had); // (no lock is held)

// ---- whose turn it is ----
// Every transition to ready, and every one to waiting, goes through these two: they keep the lines
// in which the ready ones stand and the calendar of those that sleep. The first also ends all
// that belongs to the sleep: what it was for, its ear, its deadline. Who wakes a task sees to
// nothing but what that shall find: a CPU for it is called when this one goes on (esper_goes_on()).
void esper_publish_ready_locked(Esper &e);
void esper_publish_waiting_locked(Esper &e);

// A CPU has nothing to do: it says so with interrupts masked, looks for the last time whether
// somebody could run, and lies down. From then on it is called when there is something for it. It
// takes that back when it is up again, and when it finds other work; taking up a task does so by
// itself.
void esper_rests(bool on);
// Does nobody wait whom this CPU could take? A true answer after esper_rests(true) is enough for a
// secondary to lie down: whoever becomes ready later has it called. A false one requires a normal
// locked pick; never infer that a task is claimable here.
bool esper_no_ready_observed();
// How many run or could: what the load is made of.
uint32_t esper_able_locked();
uint32_t esper_deep_locked(); // tasks that esper_sleeps_deep(): they are part of the load

// Whom this CPU runs. (Only it changes that: no lock is needed.)
Esper *esper_running();
int esper_running_index(); // -1: nobody
Esper *esper_running_on_locked(uint32_t cpu);
// How many tasks this CPU has taken up so far. Is it still what it was, then it has had the same one
// in its hands all the time. (The slot does not say that: when a task has died in the middle of its
// call, somebody new can have it and run here already.)
uint64_t esper_shifts();

// --- SMP multi-core EL0 plumbing ---
// Tell the scheduler how many CPUs participate in EL0 (set by misaka_network
// once secondaries are online) and how to wake a specific secondary from WFI
// (the GICv3 reschedule SGI).
void esper_set_online_cpus(uint32_t n);
void esper_set_kick(void (*fn)(uint32_t cpu));
// This CPU goes on with its program, or with something else that takes a while: CPUs that have
// nothing to do take up whom it has made ready, whom it has left behind when it last looked for a
// task, and whom it has been called for. (Does nothing, and quickly, if there is nobody. With any lock
// or without.)
void esper_goes_on();
// The same on the way back to EL0 (no lock is held): if for somebody who has been woken no CPU was
// found that had nothing to do, the one is told to look whose task has less right to it. True: that is this one -- somebody
// more urgent than its task waits, or the task may not be here any more.
bool esper_calls();
// This CPU has looked and found nobody for itself: before it lies down it calls others for those whom only they can take. (Not because it
// has been called itself meanwhile: it comes, and does not send anybody in its place.)
void esper_leaves_to_others();
// The same system call has woken somebody, and may wake others: from the second time on they are
// called at once. (The first one is left for this CPU: who has written an answer often waits for
// the next question, and then nobody has to get up.)
void esper_kick_secondaries();
// [far deadline] CPU 0 is the one that notices deadlines (wake_sleepers_locked
// runs there), and an idle CPU 0 has decided how long to sleep. A deadline
// armed on ANOTHER CPU after that decision -- a task going to sleep there, a
// timer being set there -- that falls before CPU 0's planned wake-up must be
// told to it. This applies while CPU 0 is running a task as well. The
// IPI prompts another pick, where CPU 0 advances its own timer. For an
// arm on CPU 0 itself, program it directly: the task need not block.
// Both routines are called with g_esper_lock held.
//   esper_cpu0_sleeps_until_locked: CPU 0's idle loop, when it programs its
//     wake-up (the counter value it will next look at deadlines at);
//   esper_deadline_armed_locked: wherever a wake_cntpct / timer deadline is
//     set. 0 = no deadline: nothing to do.
// It used to be covered only by "while any task is running, CPU 0 idles one
// timer beat at a time": such a deadline was noticed up to a beat late (a 3 ms
// sleep on another CPU took 12 ms; userprog/smpsleep.c).
void esper_cpu0_sleeps_until_locked(uint64_t cntpct);
void esper_deadline_armed_locked(uint64_t deadline_cntpct);
void esper_deadline_armed(uint64_t deadline_cntpct); // (without the lock)
// When CPU 0 has something to do next for somebody who waits for a time: a sleeper, a timer of
// any kind, the network. 0: nothing is due. It may have gone by.
uint64_t esper_next_due_locked();
// [HWEXEC] hardware-execution truth: a core sets this right before eret'ing into
// an Esper, clears it on leave_user. Nobody takes away what a task has that is still executing.
void esper_set_active_esper(Esper *e);
void esper_clear_active_esper();
inline int esper_index(const Esper *e) { return e != nullptr ? static_cast<int>(e->slot) : -1; }

// --- SMP-safe scheduler primitives (g_esper_lock held internally) ---
//
// Each of these collapses a multi-step state transition into one critical
// section so that two CPUs cannot both observe an Esper as ready, both flip
// it to running, and both `resume_user_eret` it -- the bug that prevented
// secondary cores from participating in EL0 scheduling. Mirrors Linux's
// pattern of holding rq->lock across pick_next_task + activate, exit + wake
// parent, and the preempt save+pick+switch.

// The one whose turn it is: it runs on this CPU from now on. Its slot, or -1: there is none.
int esper_pick_and_claim();

// `cur` waits from now on for what its owner has written down before (ipc_wait_kind, wake_cntpct,
// regs...), and this CPU takes up the next one: its slot, or -1 (the caller does leave_user()).
// A task that has been ended meanwhile does not wait, but is left all the same.
int esper_park_and_pick_locked(int cur);

// IRQ preemption: cur_idx was running; caller has already saved its EL0
// registers into cur->regs/elr/spsr/sp_el0/tpidr from the IRQ frame.
// If somebody else's turn has come, cur waits for a CPU again and that one is taken up: its slot.
// Otherwise -1: cur goes on.
//
// kEsperCurDead: cur has been ended by another CPU meanwhile. Nothing was picked, and this CPU
// still has it. The caller must not go back to it, but leave it (skill_out_leave).
// kEsperCurRests: it has had what its cgroup allows (cpu.max, io.max), and nobody else is there:
// the caller does leave_user().
int esper_preempt_and_pick(int cur_idx, bool charge);
constexpr int kEsperCurDead = -2, kEsperCurRests = -3;

// sched_yield: cur (running; its EL0 context already saved by the caller) gives
// the CPU to the OTHER ready task that has waited longest, whether or not that
// task has run less than cur. Returns its idx, -1
// when nobody else is ready (cur simply keeps running), or kEsperCurDead as
// esper_preempt_and_pick does. A voluntary yield is not a timer tick: it
// charges no cgroup CPU time.
int esper_yield_and_pick(int cur_idx);
// What somebody may say about that: how nice it is, how urgent, on which CPUs it is to be. It counts from now on; what
// it has had until now counts at the old weight. (The CPU that it is on is told to look: it may have to go. The caller
// does esper_goes_on(), and waits until it has gone if that matters.)
struct TurnWish {
    uint8_t cpus, policy, urgency;
    int8_t nice;
    explicit TurnWish(const Turn &t) : cpus(t.cpus), policy(t.policy), urgency(t.urgency), nice(t.nice) {}
};
void esper_wishes_locked(Esper &e, const TurnWish &wish);
// `gone` has ended, and `heir` goes on from where that had come [MeasureHeart].
void esper_inherits_locked(Esper &heir, const Esper &gone);
// SCHED_RR's round; and how much of each period those who are urgent may have. In microseconds; ~0: all of it.
struct TurnRules { uint64_t round, period, most; };
TurnRules esper_turn_rules();
// This one is to be so long from now on. False: that does not go together with the others.
bool esper_set_turn_rule(uint64_t TurnRules::*which, uint64_t us);
// The calls about all that, sched_setparam() to sched_rr_get_interval(), sched_setattr() and sched_getattr() (measure_heart.cpp).
int64_t esper_turn_call(Esper *me, uint64_t nr, const uint64_t *args);

void esper_report();

} // namespace index
