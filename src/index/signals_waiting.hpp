#pragma once

#include <stdint.h>

namespace index {

// What a signal says about where it came from -- the part of siginfo beyond
// the signal number: si_code, si_pid, si_uid, and si_value (sigqueue) or
// si_status (SIGCHLD), which share a place in the structure.
struct SigOrigin {
    int32_t code = 0;  // SI_USER 0 (kill), SI_QUEUE -1, SI_TKILL -6; CLD_* (1..6) for SIGCHLD
    int32_t pid = 0;   // the sender; for SIGCHLD the child
    uint32_t uid = 0;  // its real uid
    // si_value -- all of it: a sigval is an int OR a pointer, and a pointer
    // is 64 bits (it used to be kept in 32, so sigqueue() delivered half of
    // one) -- or si_status.
    int64_t value = 0;
    // It comes from outside the receiver's pid namespace, whose first process it may end.
    bool above = false;
};
// A signal that a task's own instruction has brought about: si_addr lies where the others
// have si_pid and si_uid.
inline SigOrigin fault_origin(int32_t code, uint64_t address) {
    SigOrigin what;
    what.code = code;
    what.pid = static_cast<int32_t>(address);
    what.uid = static_cast<uint32_t>(address >> 32);
    return what;
}

// Signals with si_codes of their own (Linux SIG_SPECIFIC_SICODES_MASK): with these the numbers that
// SIGIO has (POLL_IN 1 to POLL_HUP 6) mean something else.
constexpr int32_t kSiSigIo = -5;
constexpr bool signal_has_codes(int sig) { return sig == 4 || sig == 5 || sig == 7 || sig == 8 || sig == 11 || sig == 17 || sig == 31; }
// Is it about a file? Then si_band is in `pid`, and si_fd in `value` (voice.hpp).
inline bool is_of_a_file(int sig, const SigOrigin &from) {
    return from.code == kSiSigIo || (from.code >= 1 && from.code <= 6 && !signal_has_codes(sig));
}

// [CapacityDown] The signals that have been sent and that nobody has taken yet. There are
// two such stores for every task: its own (tkill(), its own mistakes) and that of its process
// (kill(), a child's end, a timer, a key pressed), out of which the first thread takes that
// does not block the signal. A real-time signal (32 and up) waits once for every time it was
// sent, in order; any other waits once, with what the first sender said of it. All changes are
// made under g_esper_lock; `set` may be looked at without. See capacity_down.hpp.
struct Jikanwari;
struct SignalEntry {
    SignalEntry *next = nullptr; // what was sent after it
    SigOrigin what;
    Jikanwari *timer = nullptr;  // it is that one's (jikanwari.hpp), and goes back there
    uint32_t payer = 0;          // else: for whose RLIMIT_SIGPENDING it counts,
    bool paid = false;           // if it does
    uint8_t signo = 0;           // 0: it does not wait
};
constexpr uint32_t kSignals = 64; // they are numbered from 1
struct SignalsWaiting {
    uint64_t set = 0; // bit i - 1 for signal i
    // How often each has been put in: a signalfd that is watched for changes tells by it.
    uint64_t published[kSignals] = {};
    SignalEntry *first = nullptr, *last = nullptr; // in the order they were sent
    SignalEntry at_hand; // for one of them there is always room, however short memory is
};

} // namespace index
