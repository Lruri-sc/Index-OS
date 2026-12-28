// pipewin: an Index-ABI pipe call must not come back empty-handed.
//
// SYS_read / SYS_write / SYS_putc on a pipe try the operation first. When it
// would have to wait they call park_on_pipe(), which looks again under the
// scheduler lock and refuses to sleep if the other side acted in between
// ("delivered in the window -- retry the op"). The Linux callers retry. The
// three Index-ABI call sites did not look at the answer: they returned at once
// with x0 untouched, so read() / write() "returned" the descriptor number and
// putc dropped its character -- nothing read, nothing written.
//
// It takes real parallelism (the other side acting on another CPU between the
// first try and the lock), so it surfaced as a rare hang of `lastorder`: the
// killer's one-byte read of the "ready" token came back as the descriptor
// number, the killer took that for an error and left without sending the kill,
// and victim, child and init waited on each other for ever.
//
// Three stages, each with a free-running peer on another CPU so that one side
// keeps arriving at "would wait" just as the other acts:
//   bytes   the reader is the faster side: it keeps finding the pipe empty
//   blocks  the writer is the faster side: it keeps finding the pipe full
//   putc    SYS_putc through descriptor 1 into a full pipe
// Two helper processes keep the scheduler lock busy (every pipe call looks for
// sleepers under it); that is what stretches the window.
//
// The pipe's ends sit on descriptors 9 and 10, so a call that "returns" 9 or
// 10 is recognisably the stale x0 rather than a byte count.

#include "usys.h"

namespace {

constexpr long kRd = 9;
constexpr long kWr = 10;
constexpr long kHelpers = 2;
constexpr long kSingles = 40000;   // bytes: single-byte writes and reads
constexpr long kBlock = 4096;      // blocks: PIPE_BUF, all-or-nothing writes
constexpr long kBlocks = 4000;
constexpr long kWriters = 5;       // blocks: several writers asleep on one full pipe
constexpr long kChars = 160000;    // putc
constexpr long kPipeSize = 65536;
constexpr long kOddLimit = 100000; // stop counting; the stage has failed anyway

inline char pat(long i) { return static_cast<char>((i * 131 + 7) & 0xff); }

struct Tally {
    long done = 0;      // bytes that arrived in order
    long odd = 0;       // calls that came back without doing the work
    long odd_value = 0; // what the first such call returned
    long odd_at = -1;   // stream position of the first one
    long wrong = 0;     // bytes that differ from the expected stream
    long peer = -1;     // the peer's exit code
};

void note_odd(Tally &t, long value) {
    if (t.odd == 0) {
        t.odd_value = value;
        t.odd_at = t.done;
    }
    ++t.odd;
}

bool make_pipe() {
    int p[2];
    for (int attempt = 0; attempt < 4096; ++attempt) {
        if (sys_pipe(p) == 0) {
            if (sys_dup2(p[0], kRd) != kRd || sys_dup2(p[1], kWr) != kWr) return false;
            if (p[0] != kRd && p[0] != kWr) sys_close(p[0]);
            if (p[1] != kRd && p[1] != kWr) sys_close(p[1]);
            return true;
        }
        sys_yield(); // the 16-slot pipe pool is swept on a tick
    }
    return false;
}

[[noreturn]] void helper() {
    int p[2];
    if (sys_pipe(p) != 0) sys_exit(70);
    char c = 'n';
    for (;;) {
        // Never waits (one byte in, one byte out of its own pipe); each call
        // takes the scheduler lock to look for sleepers. The yield keeps it
        // from sitting on a whole time slice when there is only one CPU.
        sys_write(p[1], &c, 1);
        sys_read(p[0], &c, 1);
        sys_yield();
    }
}

// Read up to `want` bytes of the stream at position t.done. Returns false at
// the end of the stream. A call that comes back with the first byte of the
// buffer untouched and a count that is not the end of the stream did not read.
bool read_some(Tally &t, char *buf, long want) {
    const char poison = static_cast<char>(pat(t.done) ^ 0x5a);
    buf[0] = poison;
    const long n = sys_read(kRd, buf, want);
    if (n == 0) return false;
    if (n < 0 || n > want || buf[0] == poison) {
        note_odd(t, n);
        return true;
    }
    for (long k = 0; k < n; ++k) {
        if (buf[k] != pat(t.done + k)) ++t.wrong;
    }
    t.done += n;
    return true;
}

// The peer has closed its end: the stream must end, and say so.
void expect_end(Tally &t, char *buf) {
    for (int attempt = 0; attempt < 64; ++attempt) {
        if (!read_some(t, buf, 1)) return;
    }
}

void reap_peer(Tally &t) {
    long status = -1;
    sys_wait(&status); // the helpers never leave, so this is the peer
    t.peer = status;
}

void stage_bytes(Tally &t, char *buf) {
    if (!make_pipe()) { t.peer = -2; return; }
    const long writer = sys_fork();
    if (writer == 0) {
        sys_close(kRd);
        long odd = 0;
        for (long i = 0; i < kSingles;) {
            const char c = pat(i);
            if (sys_write(kWr, &c, 1) == 1) {
                ++i;
            } else if (++odd > kOddLimit) {
                break;
            }
            sys_getpid(); // stay the slower side
        }
        sys_close(kWr);
        sys_exit(odd == 0 ? 0 : 61);
    }
    sys_close(kWr);
    while (t.done < kSingles && t.odd < kOddLimit) {
        if (!read_some(t, buf, 1)) break;
    }
    expect_end(t, buf);
    sys_close(kRd);
    reap_peer(t);
}

void stage_blocks(Tally &t, char *buf) {
    if (!make_pipe()) { t.peer = -2; return; }
    // Several writers, more than there are spare CPUs: every read wakes all
    // of them, one gets the room and the others find the pipe full again, one
    // after another -- a train of "full -> about to sleep" steps for the next
    // read to land in.
    long writers = 0;
    for (long w = 0; w < kWriters; ++w) {
        const long pid = sys_fork();
        if (pid == 0) {
            sys_close(kRd);
            long odd = 0;
            // The stream repeats every 256 bytes, so every block is the same.
            for (long k = 0; k < kBlock; ++k) buf[k] = pat(k);
            for (long j = 0; j < kBlocks / kWriters;) {
                // At most PIPE_BUF: the whole block or nothing.
                if (sys_write(kWr, buf, kBlock) == kBlock) {
                    ++j;
                } else if (++odd > kOddLimit) {
                    break;
                }
            }
            sys_close(kWr);
            sys_exit(odd == 0 ? 0 : 62);
        }
        if (pid > 0) ++writers;
    }
    sys_close(kWr);
    long reads = 0;
    while (t.done < kBlocks * kBlock && t.odd < kOddLimit) {
        // The slower side (it also checks every byte), by a varying amount.
        for (long d = reads & 7; d > 0; --d) sys_getpid();
        ++reads;
        if (!read_some(t, buf, kBlock)) break;
    }
    expect_end(t, buf);
    sys_close(kRd);
    t.peer = (writers == kWriters) ? 0 : -3;
    for (long w = 0; w < writers; ++w) {
        long status = -1;
        sys_wait(&status); // the helpers never leave, so these are the writers
        if (status != 0 && t.peer == 0) t.peer = status;
    }
}

void stage_putc(Tally &t, char *buf) {
    if (!make_pipe()) { t.peer = -2; return; }
    const long writer = sys_fork();
    if (writer == 0) {
        sys_close(kRd);
        if (sys_dup2(kWr, 1) != 1) sys_exit(63);
        sys_close(kWr);
        for (long i = 0; i < kChars; ++i) sys_putc(pat(i));
        sys_exit(0);
    }
    sys_close(kWr);
    // Much slower than the writer, one byte at a time: the pipe fills and
    // stays full, and every read makes room for exactly the next putc.
    while (t.done < kChars - kPipeSize && t.odd < kOddLimit) {
        for (int d = 0; d < 12; ++d) sys_getpid();
        if (!read_some(t, buf, 1)) break;
    }
    // Everything else is in the pipe or about to be: take it in blocks.
    while (t.done < kChars && t.odd < kOddLimit) {
        long want = kChars - t.done;
        if (want > kBlock) want = kBlock;
        if (!read_some(t, buf, want)) break;
    }
    expect_end(t, buf);
    sys_close(kRd);
    reap_peer(t);
}

bool report(const char *name, const Tally &t, long total) {
    const bool ok = t.done == total && t.odd == 0 && t.wrong == 0 && t.peer == 0;
    uputs("pipewin: ");
    uputs(name);
    uputs(ok ? " ok: " : " NOT ok: ");
    uputdec(t.done);
    uputs(" of ");
    uputdec(total);
    uputs(" bytes in order, ");
    uputdec(t.odd);
    uputs(" calls came back without reading");
    if (t.odd != 0) {
        uputs(" (the first returned ");
        uputdec(t.odd_value);
        uputs(" at byte ");
        uputdec(t.odd_at);
        uputs(")");
    }
    uputs(", ");
    uputdec(t.wrong);
    uputs(" wrong bytes, peer status ");
    uputdec(t.peer);
    uputs("\n");
    return ok;
}

} // namespace

extern "C" [[noreturn]] void _start() {
    char buf[kBlock];
    long helpers[kHelpers];
    for (long h = 0; h < kHelpers; ++h) {
        helpers[h] = sys_fork();
        if (helpers[h] == 0) helper();
    }

    bool ok = true;
    {
        Tally t;
        stage_bytes(t, buf);
        ok = report("bytes ", t, kSingles) && ok;
    }
    {
        Tally t;
        stage_blocks(t, buf);
        ok = report("blocks", t, kBlocks * kBlock) && ok;
    }
    {
        Tally t;
        stage_putc(t, buf);
        ok = report("putc  ", t, kChars) && ok;
    }

    for (long h = 0; h < kHelpers; ++h) {
        if (helpers[h] > 0) sys_kill(helpers[h], SIGKILL);
    }
    for (long h = 0; h < kHelpers; ++h) {
        if (helpers[h] > 0) sys_wait(nullptr);
    }

    uputs(ok ? "PIPEWIN PASS\n" : "PIPEWIN FAIL\n");
    sys_exit(ok ? 0 : 1);
}
