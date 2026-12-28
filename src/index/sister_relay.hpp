#pragma once

#include <stdint.h>

#include "index/anti_skill.hpp"
#include "index/serial_number.hpp"

namespace index {

struct PollStamp;

// SisterRelay: a Pty pair (master + slave) in kernel memory.
//
// In the Sisters Network the clones forward signals brain-to-brain without
// a physical wire; here the same metaphor names the in-kernel pty layer
// that ferries bytes between a controlling process (master end) and a
// program running on what looks to it like a real tty (slave end).  Used
// by terminal multiplexers, ssh-style remote shells, and anything wanting
// an extra TTY-like channel.

// As many as Linux gives (/proc/sys/kernel/pty/max). Each has its rings for as long as it is there.
constexpr uint32_t kMostRelays = 4096;
// One more, which nobody opens at /dev/ptmx: the serial line. Its master is the UART. What
// arrives there goes through the same line discipline, and what is printed goes straight
// out, so there is always room (imaginary_number_district.cpp).
constexpr int kConsoleRelay = static_cast<int>(kMostRelays);
constexpr uint32_t kRelayRingBytes = 4096;
constexpr uint32_t kRelayTermiosBytes = 64;

struct RelayOwner { uint32_t uid = 0, gid = 0, mode = 0600; };
struct RelaySize { uint16_t rows = 24, cols = 80, xpixel = 0, ypixel = 0; }; // struct winsize
// Who sits there: a session, and which of its process groups is in the foreground.
struct RelaySeat { NumberRef session, front; };

struct SisterRelay {
    uint16_t master_refs = 0;
    uint16_t slave_refs = 0;
    bool slave_locked = true; // POSIX: openpt+unlockpt before open slave
    bool slave_ever_opened = false; // master_read only signals EOF if a slave
                                    // was actually opened and then fully closed

    // master -> slave: slave reads from here
    uint8_t *m2s = nullptr; // (the first of the five that lie one behind the other)
    uint32_t m2s_head = 0, m2s_tail = 0, m2s_avail = 0;
    // N_TTY canonical mode: a delimiter bit per slot, a readable prefix
    // through the last delimiter, and an editable suffix in the SAME ring.
    // Only a marked zero is EOF. A raw -> canonical push preserves even
    // a trailing NUL. All of this state belongs to the shared tty.
    uint8_t *m2s_end = nullptr;
    uint32_t m2s_committed = 0, m2s_eofs = 0;
    bool m2s_push = false, m2s_literal = false;
    // Output stops are per endpoint. A slave TCOOFF also prevents an
    // incoming START or IXANY from overriding the explicit stop.
    bool master_stopped = false, stopped = false, tco_stopped = false;
    // slave -> master: master reads from here
    uint8_t *s2m = nullptr;
    uint32_t s2m_head = 0, s2m_tail = 0, s2m_avail = 0;
    // Like N_TTY, defer echo when output is full. This is not extra
    // write space for the slave. Delimiters keep display operations whole.
    uint8_t *echo = nullptr, *echo_end = nullptr;
    uint32_t echo_head = 0, echo_tail = 0, echo_avail = 0;
    uint32_t column = 0, canon_column = 0;
    // Serializes the head/tail index RMW + the free/avail space snapshot in
    // put()/get() so a pty fd shared by fork()/SCM_RIGHTS (>1 holder on the same
    // ring end) can't tear an index or double-read/overrun the ring. Held ONLY
    // around the copy loop, never across a wake/park -> no nesting with
    // g_esper_lock. Uncontended (single-cycle) on the 1-master/1-slave SSH hot
    // path. The actual lock lies beside this body, so that clearing it away
    // can never reset a lock while another core is leaving its critical
    // section.
    // [WD] cumulative byte counters for the pty-output-forwarding diagnosis:
    // s2m_w = bytes published to the master (including echoes and CRs);
    // s2m_r = bytes the master read. s2m_w>0 && s2m_r==0 == tty
    // produced output but sshd never read it (forwarding lost-wakeup).
    uint64_t s2m_w = 0, s2m_r = 0;
    // A new input publication, including a change of the read threshold.
    uint64_t m2s_epoch = 0, m2s_space = 0, s2m_space = 0;

    // Slave-side TTY state.  36 bytes match the termios blob we hand to
    // TCGETS/TCSETS; the extra room is padding for future fields.
    uint8_t termios[kRelayTermiosBytes] = {};
    RelaySize size;
    RelaySeat seat;
    // The serial line is hung up at the end of a session (a pty goes with its master side):
    // a descriptor opened before leads nowhere then (Fd::era), so that nothing left behind
    // reads what the next one types at the login prompt.
    uint32_t era = 0;
    RelayOwner owner;
};

// Before the first process: the serial line is a terminal from now on.
void sr_begin();
int sr_alloc(); // -12, or -28 (-ENOSPC): there are kMostRelays
uint32_t sr_count();
int sr_next(int from); // the first pty with this number or a higher one, -1: there is none
int sr_open_slave(int idx);
// Whose terminal it is, and what others may do with it: what the inode of /dev/pts/N says.
// Reads it into `now`, then sets it. False: there is no such terminal.
bool sr_owner(int idx, RelayOwner *now, const RelayOwner *set = nullptr);
// Who sits there. Reads it into `now`, then sets it. False: there is no such terminal.
bool sr_seat(int idx, RelaySeat *now, const RelaySeat *set = nullptr);
bool sr_sits(int idx, const Number *session); // is it this one?
// The terminal of this session, wherever it is; `open`: with a reference to its slave
// side (/dev/tty); `leave`: the session gives it up in the same moment, and `was` says who sat
// there. -1: it has no terminal.
int sr_of_session(const Number *session, bool open, RelaySeat *was = nullptr, bool leave = false);
uint32_t sr_era(int idx);
void sr_hang_up(int idx); // g_esper_lock may be held; the caller wakes who waits here
// The local modes: what the line discipline is asked before it is written to (TOSTOP).
uint32_t sr_modes(int idx);
// How large it is. The group in the foreground hears of a change (SIGWINCH).
bool sr_size(int idx, RelaySize *now, const RelaySize *set = nullptr);
bool sr_set_slave_locked(int idx, bool locked);
bool sr_slave_locked(int idx);
bool sr_get_termios(int idx, uint8_t *out, uint32_t len);
bool sr_set_termios(int idx, const uint8_t *in, uint32_t len, bool flush_input);
int sr_flow(int idx, bool master, uint64_t action);
int sr_queued(int idx, bool master);
bool sr_flush_input(int idx, bool master);

// Both take what fits and return the count of INPUT bytes accepted. When
// nothing fits: -11 (-EAGAIN) -- never 0 for a non-empty buffer; the caller
// (fd_write_dispatch) hands EAGAIN to a non-blocking writer and puts a
// blocking one to sleep. A slave whose master is gone: -5 (-EIO).
int64_t sr_master_write(int idx, const uint8_t *buf, uint32_t len);
int64_t sr_slave_write(int idx, const uint8_t *buf, uint32_t len);
// "Would that write return at once?" -- the second look of a writer about to
// sleep: the same question the write itself asks (room for a byte; the slave
// asks for two, a newline may become CR LF), or the pty / its master is gone
// and the write will say so.
bool sr_master_write_ready(int idx);
bool sr_slave_write_ready(int idx);
int64_t sr_master_try_read(int idx, uint8_t *buf, uint32_t cap, bool *peer_gone);
bool sr_slave_has_input(int idx);
// finished distinguishes an empty EOF record or hangup from waiting for
// input. A vector can ask for the next record's length before consuming it
// so that user-address validation stays outside the relay lock.
int64_t sr_slave_try_read(int idx, uint8_t *buf, uint32_t cap, bool *finished,
                          uint32_t *need = nullptr);

// poll/epoll readiness masks (POLLIN 0x1 / POLLOUT 0x4 / POLLHUP 0x10).
uint32_t sr_poll_master(int idx, PollStamp *stamp = nullptr);
uint32_t sr_poll_slave(int idx, PollStamp *stamp = nullptr);

void sr_close_master(int idx);
void sr_close_slave(int idx);
void sr_master_inc_ref(int idx);
void sr_slave_inc_ref(int idx);

bool sr_unlock(int idx);

// [WD] Dump every in-use relay's ring fill + refs. s2m_avail answers the key
// question for the pty hang: did the shell actually write its prompt (s2m>0,
// so the master side / sshd lost the wakeup) or not (s2m==0, shell-side hang)?
void sr_report();

} // namespace index
