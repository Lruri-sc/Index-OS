#pragma once

#include <stdint.h>

#include "index/item.hpp"
#include "index/lateran.hpp"
#include "index/serial_number.hpp"

namespace index {

struct Genten;
struct PollStamp;
struct INChannel;
struct Parcel;

// ImaginaryNumberChannel: AF_UNIX sockets. The Imaginary Number District is the kernel's console
// boundary; the Channels living inside it are how processes in that district talk to one another
// without going through the network.
//
//   Stream  SOCK_STREAM     a connection that carries bytes
//   Packet  SOCK_SEQPACKET  a connection that carries messages
//   Dgram   SOCK_DGRAM      messages, each for whom it is addressed to
//
// A socket with a path is found by the file that bind() makes for it. That is a name in a
// directory like others: it can be given other permissions, renamed, linked and removed, and it
// stays when the socket is closed. Who connects or sends to it needs write permission. The
// system-call layer walks the paths; here a file is its LateranHandle.
// A name that begins with a zero byte ("abstract") is no file. Each network namespace has
// its own of these, for each type of socket.
//
// What is sent becomes a Parcel, made out of the sender's memory, and lies in the receiver's
// queue until it is read; the bytes of a stream are cut into such pieces. It counts at its
// SENDER, with the memory that it takes (Linux: skb->truesize), and whoever has SO_SNDBUF of
// that lying about waits. Besides, a datagram socket that hears many takes no more than eleven
// at a time. So a queue is as long as those who fill it can pay for, and nothing is reserved
// for one that is empty.
//
// There are as many sockets as are needed, twice as many as open files at the most. One keeps
// its number (Genten::sock_idx) as long as somebody holds it: its open file, the listener that
// it waits at, one whose peer it is, a message of its that nobody has read. So one that has been
// closed still tells its name to who asks for it. (Linux net/unix/af_unix.c)

constexpr uint32_t kMostChannels = 262144;
constexpr uint32_t kChannelPathCap = 108;       // sun_path
constexpr uint32_t kChannelRoom = 212992;       // SO_SNDBUF and SO_RCVBUF to begin with (net.core.wmem_default),
constexpr uint32_t kChannelMostRoom = 212992;   // and what may be asked for (wmem_max): there is twice that then
constexpr uint32_t kChannelQueue = 10;          // net.unix.max_dgram_qlen: one more than that lies there
constexpr uint32_t kChannelMostListen = 4096;   // net.core.somaxconn
constexpr uint32_t kChannelMostFds = 253;       // in one message (SCM_MAX_FD)

// SO_PEERCRED: who is at the other end. Recorded once, from the process that
// makes the connection -- listen() for what a client sees, connect() for what
// the accepted end sees, socketpair() for both ends -- and never updated: a
// later setuid(), exec or exit of that process does not change the answer.
// The ids are the initial namespace's; the reader translates them into its own.
struct PeerCred {
    NumberRef process;                      // nobody: none has been recorded
    uint32_t euid = 0, egid = 0;
    uint32_t group_count = 0;               // the supplementary groups (SO_PEERGROUPS)
    uint32_t groups[32] = {};
};
// SCM_CREDENTIALS: who has written a message. Likewise. (To begin with: nobody has said so.)
struct ChannelCred {
    NumberRef process;
    uint32_t uid = UINT32_MAX, gid = UINT32_MAX;
    bool operator==(const ChannelCred &) const = default;
};

// The caller's side of a message: where its bytes come from, or go to. `reach`: may the next `n`
// of them be touched? It is asked before anything is moved. `move`: they are, to or from `here`;
// false if somebody has taken them away meanwhile.
struct ChannelHand {
    void *with;
    bool (*reach)(void *with, uint32_t n);
    bool (*move)(void *with, uint8_t *here, uint32_t n);
};

// One that has been found. It keeps its number as long as this is there (but it may be closed all
// the same): nobody sleeps with one. What a sleeper keeps in mind is a ChannelWho.
struct ChannelWho {
    int idx = -1;
    uint32_t serial = 0; // which of all that have had this number
};
class ChannelHold {
    INChannel *c_ = nullptr;

public:
    ChannelHold() = default;
    ~ChannelHold() { release(); }
    ChannelHold(const ChannelHold &) = delete;
    ChannelHold &operator=(const ChannelHold &) = delete;
    void take(INChannel *c) { release(); c_ = c; } // (what holds it goes along)
    void release();
    INChannel *get() const { return c_; }
    ChannelWho who() const;
};

// ---- making one, and its name ----
// type: SOCK_STREAM 1, SOCK_DGRAM 2 or SOCK_SEQPACKET 5; net_ns: the caller's. Its number, or
// -23 (-ENFILE), -12. The one who gets it has it open: inc_close() when nobody has any more.
int inc_socket(uint8_t type, int net_ns);
// Two, connected to each other. 0, or as above.
int inc_socketpair(int out[2], uint8_t type, int net_ns, const PeerCred &self);
void inc_close(int idx);
uint8_t inc_type(int idx);
// The mode of the file that bind() will make (fchmod, fstat).
void inc_set_mode(int idx, uint32_t mode);
uint32_t inc_mode(int idx);
// Give the socket a name: 0, or -22: it has one, -98: somebody has it. `file` and `mount`:
// the file of that name, just made (the caller has the file systems' lock; the
// socket takes hold of both). null: `name` is abstract. inc_autobind: a free abstract
// name, if it has none (and, with `asked`, only if it wants to know who writes to it: then those
// want to know who it is). -28: there is none. inc_named: it has one.
int64_t inc_bind(int idx, const char *name, uint32_t len, const LateranHandle *file, uint16_t mount);
int64_t inc_autobind(int idx, bool asked);
bool inc_named(int idx);
// Who has that file, or that abstract name (in the network namespace of the socket `asker`)? 0,
// -111: nobody (or nobody any more), -91: a socket of another type than `asker` has the file.
int64_t inc_find_file(int asker, const LateranHandle &file, ChannelHold *who);
int64_t inc_find_name(int asker, const char *name, uint32_t len, ChannelHold *who);
// getsockname / getpeername; length 0: that one has no name. -107: no peer.
int64_t inc_name(int idx, bool peer, char out[kChannelPathCap], uint32_t *len);

// ---- connections ----
// `self` is the calling process: what a client that connects will see. Calling it again on a
// listening socket changes the backlog and records the new caller. 0, -95: it has no connections,
// -22: it has no name, or is connected.
int64_t inc_listen(int idx, uint32_t backlog, const PeerCred &self);
bool inc_listening(int idx);
// Take one connection off a listener's queue: the accepted end, -11: none is there, -22: none
// will be (it is no listener; or shut down: that is for who would wait), or its error.
int inc_try_accept(int idx, bool waits);
bool inc_accept_ready(int idx); // would that return something but -11?
// Connect a stream or packet socket to a listener. 0, -11: its queue is full (accept()
// rings {channel_room, it}, inc_room_ready is the last look before the sleep), -111: it
// does not listen, -106: connected already, -22: this socket listens itself, -23, -12.
// A datagram socket sends there from now on and hears nobody else; what came from the one
// it was connected to before is dropped. -1: that one is connected to somebody else.
// kChannelGone: it was closed since it was found. Whoever found it looks again.
constexpr int64_t kChannelGone = -116; // (-ESTALE; no system call returns it)
int64_t inc_connect(int idx, const ChannelHold &who, const PeerCred &self);
// Is there a place in the queue of that one, or need nobody wait for one any more?
bool inc_room_ready(const ChannelWho &who);
// connect(AF_UNSPEC) on a datagram socket: it is connected to nobody any more.
void inc_disconnect(int idx);
bool inc_connected(int idx);    // a stream or packet socket, also one whose peer has been closed
PeerCred inc_peer_cred(int idx);
// shutdown(): how = 0 (SHUT_RD), 1 (SHUT_WR), 2 (both). A connection ends that direction for both
// ends: after SHUT_WR the peer reads end-of-file and may go on sending; after SHUT_RD its sends fail.
int64_t inc_shutdown(int idx, int how);

// ---- sending ----
// What goes along with a message besides its bytes.
struct ChannelLoad {
    Genten **fds = nullptr; // SCM_RIGHTS: open files, with a reference to each, in a piece of the heap. A send
    uint32_t nfds = 0;      // that has made a message out of them has taken all of it; else inc_unload().
    bool told = false;      // SCM_CREDENTIALS has been given:
    ChannelCred cred;       // who says that it writes; or, if either end wants to know,
    ChannelCred self;       // who does
    uint32_t payer = 0;     // whose descriptors in flight they are,
    uint64_t may = 0;       // and how many there may be already
};
void inc_unload(ChannelLoad &load);
// How far a call has come that writes into a stream.
enum class Stretch : uint8_t {
    first,  // it begins, and is asked about the connection, too
    again,  // it has waited, and nothing has gone yet
    behind, // something has: an error is left for the next call
};
// The next piece of `len` bytes, never waiting: how long it was (0: there are none), or -11 (inc_send_ready
// is the last look of who lies down for {channel, idx}), -107: it was never connected, its error, -32:
// nothing goes there any more, -109: too many descriptors are in flight, -14, -105.
int64_t inc_stream_send(int idx, uint64_t len, const ChannelHand &from, ChannelLoad &load, Stretch so_far);
bool inc_send_ready(int idx);
// A message, in two steps. What `idx` is asked first: 0, or (a packet socket) its error, -107.
int64_t inc_message_begin(int idx);
// It is made: null and *no as above, or -107: it is to go to whom the socket is connected to (`named`
// is false), and there is nobody, -90: longer than SO_SNDBUF ever lets one be.
Parcel *inc_message_make(int idx, bool named, uint64_t len, const ChannelHand &from, ChannelLoad &load, int64_t *no);
void inc_message_drop(Parcel *p);
// And goes to `dst` (null, and always from a packet socket: to the one it is connected to). It is there:
// how long it was. Else the caller still has it, and: kChannelGone: `dst` is, look again; -111: the one it was
// connected to is, and it is connected to nobody any more; -1: that one is connected to somebody
// else; -32: it receives nothing any more; -11: its queue is full, and *who says whose
// (inc_room_ready, {channel_room, who}). If the caller does not wait for that, the socket itself is
// told when there is room again.
int64_t inc_message_send(int idx, const ChannelHold *dst, Parcel *p, bool waits, ChannelWho *who);

// ---- receiving ----
struct ChannelTake {
    bool peek = false;      // MSG_PEEK: everything stays where it is
    bool behind = false;    // there are bytes already: an error is left for the next call
    // out
    bool last = false;      // (a stream) what follows is not for this call
    bool ended = false;     // nothing will come any more
    bool knows = false;     // `cred` says who has written it. (In a stream also in: who wrote what is there already.
    ChannelCred cred;       // What somebody else has written is not put behind it.)
    Genten **fds = nullptr; // the descriptors that came along, now the caller's (as in ChannelLoad)
    uint32_t nfds = 0;
    uint64_t when = 0;      // when it came, if the socket wants to know: ns since 1970
    // (a message's)
    uint64_t length = 0;    // how long it is, however much there was room for
    char from[kChannelPathCap];
    uint32_t from_len = 0;  // 0 = its sender has no name
};
// Up to `cap` bytes out of a stream, never waiting: how many, 0 also for its end, -11: there is
// nothing yet, -22: it was never connected, its error (-104 once if the other end was closed
// with bytes of this one unread), -14: there is no place for them, and they stay.
int64_t inc_stream_recv(int idx, uint64_t cap, const ChannelHand &to, ChannelTake *take);
// One MESSAGE, never waiting: the bytes given (what does not fit is gone, `length` tells), or -11,
// its error, -107: a packet socket without a connection, -14: and the message is gone.
int64_t inc_message_recv(int idx, uint64_t cap, const ChannelHand &to, ChannelTake *take);
// Would either return something but -11? The last look before a sleep on {channel, idx}: of who takes
// it, and of who only peeks at what comes behind SO_PEEK_OFF.
bool inc_recv_ready(int idx);
bool inc_peek_ready(int idx);
uint32_t inc_low_water(int idx); // SO_RCVLOWAT

// ---- the rest ----
uint32_t inc_poll(int idx, PollStamp *stamp = nullptr);
int64_t inc_queued(int idx);     // FIONREAD: the bytes there are (of a datagram socket, in its next message). -22: a listener
uint32_t inc_outstanding(int idx); // SIOCOUTQ: what its messages take that nobody has read
int32_t inc_take_error(int idx); // SO_ERROR
void inc_fail(int idx, uint8_t error); // for the next call
// The options of SOL_SOCKET. `rights`: CAP_NET_ADMIN 1, CAP_NET_RAW 2. get: how many bytes there are of it.
int64_t inc_set(int idx, int level, int name, const uint8_t *value, uint32_t len, uint32_t rights);
int64_t inc_get(int idx, int level, int name, uint8_t *value, uint32_t len);
bool inc_wants_cred(int idx);    // SO_PASSCRED
uint8_t inc_wants_when(int idx); // SO_TIMESTAMP 29, SO_TIMESTAMPNS 35, or 63, 64: by which name it was asked for. 0: not
// A reference to the open file of a socket is gone, and `left` are there. If all of these lie in
// queues of unix sockets, nobody may be able to get at any of them any more: a socket in its own
// queue, or two in each other's. Then the queues are emptied. (genten_drop)
void inc_one_less(int idx, uint32_t left);

void inc_report();
// For /proc/net/unix: the first one from `from` on, -1: there is none; and what there is to tell
// about it. false: it has gone, or is not of that network namespace.
struct ChannelSeen {
    uint32_t holds, path_len, fds;
    bool listening, connected, opened;
    uint8_t type;
    char path[kChannelPathCap];
};
int inc_next(int from);
bool inc_look(int idx, int net_ns, ChannelSeen *s); // net_ns -1: whichever

} // namespace index
