#include "index/aiwass.hpp"

#include "index/cabinet.hpp"
#include "index/imaginary_number_district.hpp"
#include "index/kinuhata.hpp" // PollStamp
#include "index/ledger.hpp"

namespace index {

namespace {

Cabinet<Aiwass, kMostPipes> g_pipes;
AntiSkill g_pipes_lock{}; // who has which number. (a leaf, but for memory)

Aiwass *pipe(int idx) {
    Aiwass *const p = g_pipes.at(idx);
    return p != nullptr && __atomic_load_n(&p->live, __ATOMIC_ACQUIRE) ? p : nullptr;
}
uint32_t load(const uint32_t &v) { return __atomic_load_n(&v, __ATOMIC_ACQUIRE); }
void one_more(uint32_t &v) { __atomic_add_fetch(&v, 1, __ATOMIC_ACQ_REL); }

int make(const PipeMaker &by, bool named) {
    uint32_t pages = kPipeRoom / PipeSpool::kPage;
    if (!ledger_take(by.payer, Good::pipe_pages, pages, by.privileged ? ~0ull : kPipeUserPages)) {
        pages = 2; // (Linux PIPE_MIN_DEF_BUFFERS)
        if (!ledger_take(by.payer, Good::pipe_pages, pages, ~0ull)) return named ? -12 : -23;
    }
    const uint64_t flags = anti_skill_lock_irqsave(g_pipes_lock);
    const int idx = g_pipes.take();
    if (idx >= 0) {
        Aiwass &p = *g_pipes.at(idx);
        p.named = named;
        p.uid = by.uid;
        p.gid = by.gid;
        p.payer = by.payer;
        p.paid = pages;
        p.room = pages * PipeSpool::kPage;
        p.read_refs = p.write_refs = p.r_opens = p.w_opens = named ? 0 : 1;
        __atomic_store_n(&p.live, true, __ATOMIC_RELEASE);
    }
    anti_skill_unlock_irqrestore(g_pipes_lock, flags);
    if (idx >= 0) return idx;
    ledger_give(by.payer, Good::pipe_pages, pages);
    return named ? -12 : -23; // (What pipe() says, and what an open() of a FIFO.)
}

// If nobody has it any more: what it was is given back, and its number is free. (By now it may be another's: who has let
// go of an end knows nothing of the pipe any more but what this finds out under the lock.)
bool gone(int idx, bool named, LateranHandle *file = nullptr, int *next = nullptr) {
    PipeSpool rest;
    uint32_t payer = 0, paid = 0;
    const uint64_t flags = anti_skill_lock_irqsave(g_pipes_lock);
    Aiwass *const p = pipe(idx);
    const bool is = p != nullptr && p->named == named && load(p->read_refs) == 0 && load(p->write_refs) == 0 && load(p->closing) == 0;
    if (is) {
        rest = p->bytes;
        payer = p->payer;
        paid = p->paid;
        if (file != nullptr) *file = p->file;
        if (next != nullptr) *next = p->next;
        g_pipes.leave(idx);
    }
    anti_skill_unlock_irqrestore(g_pipes_lock, flags);
    if (is) {
        rest.empty();
        ledger_give(payer, Good::pipe_pages, paid);
    }
    return is;
}

// The one definition of "a write of `len` bytes has to wait": it is full, or the write is one that has to arrive whole
// and does not fit. The write refuses on exactly this, and the second look before the sleep asks exactly this. If the
// look said "go" while the write refused, its caller would go round and round with interrupts masked; if it said "wait"
// while the write went through, the writer would sleep beside a pipe that has room, for the reader who made it has
// already been and found nobody asleep.
bool must_wait(const Aiwass &p, uint32_t avail, uint64_t len) {
    return avail >= p.room || (len <= kAiwassPipeBuf && p.room - avail < len);
}

} // namespace

int aiwass_create(const PipeMaker &by) { return make(by, false); }
int aiwass_create_named(const PipeMaker &by) { return make(by, true); }
Aiwass *aiwass_at(int idx) { return pipe(idx); }

bool aiwass_is_named(int idx) {
    const Aiwass *const p = pipe(idx);
    return p != nullptr && p->named;
}
void aiwass_open(int idx, bool read_end, bool write_end) {
    Aiwass *const p = pipe(idx);
    if (p == nullptr) return;
    if (read_end) {
        one_more(p->read_refs);
        one_more(p->r_opens);
    }
    if (write_end) {
        one_more(p->write_refs);
        one_more(p->w_opens);
    }
}
bool aiwass_named_gone(int idx, LateranHandle *file, int *next) { return gone(idx, true, file, next); }

uint32_t aiwass_refs(int idx, bool write_end) {
    const Aiwass *const p = pipe(idx);
    return p == nullptr ? 0 : load(write_end ? p->write_refs : p->read_refs);
}
uint32_t aiwass_opens(int idx, bool write_end) {
    const Aiwass *const p = pipe(idx);
    return p == nullptr ? 0 : load(write_end ? p->w_opens : p->r_opens);
}
void aiwass_inc_read(int idx) {
    if (Aiwass *const p = pipe(idx)) one_more(p->read_refs);
}
void aiwass_inc_write(int idx) {
    if (Aiwass *const p = pipe(idx)) one_more(p->write_refs);
}
bool aiwass_close(int idx, bool write_end) {
    Aiwass *const p = pipe(idx);
    if (p == nullptr) return false;
    one_more(p->closing);
    if (__atomic_sub_fetch(write_end ? &p->write_refs : &p->read_refs, 1, __ATOMIC_ACQ_REL) == 0) return true;
    aiwass_closed(idx);
    return false;
}
void aiwass_closed(int idx) {
    if (__atomic_sub_fetch(&g_pipes.at(idx)->closing, 1, __ATOMIC_ACQ_REL) == 0) (void)gone(idx, false);
}

int64_t aiwass_read(int idx, char *dst, uint64_t len) {
    Aiwass *const p = pipe(idx);
    if (p == nullptr || dst == nullptr) return kAiwassBrokenPipe;
    const uint64_t flags = anti_skill_lock_irqsave(p->lock);
    const uint32_t there = load(p->avail);
    int64_t r = load(p->write_refs) == 0 ? 0 : kAiwassWouldBlock;
    if (there != 0) {
        const uint32_t n = len < there ? static_cast<uint32_t>(len) : there, from = p->head;
        p->bytes.get(from, reinterpret_cast<uint8_t *>(dst), n);
        p->head = from + n;
        __atomic_store_n(&p->avail, there - n, __ATOMIC_RELEASE);
        p->bytes.let_go(from, from + n, n != there);
        if (p->room - there < kAiwassPipeBuf && p->room - (there - n) >= kAiwassPipeBuf) ++p->space;
        r = n;
    }
    anti_skill_unlock_irqrestore(p->lock, flags);
    return r;
}

int64_t aiwass_write(int idx, const char *src, uint64_t len, bool part) {
    Aiwass *const p = pipe(idx);
    if (p == nullptr || src == nullptr || load(p->read_refs) == 0) return kAiwassBrokenPipe;
    const uint64_t flags = anti_skill_lock_irqsave(p->lock);
    const uint32_t there = load(p->avail);
    int64_t r = kAiwassWouldBlock;
    if (!must_wait(*p, there, len)) {
        const uint32_t room = p->room - there, n = len < room ? static_cast<uint32_t>(len) : room, at = p->head + there;
        const uint32_t done = p->bytes.make_room(p->room, p->head, at) ? p->bytes.put(at, reinterpret_cast<const uint8_t *>(src), n) : 0;
        if (done == 0 || (done < n && (!part || len <= kAiwassPipeBuf))) {
            r = -12; // there is no memory. (Nothing of it can be seen. What pages it has got stay, for the next time.)
        } else {
            __atomic_store_n(&p->avail, there + done, __ATOMIC_RELEASE);
            ++p->arrivals;
            r = done;
        }
    }
    anti_skill_unlock_irqrestore(p->lock, flags);
    return r;
}

bool aiwass_readable(int idx) {
    const Aiwass *const p = pipe(idx);
    return p == nullptr || load(p->avail) != 0 || load(p->write_refs) == 0;
}
uint32_t aiwass_waiting(int idx) {
    const Aiwass *const p = pipe(idx);
    return p == nullptr ? 0 : load(p->avail);
}
bool aiwass_write_ready(int idx, uint64_t len) {
    const Aiwass *const p = pipe(idx);
    return p == nullptr || load(p->read_refs) == 0 || !must_wait(*p, load(p->avail), len);
}

// Unlike the two above this says why (Linux pipe_poll): POLLIN while there is something, POLLHUP when no write end is
// left; POLLOUT while a write of PIPE_BUF would go through, POLLERR when no read end is left. A reader who came before
// any writer has nothing hung up on it until one has been there (`seen`).
uint32_t aiwass_poll(int idx, bool write_end, uint32_t seen, PollStamp *stamp) {
    Aiwass *const p = pipe(idx);
    if (p == nullptr) return write_end ? 0x8u : 0x10u;
    const uint64_t flags = stamp != nullptr ? anti_skill_lock_irqsave(p->lock) : 0;
    const bool alone = load(write_end ? p->read_refs : p->write_refs) == 0; // (first: what a writer who has gone left is there)
    const uint32_t there = load(p->avail);
    const bool room = there <= p->room && p->room - there >= kAiwassPipeBuf;
    if (stamp != nullptr) {
        if (write_end) stamp->output = p->space;
        else stamp->input = p->arrivals;
        anti_skill_unlock_irqrestore(p->lock, flags);
    }
    if (!write_end) return (there != 0 ? 0x1u : 0u) | (alone && load(p->w_opens) != seen ? 0x10u : 0u);
    return (room || alone ? 0x4u : 0u) | (alone ? 0x8u : 0u);
}

uint32_t aiwass_room(int idx) {
    const Aiwass *const p = pipe(idx);
    return p == nullptr ? 0 : load(p->room);
}
// (Linux pipe_set_size. Making one smaller is always allowed, as long as what is in it has room.)
int64_t aiwass_set_room(int idx, uint32_t asked, bool resource, bool privileged) {
    if (asked > 1u << 31) return -22;
    uint32_t size = PipeSpool::kPage;
    while (size < asked) size *= 2;
    const uint32_t pages = size / PipeSpool::kPage;
    Aiwass *const p = pipe(idx);
    if (p == nullptr) return -9;
    const uint64_t flags = anti_skill_lock_irqsave(p->lock);
    const uint32_t there = load(p->avail), before = p->room;
    int64_t r = size;
    if (size > before && size > kPipeMostRoom && !resource) r = -1; // -EPERM
    else if (there > size) r = -16;                                 // -EBUSY
    else if (pages > p->paid && !ledger_take(p->payer, Good::pipe_pages, pages - p->paid, privileged ? ~0ull : kPipeUserPages)) r = -1;
    else if (!p->bytes.make_room(size, p->head, p->head + there)) {
        if (pages > p->paid) ledger_give(p->payer, Good::pipe_pages, pages - p->paid);
        r = -12;
    } else {
        if (pages < p->paid) ledger_give(p->payer, Good::pipe_pages, p->paid - pages);
        p->paid = pages;
        __atomic_store_n(&p->room, size, __ATOMIC_RELEASE);
        if (before - there < kAiwassPipeBuf && size - there >= kAiwassPipeBuf) ++p->space;
    }
    anti_skill_unlock_irqrestore(p->lock, flags);
    return r;
}

uint32_t aiwass_live() { return g_pipes.count(); }
void aiwass_report() {
    using namespace imaginary_number_district;
    writeln("Aiwass pipes:");
    for (int i = -1; (i = g_pipes.next(i + 1)) >= 0;) {
        const Aiwass &p = *g_pipes.at(i);
        write("  ["); dec(static_cast<uint64_t>(i));
        write("] avail="); dec(load(p.avail));
        write(" rrefs="); dec(load(p.read_refs));
        write(" wrefs="); dec(load(p.write_refs));
        writeln("");
    }
}

} // namespace index
