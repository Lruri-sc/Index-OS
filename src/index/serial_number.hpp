#pragma once

#include <stdint.h>

#include "index/row.hpp"

namespace index {

// [SerialNumber] (検体番号: the Sisters have no names. One is 10032, another 19090, and that is all
// that anybody calls them by.) The numbers of tasks.
//
// A task is called by a number, and it depends on who calls by which one: every pid namespace has
// numbers of its own, and a task has one in the namespace that it was made in, and one in each of
// those around that. All of these together are a `Number`. The task goes by it; so does the
// process of which it is the first thread; and a process group and a session go by the number of
// the process that has founded them, also when that one is long gone. As long as anybody goes by
// it, its digits are given to nobody else.
//
// Whoever wants to remember a process for longer than they hold the lock -- a terminal the group
// in its foreground, a socket who is at the other end, a semaphore who changed it last -- holds the
// Number and does not write down the digits. When all that went by it are gone it leads to nobody,
// and if somebody has the same digits by then, that is another Number.
//
// All of this is g_esper_lock's, but for holding and letting go, and for reading the digits of a
// Number that one holds: those never change.

struct Esper;
struct Group;
struct Number;

// Which digits lead to which Number: a tree with 64 branches at every node, as high as it has to
// be for the highest number in it.
class NumberTable {
    struct Node {
        uint64_t there = 0, full = 0; // the branches that have something in them, and those that have no room
        void *at[64] = {};
    };
    Node *root_ = nullptr;
    uint32_t height_ = 0;

    static bool put_in(Node *&node, uint32_t h, uint32_t n, Number *what);
    static void take_from(Node *&node, uint32_t h, uint32_t n);
    static Number *first_in(const Node &node, uint32_t h, uint32_t from, uint32_t *n);
    static uint32_t free_in(const Node &node, uint32_t h, uint32_t from);

public:
    static constexpr uint32_t kNone = ~0u;
    Number *find(uint32_t n) const;
    Number *next(uint32_t from, uint32_t *n) const; // the first one from `from` on, and its number
    uint32_t free(uint32_t from) const;             // the lowest from there on that leads to nobody
    bool put(uint32_t n, Number *what);             // false: there is no memory for it
    void take(uint32_t n);
};

constexpr uint32_t kSpacesDeep = 32; // (as with Linux) so many pid namespaces inside each other

struct NumberSpace {
    uint32_t refs = 1;            // Numbers that were made in it, spaces inside, and who sends children there (atomic)
    uint32_t level = 0;           // how deep it lies; 0: that is the machine's
    uint32_t id = 0;              // as /proc/<pid>/ns/pid shows it
    NumberSpace *above = nullptr; // what it lies in
    NumberTable table;
    uint32_t last = 0;            // the digits that were given last
    uint32_t count = 0;           // how many are given now
    uint32_t processes = 0;       // how many processes with a number in it are not over yet
    Group *first = nullptr;       // the process that has number 1. It takes in the orphans, and
    bool closed = false;          // when it ends the others are ended, and nobody comes in any more
};

struct Number {
    uint32_t refs = 1;          // who remembers it; one is for its digits, as long as they are given (atomic)
    uint32_t level = 0;         // of the space it was made in: `at` has one more than that
    Esper *task = nullptr;      // who goes by it,
    Group *process = nullptr;   // the process that does,
    Row<Group> group, session;  // and whose process group and whose session it is
    bool given = true;
    struct At {
        uint32_t n = 0;
        NumberSpace *space = nullptr;
    } at[1]; // at[0] is what it is called on the whole machine
};

NumberSpace &number_root();
// A space within `above`, held by the caller (0). -28 (-ENOSPC): that would be too deep; -12: no memory.
NumberSpace *number_space_new(NumberSpace &above, int *no);
void number_space_hold(NumberSpace &s);
void number_space_drop(NumberSpace *s); // (nullptr is nothing)

// For somebody new in there: digits in that space and in all around it. Nobody goes by them yet (0).
// -11 (-EAGAIN): all are given; -12: there is no memory, or the space is closed.
Number *number_new_locked(NumberSpace &in, int *no);
// Somebody goes by it no longer: if nobody does, others can have the digits.
void number_left_locked(Number &n);
Number *number_hold(Number *n); // (nullptr is nothing)
void number_drop(Number *n);

// One that is held for as long as this is there. (Not on the stack of a call that goes to sleep: nobody comes
// back there to let go of it. And before the first one is put into memory just taken that has to be
// cleared, for what is there is let go of.)
class NumberRef {
    Number *n_ = nullptr;

public:
    NumberRef() = default;
    explicit NumberRef(Number *n) : n_(number_hold(n)) {}
    NumberRef(const NumberRef &o) : n_(number_hold(o.n_)) {}
    NumberRef &operator=(const NumberRef &o) {
        Number *const was = n_;
        n_ = number_hold(o.n_);
        number_drop(was);
        return *this;
    }
    ~NumberRef() { number_drop(n_); }
    Number *get() const { return n_; }
    Number *operator->() const { return n_; }
    explicit operator bool() const { return n_ != nullptr; }
    bool operator==(const NumberRef &o) const { return n_ == o.n_; }
    uint32_t seen(const Esper *who) const;                      // what `who` calls it (esper.hpp); 0: nobody, or not to be seen from there
    uint32_t machine() const { return n_ != nullptr ? n_->at[0].n : 0; } // and what it is called on the whole machine
};

// What it is called in there; 0: it cannot be seen from there.
uint32_t number_in(const Number *n, const NumberSpace &there);
Number *number_find_locked(const NumberSpace &there, uint32_t n);
Number *number_next_locked(const NumberSpace &there, uint32_t from, uint32_t *n);

// kernel.pid_max: digits stay below that. (301 to 4194304)
uint32_t number_max();
bool number_set_max(uint32_t max);

} // namespace index
