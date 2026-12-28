#pragma once

#include <stdint.h>

namespace index {

// Things of which one always wants the first: it is at hand. To put one in costs nothing, and to
// take one out about as many steps as it takes digits to write down how many there are. (A pairing
// heap.) An `N` has places for its neighbours in it -- `below`: the first of those that come after
// this one; `beside`: the next one of the same line; `back`: who has this one as one of the two --
// and before(a, b) says whether `a` comes first.
template <typename N> struct Pile {
    N *first = nullptr;

    void add(N &n) {
        n.below = n.beside = n.back = nullptr;
        first = first != nullptr ? join(first, &n) : &n;
    }
    // (It has to be in there.)
    void drop(N &n) {
        N *const rest = gather(n.below);
        if (&n == first) {
            first = rest;
        } else {
            (n.back->below == &n ? n.back->below : n.back->beside) = n.beside;
            if (n.beside != nullptr) n.beside->back = n.back;
            if (rest != nullptr) first = join(first, rest);
        }
        n.below = n.beside = n.back = nullptr;
    }

private:
    // One order out of two: the later one goes below the earlier one.
    static N *join(N *a, N *b) {
        if (N::before(*b, *a)) {
            N *const t = a;
            a = b;
            b = t;
        }
        b->beside = a->below;
        if (b->beside != nullptr) b->beside->back = b;
        b->back = a;
        a->below = b;
        a->beside = a->back = nullptr;
        return a;
    }
    // A line without the one it was below: two and two from the front, and then from the back.
    static N *gather(N *line) {
        N *pairs = nullptr;
        while (line != nullptr) {
            N *const a = line, *const b = a->beside;
            line = b != nullptr ? b->beside : nullptr;
            a->beside = a->back = nullptr;
            N *one = a;
            if (b != nullptr) {
                b->beside = b->back = nullptr;
                one = join(a, b);
            }
            one->beside = pairs;
            pairs = one;
        }
        N *all = nullptr;
        while (pairs != nullptr) {
            N *const next = pairs->beside;
            pairs->beside = pairs->back = nullptr;
            all = all != nullptr ? join(all, pairs) : pairs;
            pairs = next;
        }
        return all;
    }
};

// What is due, and when.
struct Date {
    uint64_t at = 0; // on the counter; 0: it is not in there
    Date *below = nullptr, *beside = nullptr, *back = nullptr;
    static bool before(const Date &a, const Date &b) { return a.at < b.at; }
};
struct Calendar {
    Pile<Date> dates;

    uint64_t first_at() const { return dates.first != nullptr ? dates.first->at : 0; } // 0: nothing is
    Date *first() const { return dates.first; }
    void add(Date &d, uint64_t at) {
        d.at = at;
        dates.add(d);
    }
    void drop(Date &d) {
        if (d.at == 0) return;
        dates.drop(d);
        d.at = 0;
    }
};

} // namespace index
