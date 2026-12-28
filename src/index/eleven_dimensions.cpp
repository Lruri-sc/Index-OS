#include "index/eleven_dimensions.hpp"

namespace index {
namespace {

uint32_t height_of(const Vma *v) { return v != nullptr ? v->height : 0; }
uint64_t room_of(const Vma *v) { return v != nullptr ? v->room : 0; }

// How many bytes below `v` others may have: down to the mapping before it, and a stack wants to be
// left some room to grow into.
uint64_t gap_below(const Vma *v) {
    const uint64_t gap = v->start - (v->before != nullptr ? v->before->end : 0);
    if (v->kind != VmaKind::Stack) return gap;
    return gap > kStackGap ? gap - kStackGap : 0;
}

// What `v` knows about those that hang from it.
void weigh(Vma *v) {
    const Vma *const lower = v->below[0], *const higher = v->below[1];
    v->height = static_cast<uint8_t>(1 + (height_of(lower) > height_of(higher) ? height_of(lower) : height_of(higher)));
    uint64_t room = gap_below(v);
    if (room_of(lower) > room) room = room_of(lower);
    if (room_of(higher) > room) room = room_of(higher);
    v->room = room;
}

// The next one behind `v` that has `len` free bytes below it.
Vma *next_wide(Vma *v, uint64_t len) {
    if (room_of(v->below[1]) >= len) {
        for (v = v->below[1];;) {
            if (room_of(v->below[0]) >= len) v = v->below[0];
            else if (gap_below(v) >= len) return v;
            else v = v->below[1];
        }
    }
    for (;;) {
        while (v->up != nullptr && v->up->below[1] == v) v = v->up;
        v = v->up;
        if (v == nullptr || gap_below(v) >= len) return v;
        if (room_of(v->below[1]) >= len) return next_wide(v, len);
    }
}

// The next `n` from `next` on, as a tree.
Vma *tree_of(Vma *&next, uint32_t n) {
    if (n == 0) return nullptr;
    Vma *const lower = tree_of(next, n / 2), *const v = next;
    next = v->after;
    v->below[0] = lower;
    v->below[1] = tree_of(next, n - n / 2 - 1);
    for (Vma *b : v->below)
        if (b != nullptr) b->up = v;
    weigh(v);
    return v;
}

} // namespace

Vma *Mappings::at(uint64_t va) const {
    if (seen != nullptr && seen->start <= va && va < seen->end) return seen;
    Vma *found = nullptr;
    for (Vma *v = root; v != nullptr;) {
        if (v->end <= va) {
            v = v->below[1];
            continue;
        }
        found = v;
        if (v->start <= va) {
            seen = v;
            break;
        }
        v = v->below[0];
    }
    return found;
}

uint64_t Mappings::gap(uint64_t from, uint64_t len, uint64_t top) const {
    if (len == 0 || from > top || len > top - from) return 0;
    uint64_t at = from;
    Vma *v = this->at(from);
    if (v != nullptr && v->start <= from) {
        at = v->end;
        v = v->after;
    }
    if (v != nullptr && gap_below(v) >= len) { // (`from` may lie in the middle of it)
        const uint64_t low = v->before != nullptr ? v->before->end : 0;
        if (low + gap_below(v) >= at + len) return at <= top - len ? at : 0;
    }
    if (v != nullptr) {
        v = next_wide(v, len);
        at = v != nullptr ? v->before->end : last->end;
    }
    return at <= top - len ? at : 0;
}

// The pointer that leads to `v`.
Vma *&Mappings::link(Vma *v) { return v->up == nullptr ? root : v->up->below[v->up->below[1] == v ? 1 : 0]; }

void Mappings::weight(const Vma &v, uint64_t sign) {
    const uint64_t n = (v.end - v.start) * sign;
    bytes += n;
    if (bytes > most) most = bytes;
    if (vma_is_data(v.kind, v.prot)) data += n;
    if (v.kind == VmaKind::Stack) stack += n;
    else if ((v.prot & (kVmaProtW | kVmaProtX)) == kVmaProtX) code += n;
    if ((v.flags & kVmaLocked) != 0) locked += n;
}

// The one that hangs from `v` on that side gets above it.
void Mappings::turn(Vma *v, int side) {
    Vma *const u = v->below[side], *const between = u->below[1 - side];
    link(v) = u;
    u->up = v->up;
    v->up = u;
    u->below[1 - side] = v;
    v->below[side] = between;
    if (between != nullptr) between->up = v;
    weigh(v);
    weigh(u);
}

// Something has changed at `v`: all above it hear of it, and the tree is balanced again.
void Mappings::mend(Vma *v) {
    for (; v != nullptr; v = v->up) {
        weigh(v);
        const uint32_t lower = height_of(v->below[0]), higher = height_of(v->below[1]);
        if (lower <= higher + 1 && higher <= lower + 1) continue;
        const int side = higher > lower ? 1 : 0;
        Vma *const u = v->below[side];
        if (height_of(u->below[1 - side]) > height_of(u->below[side])) turn(u, 1 - side);
        turn(v, side);
        v = v->up;
    }
}

void Mappings::neighbours(Vma *v, Vma *before, Vma *after) {
    v->before = before;
    v->after = after;
    (before != nullptr ? before->after : first) = v;
    (after != nullptr ? after->before : last) = v;
    ++count;
    weight(*v, 1);
}

void Mappings::put(Vma *v) {
    Vma *const after = at(v->start), *const before = after != nullptr ? after->before : last;
    neighbours(v, before, after);
    // Of two neighbours one always has nothing on the side where the other is.
    v->below[0] = v->below[1] = nullptr;
    if (before != nullptr && before->below[1] == nullptr) {
        v->up = before;
        before->below[1] = v;
    } else {
        v->up = after;
        (after != nullptr ? after->below[0] : root) = v;
    }
    mend(v); // and on its way up it comes by `after`, which has less room below it now
}

void Mappings::take(Vma *v) {
    Vma *const after = v->after;
    (v->before != nullptr ? v->before->after : first) = after;
    (after != nullptr ? after->before : last) = v->before;
    --count;
    weight(*v, ~0ull);
    if (seen == v) seen = nullptr;

    Vma *in = v->below[0], *from = v->up; // what comes into its place; and from where on upwards the tree has changed
    if (v->below[1] != nullptr) {
        // The lowest of the higher ones, which has nothing lower hanging from it.
        in = from = after;
        if (in->up != v) {
            from = in->up;
            from->below[0] = in->below[1];
            if (in->below[1] != nullptr) in->below[1]->up = from;
            in->below[1] = v->below[1];
            in->below[1]->up = in;
        }
        in->below[0] = v->below[0];
        if (in->below[0] != nullptr) in->below[0]->up = in;
    }
    link(v) = in;
    if (in != nullptr) in->up = v->up;
    mend(from); // (this, too, comes by `after`, which has more room below it now)
}

void Mappings::resize(Vma *v, uint64_t start, uint64_t end) {
    const bool lower = start != v->start, upper = end != v->end;
    weight(*v, ~0ull);
    v->start = start;
    v->end = end;
    weight(*v, 1);
    if (lower) mend(v);
    if (upper && v->after != nullptr) mend(v->after);
}

void Mappings::change(Vma *v, VmaKind kind, uint8_t prot, uint8_t flags) {
    weight(*v, ~0ull);
    const bool room = (kind == VmaKind::Stack) != (v->kind == VmaKind::Stack);
    v->kind = kind;
    v->prot = prot;
    v->flags = flags;
    weight(*v, 1);
    if (room) mend(v);
}

void Mappings::append(Vma *v) { neighbours(v, last, nullptr); }

void Mappings::grow() {
    Vma *next = first;
    root = tree_of(next, count);
    if (root != nullptr) root->up = nullptr;
}

} // namespace index
