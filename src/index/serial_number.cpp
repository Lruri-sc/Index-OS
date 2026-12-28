#include "index/serial_number.hpp"

#include "index/dark_matter.hpp"

namespace index {

// ---- the tree --------------------------------------------------------------------------------
namespace {
constexpr uint32_t kBits = 6;
constexpr uint32_t branch(uint32_t n, uint32_t h) { return n >> (kBits * h) & 63u; }
constexpr uint64_t bit(uint32_t i) { return 1ull << i; }
// The first branch from `i` on whose bit is set; 64: none.
uint32_t first_bit(uint64_t bits, uint32_t i) {
    const uint64_t left = i < 64 ? bits >> i << i : 0;
    return left != 0 ? static_cast<uint32_t>(__builtin_ctzll(left)) : 64;
}
} // namespace

Number *NumberTable::find(uint32_t n) const {
    if (height_ == 0 || n >> (kBits * height_) != 0) return nullptr;
    const Node *node = root_;
    for (uint32_t h = height_ - 1; h != 0 && node != nullptr; --h) node = static_cast<const Node *>(node->at[branch(n, h)]);
    return node != nullptr ? static_cast<Number *>(node->at[branch(n, 0)]) : nullptr;
}

Number *NumberTable::first_in(const Node &node, uint32_t h, uint32_t from, uint32_t *n) {
    for (uint32_t i = first_bit(node.there, branch(from, h)); i < 64; i = first_bit(node.there, i + 1)) {
        if (i != branch(from, h)) from = 0;
        Number *what = static_cast<Number *>(node.at[i]);
        if (h == 0) *n = i;
        else what = first_in(*static_cast<const Node *>(node.at[i]), h - 1, from, n);
        if (what == nullptr) continue;
        *n |= h != 0 ? i << (kBits * h) : 0;
        return what;
    }
    return nullptr;
}
Number *NumberTable::next(uint32_t from, uint32_t *n) const {
    if (height_ == 0 || from >> (kBits * height_) != 0) return nullptr;
    return first_in(*root_, height_ - 1, from, n);
}

// (Of the numbers below this node, which has room or not.)
uint32_t NumberTable::free_in(const Node &node, uint32_t h, uint32_t from) {
    for (uint32_t i = first_bit(~node.full, branch(from, h)); i < 64; i = first_bit(~node.full, i + 1)) {
        if (i != branch(from, h)) from = 0;
        const uint32_t rest = from & ((1u << (kBits * h)) - 1), base = i << (kBits * h);
        if (h == 0) return i;
        if (node.at[i] == nullptr) return base | rest;
        if (const uint32_t n = free_in(*static_cast<const Node *>(node.at[i]), h - 1, rest); n != kNone) return base | n;
    }
    return kNone;
}
uint32_t NumberTable::free(uint32_t from) const {
    const uint32_t size = height_ == 0 ? 0 : 1u << (kBits * height_);
    if (from >= size) return from;
    const uint32_t n = free_in(*root_, height_ - 1, from);
    return n != kNone ? n : size;
}

bool NumberTable::put_in(Node *&node, uint32_t h, uint32_t n, Number *what) {
    Node *it = node;
    if (it == nullptr) {
        it = static_cast<Node *>(dark_matter_alloc(sizeof(Node)));
        if (it == nullptr) return false;
        *it = Node{};
    }
    const uint32_t i = branch(n, h);
    bool full = true;
    if (h == 0) {
        it->at[i] = what;
    } else {
        Node *below = static_cast<Node *>(it->at[i]);
        if (!put_in(below, h - 1, n, what)) {
            if (node == nullptr) dark_matter_free(it);
            return false;
        }
        it->at[i] = below;
        full = below->full == ~0ull;
    }
    it->there |= bit(i);
    if (full) it->full |= bit(i);
    node = it;
    return true;
}
bool NumberTable::put(uint32_t n, Number *what) {
    for (; height_ == 0 || n >> (kBits * height_) != 0; ++height_) {
        if (root_ == nullptr) continue;
        Node *const top = static_cast<Node *>(dark_matter_alloc(sizeof(Node)));
        if (top == nullptr) return false;
        *top = Node{};
        top->at[0] = root_;
        top->there = 1;
        top->full = root_->full == ~0ull ? 1 : 0;
        root_ = top;
    }
    if (put_in(root_, height_ - 1, n, what)) return true;
    if (root_ == nullptr) height_ = 0;
    return false;
}

void NumberTable::take_from(Node *&node, uint32_t h, uint32_t n) {
    const uint32_t i = branch(n, h);
    Node *below = nullptr;
    if (h != 0) {
        below = static_cast<Node *>(node->at[i]);
        take_from(below, h - 1, n);
    }
    node->at[i] = below;
    node->full &= ~bit(i);
    if (below != nullptr) return;
    node->there &= ~bit(i);
    if (node->there != 0) return;
    dark_matter_free(node);
    node = nullptr;
}
void NumberTable::take(uint32_t n) {
    take_from(root_, height_ - 1, n);
    if (root_ == nullptr) height_ = 0;
}

// ---- spaces ------------------------------------------------------------------------------------
namespace {
NumberSpace g_root;
uint32_t g_max = 32768;
uint32_t g_space_ids = 0;
constexpr uint32_t kReserved = 300; // the first ones are given once, to those that begin with the machine
} // namespace

NumberSpace &number_root() { return g_root; }

NumberSpace *number_space_new(NumberSpace &above, int *no) {
    *no = -28; // -ENOSPC
    if (above.level + 1 > kSpacesDeep) return nullptr;
    *no = -12;
    auto *const s = static_cast<NumberSpace *>(dark_matter_alloc(sizeof(NumberSpace)));
    if (s == nullptr) return nullptr;
    *s = NumberSpace{};
    s->level = above.level + 1;
    s->id = __atomic_add_fetch(&g_space_ids, 1, __ATOMIC_RELAXED);
    s->above = &above;
    number_space_hold(above);
    *no = 0;
    return s;
}
void number_space_hold(NumberSpace &s) { __atomic_fetch_add(&s.refs, 1, __ATOMIC_RELAXED); }
void number_space_drop(NumberSpace *s) {
    // (With the last one nothing is in its table, and nobody can come to it any more.)
    while (s != nullptr && __atomic_sub_fetch(&s->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        NumberSpace *const above = s->above;
        dark_matter_free(s);
        s = above;
    }
}

uint32_t number_max() { return __atomic_load_n(&g_max, __ATOMIC_RELAXED); }
bool number_set_max(uint32_t max) {
    if (max <= kReserved || max > 4194304) return false;
    __atomic_store_n(&g_max, max, __ATOMIC_RELAXED);
    return true;
}

// ---- numbers -------------------------------------------------------------------------------------
namespace {
// After the last one comes the next, and after the highest it begins again: who has had a number is
// not mistaken for who gets it so soon. 0: they are all given.
uint32_t next_digits(const NumberSpace &s) {
    const uint32_t max = number_max(), least = s.last >= kReserved ? kReserved : 1;
    const uint32_t from = s.last + 1 > least ? s.last + 1 : least;
    uint32_t n = s.table.free(from);
    if (n >= max && from > least) n = s.table.free(least);
    return n < max ? n : 0;
}
void take_back_locked(Number &n, uint32_t from) {
    for (uint32_t i = from; i <= n.level; ++i) {
        n.at[i].space->table.take(n.at[i].n);
        --n.at[i].space->count;
    }
}
} // namespace

Number *number_new_locked(NumberSpace &in, int *no) {
    *no = -12; // -ENOMEM
    if (in.closed) return nullptr;
    auto *const n = static_cast<Number *>(dark_matter_alloc(sizeof(Number) + in.level * sizeof(Number::At)));
    if (n == nullptr) return nullptr;
    *n = Number{};
    n->level = in.level;
    uint32_t missing = in.level + 1;
    for (NumberSpace *s = &in; s != nullptr; s = s->above, --missing) {
        const uint32_t digits = next_digits(*s);
        if (digits == 0) *no = -11; // -EAGAIN
        if (digits == 0 || !s->table.put(digits, n)) break;
        n->at[s->level] = {digits, s};
        s->last = digits;
        ++s->count;
    }
    if (missing != 0) {
        take_back_locked(*n, missing);
        dark_matter_free(n);
        if (in.count == 0 && in.level != 0) in.last = 0; // (nobody has come yet, and the first is to be number 1. Linux alloc_pid(): PIDNS_ADDING)
        return nullptr;
    }
    number_space_hold(in);
    *no = 0;
    return n;
}

void number_left_locked(Number &n) {
    if (!n.given || n.task != nullptr || n.process != nullptr || n.group.first != nullptr || n.session.first != nullptr) return;
    n.given = false;
    take_back_locked(n, 0);
    number_drop(&n);
}

Number *number_hold(Number *n) {
    if (n != nullptr) __atomic_fetch_add(&n->refs, 1, __ATOMIC_RELAXED);
    return n;
}
void number_drop(Number *n) {
    if (n == nullptr || __atomic_sub_fetch(&n->refs, 1, __ATOMIC_ACQ_REL) != 0) return;
    NumberSpace *const made_in = n->at[n->level].space;
    dark_matter_free(n);
    number_space_drop(made_in);
}

uint32_t number_in(const Number *n, const NumberSpace &there) {
    return n != nullptr && there.level <= n->level && n->at[there.level].space == &there ? n->at[there.level].n : 0;
}
Number *number_find_locked(const NumberSpace &there, uint32_t n) { return there.table.find(n); }
Number *number_next_locked(const NumberSpace &there, uint32_t from, uint32_t *n) { return there.table.next(from, n); }

} // namespace index
