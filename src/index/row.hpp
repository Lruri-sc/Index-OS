#pragma once

namespace index {

// Things that stand in a line, the one that has come first in front. Each has a place for its
// neighbours, one for every line it can be in: to come and to go is a matter of two pointers.
template <typename T> struct Beside {
    T *before = nullptr, *after = nullptr;
};
template <typename T> struct Row {
    T *first = nullptr, *last = nullptr;
};
template <auto At, typename T> void row_add(Row<T> &row, T &t) {
    (t.*At).before = row.last;
    (t.*At).after = nullptr;
    (row.last != nullptr ? (row.last->*At).after : row.first) = &t;
    row.last = &t;
}
template <auto At, typename T> void row_add_first(Row<T> &row, T &t) {
    (t.*At).before = nullptr;
    (t.*At).after = row.first;
    (row.first != nullptr ? (row.first->*At).before : row.last) = &t;
    row.first = &t;
}
// (It has to be in this one.)
template <auto At, typename T> void row_drop(Row<T> &row, T &t) {
    const Beside<T> was = t.*At;
    (was.before != nullptr ? (was.before->*At).after : row.first) = was.after;
    (was.after != nullptr ? (was.after->*At).before : row.last) = was.before;
    t.*At = {};
}

} // namespace index
