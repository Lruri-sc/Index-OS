#include "index/report.hpp"

#include <stdarg.h>

#include "index/personal_reality_v2.hpp" // teleport_high_alias()
#include "index/teleport.hpp"
#include "index/tree_diagram.hpp"

namespace index {
namespace {

struct Page {
    uint64_t next;
    char text[4096 - sizeof(uint64_t)];
};
static_assert(sizeof(Page) == 4096, "a page is what the allocator gives");
constexpr uint64_t kText = sizeof(Page::text);

Page *page_at(uint64_t pa) { return reinterpret_cast<Page *>(teleport_high_alias(pa)); }

} // namespace

void Report::put(char c) {
    const uint64_t at = n % kText;
    if (at == 0 && !lost) {
        const uint64_t pa = tree_diagram_alloc_page();
        if (pa == 0) {
            lost = true;
            return;
        }
        page_at(pa)->next = 0;
        (last != 0 ? page_at(last)->next : first) = pa;
        last = pa;
    }
    if (lost) return;
    page_at(last)->text[at] = c;
    ++n;
}

void Report::put(const char *text) {
    while (*text != 0) put(*text++);
}

void Report::put(const char *bytes, uint64_t count) {
    for (uint64_t i = 0; i < count; ++i) put(bytes[i]);
}

void Report::column(uint64_t line, uint64_t to) {
    while (n - line < to && !lost) put(' ');
}

void Report::number(uint64_t v, bool minus, uint32_t base, const char *digits, uint32_t width, bool left, bool zeros) {
    char text[24];
    uint32_t k = 0;
    do text[k++] = digits[v % base]; while ((v /= base) != 0);
    uint32_t pad = k + (minus ? 1u : 0u);
    pad = pad < width ? width - pad : 0;
    if (!left && !zeros) for (; pad != 0; --pad) put(' ');
    if (minus) put('-');
    if (!left) for (; pad != 0; --pad) put('0');
    while (k != 0) put(text[--k]);
    for (; pad != 0; --pad) put(' ');
}

void Report::say(const char *format, ...) {
    va_list with;
    va_start(with, format);
    for (const char *f = format; *f != 0; ++f) {
        if (*f != '%') {
            put(*f);
            continue;
        }
        bool left = false, zeros = false, wide = false;
        for (++f; *f == '-' || *f == '0'; ++f) (*f == '-' ? left : zeros) = true;
        uint32_t width = 0;
        if (*f == '*') {
            width = static_cast<uint32_t>(va_arg(with, int));
            ++f;
        }
        for (; *f >= '0' && *f <= '9'; ++f) width = width * 10 + static_cast<uint32_t>(*f - '0');
        for (; *f == 'l'; ++f) wide = true; // (long and long long are the same here)
        if (*f == 'd') {
            const int64_t v = wide ? va_arg(with, long) : va_arg(with, int);
            number(v < 0 ? 0 - static_cast<uint64_t>(v) : static_cast<uint64_t>(v), v < 0, 10, "0123456789", width, left, zeros);
        } else if (*f == 'u' || *f == 'x' || *f == 'X' || *f == 'o') {
            const uint64_t v = wide ? va_arg(with, unsigned long) : va_arg(with, unsigned);
            number(v, false, *f == 'u' ? 10 : *f == 'o' ? 8 : 16, *f == 'X' ? "0123456789ABCDEF" : "0123456789abcdef", width, left, zeros);
        } else if (*f == 'c') {
            put(static_cast<char>(va_arg(with, int)));
        } else if (*f == 's') {
            const char *const s = va_arg(with, const char *);
            uint32_t len = 0;
            while (s[len] != 0) ++len;
            if (!left) for (uint32_t i = len; i < width; ++i) put(' ');
            put(s);
            if (left) for (uint32_t i = len; i < width; ++i) put(' ');
        } else if (*f == '%') {
            put('%');
        } else {
            break; // (the compiler has seen to it that there is no other)
        }
    }
    va_end(with);
}

uint64_t Report::keep() {
    const uint64_t mine = first;
    first = last = n = 0;
    return mine;
}

uint64_t Report::copy(uint64_t at, uint64_t length, uint64_t from, char *to, uint64_t count) {
    if (from >= length) return 0;
    if (count > length - from) count = length - from;
    for (uint64_t skip = from / kText; skip != 0 && at != 0; --skip) at = page_at(at)->next;
    uint64_t done = 0;
    for (uint64_t in = from % kText; done < count && at != 0; in = 0, at = page_at(at)->next) {
        const char *const text = page_at(at)->text;
        for (; in < kText && done < count; ++in) to[done++] = text[in];
    }
    return done;
}

void Report::let_go(uint64_t at) {
    while (at != 0) {
        const uint64_t next = page_at(at)->next;
        tree_diagram_free_page(at);
        at = next;
    }
}

} // namespace index
