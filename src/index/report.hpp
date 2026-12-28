#pragma once

#include <stdint.h>

namespace index {

// A text that the kernel puts together for a program to read: what a file of /proc says. It
// lies in pages of its own, one behind the other: it may be of any length, and no stretch of
// the kernel's heap has to be free for it.
class Report {
  public:
    Report() = default;
    ~Report() { let_go(first); }
    Report(const Report &) = delete;
    Report &operator=(const Report &) = delete;

    void put(char c);
    void put(const char *text);
    void put(const char *bytes, uint64_t n);
    // printf(), as much of it as is needed here: %c %s %d %u %x %X %o %%, with l and ll, a
    // width (or * for it), and the flags - and 0.
    void say(const char *format, ...) __attribute__((format(printf, 2, 3)));
    // Spaces up to column `to` of the line that began when length() was `line`.
    void column(uint64_t line, uint64_t to);

    uint64_t length() const { return n; }
    bool whole() const { return !lost; } // false: there was no memory for all of it

    // The text without this object. It is a chain of pages then, which whoever has it lets
    // go. `n` bytes at the most from byte `from` on; how many there were.
    uint64_t keep();
    static uint64_t copy(uint64_t first, uint64_t length, uint64_t from, char *to, uint64_t n);
    static void let_go(uint64_t first);

  private:
    void number(uint64_t v, bool minus, uint32_t base, const char *digits, uint32_t width, bool left, bool zeros);
    uint64_t first = 0, last = 0; // pages, by their physical address
    uint64_t n = 0;
    bool lost = false;
};

} // namespace index
