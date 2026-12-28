#pragma once

#include <stdint.h>

#include "index/esper.hpp"

namespace index {

// [Shorthand] 速記原典, a grimoire written in haste, to be read once: what a program is
// given when it starts. Its arguments, its environment and the name it was called by are
// written down here while the memory of the old program is still there, in the order in
// which they lie at the top of the new one's stack.
//
// As much as Linux takes: a quarter of RLIMIT_STACK, but 128 KiB at least and 6 MiB at
// most, for the texts and the pointers to them together; and 128 KiB for one text.
class Shorthand {
  public:
    explicit Shorthand(Esper *task) : e(task) {}
    ~Shorthand();
    Shorthand(const Shorthand &) = delete;
    Shorthand &operator=(const Shorthand &) = delete;

    // Two lists of pointers, each with a null behind the last one (or none at all, 0), in
    // the memory of the task; `name`: what the program is called by (AT_EXECFN). 0,
    // -EFAULT, -E2BIG or -ENOMEM.
    int64_t take(uint64_t argv, uint64_t envp, const char *name);
    // The same with texts of the kernel's own.
    int64_t take(const char *const *argv, uint32_t n, const char *const *envp, uint32_t m, const char *name);
    // It is a script: `interpreter` is started in its place, which gets its own name, the
    // argument (if there is one) and the script's name in place of the first argument.
    int64_t script(const char *interpreter, const char *argument, const char *called);

    // How much of the stack all of it takes, with `pairs` of the auxiliary vector.
    uint64_t size(uint32_t pairs) const { return count * kPage + (argc + envc + 4ull + 2 * (pairs + kOwnPairs)) * 8 + 16; }
    // Writes it to the stack of the task, the end of which is `top`: the stack pointer that
    // the program starts with. 0: there is no memory for it.
    uint64_t write(uint64_t top, const uint64_t (*aux)[2], uint32_t pairs);

  private:
    static constexpr uint64_t kPage = 4096, kOneText = 32 * kPage;
    static constexpr uint32_t kOwnPairs = 4; // of the auxiliary vector: those that point to texts, and its end
    struct Reader;
    int64_t begin(uint64_t n, uint64_t m);
    int64_t text(Reader *user, uint64_t from); // one more, up to its zero; no `user`: it is the kernel's
    int64_t finish(const char *name);
    char *room(uint64_t *bytes);
    bool bytes(const void *from, uint32_t n);
    char *at(uint64_t place) const;
    uint64_t after(uint64_t place) const; // where the text behind the one there begins

    // Places are bytes from the beginning of the first page. That one is kept for what
    // scripts put in front; the texts begin with the second.
    Esper *const e;
    uint64_t *pages = nullptr;
    uint32_t count = 0, most = 0;
    uint32_t argc = 0, envc = 0;
    uint64_t left = 0; // what may still be taken
    uint64_t first = kPage, end = kPage;
    uint64_t arguments_end = 0, environment_end = 0, name_at = 0, platform_at = 0, random_at = 0;
};

} // namespace index
