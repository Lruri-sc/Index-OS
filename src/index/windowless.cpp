#include "index/windowless.hpp"

#include "index/aiwass.hpp"
#include "index/anti_skill.hpp"

namespace index {

namespace {
constexpr uint32_t kLineBits = 8;
int g_lines[1u << kLineBits]; // the first pipe of each, plus one; Aiwass::next goes on
AntiSkill g_fifo_lock{};

int &line_of(const LateranHandle &h) { return g_lines[((h.id * 2 + h.fs) * 0x9E3779B1u) >> (32 - kLineBits)]; }
} // namespace

int windowless_open(const LateranHandle &h, bool read_end, bool write_end, const PipeMaker &by) {
    bool kept = false;
    const uint64_t flags = anti_skill_lock_irqsave(g_fifo_lock);
    int &line = line_of(h);
    int idx = line - 1;
    while (idx >= 0 && !(aiwass_at(idx)->file == h)) idx = aiwass_at(idx)->next;
    if (idx < 0 && (idx = aiwass_create_named(by)) >= 0) {
        Aiwass &p = *aiwass_at(idx);
        p.file = h;
        p.next = line - 1;
        line = idx + 1;
        kept = true;
    }
    if (idx >= 0) aiwass_open(idx, read_end, write_end);
    anti_skill_unlock_irqrestore(g_fifo_lock, flags);
    // (Outside the lock: a file that has no name any more may go with its pin.)
    if (!kept) lateran_handle_close(h);
    return idx;
}

void windowless_pipe_closed(int pipe_idx) {
    LateranHandle file;
    int next = -1;
    const uint64_t flags = anti_skill_lock_irqsave(g_fifo_lock);
    if (aiwass_named_gone(pipe_idx, &file, &next)) {
        if (int &line = line_of(file); line == pipe_idx + 1) {
            line = next + 1;
        } else {
            int at = line - 1;
            while (aiwass_at(at)->next != pipe_idx) at = aiwass_at(at)->next;
            aiwass_at(at)->next = next;
        }
    }
    anti_skill_unlock_irqrestore(g_fifo_lock, flags);
    if (file.fs != 0) lateran_handle_close(file);
}

bool windowless_file(int pipe_idx, LateranHandle *out) {
    *out = {};
    if (!aiwass_is_named(pipe_idx)) return false;
    const uint64_t flags = anti_skill_lock_irqsave(g_fifo_lock);
    if (aiwass_is_named(pipe_idx)) *out = aiwass_at(pipe_idx)->file;
    anti_skill_unlock_irqrestore(g_fifo_lock, flags);
    return lateran_handle_dup(*out);
}

} // namespace index
