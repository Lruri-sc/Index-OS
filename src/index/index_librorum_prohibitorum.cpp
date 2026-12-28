#include "index/index_librorum_prohibitorum.hpp"

#include "index/anti_skill.hpp"
#include "index/types.hpp"

namespace index {

namespace {
AntiSkill g_lock; // serializes the cursor across cores
} // namespace

void IndexLibrorumProhibitorum::init(const ArtificialHeaven &heaven, uint64_t kernel_end, uint64_t bytes) {
    for (uint32_t i = 0; i < heaven.memory_count && !ready; ++i) {
        const uint64_t base = heaven.memory[i].base, limit = base + heaven.memory[i].size;
        uint64_t at = align_up(base < kernel_end && kernel_end < limit ? kernel_end : base, kib(64));
        while (at < limit && limit - at >= bytes) {
            uint64_t on = 0; // behind something that is in the way
            const auto kept = [&](uint64_t from, uint64_t size) {
                if (size != 0 && from < at + bytes && at < from + size && from + size > on) on = from + size;
            };
            kept(heaven.dtb_addr, heaven.dtb_size);
            for (uint32_t k = 0; k < heaven.aim_field_count; ++k)
                kept(heaven.aim_diffusion_field[k].base, heaven.aim_diffusion_field[k].size);
            if (on != 0) {
                at = align_up(on, kib(64));
                continue;
            }
            start = current = at;
            end = at + bytes;
            ready = true;
            break;
        }
    }
}

void *IndexLibrorumProhibitorum::allocate(uint64_t bytes, uint64_t alignment) {
    if (!ready || alignment == 0) {
        return nullptr;
    }

    const uint64_t flags = anti_skill_lock_irqsave(g_lock);
    void *result = nullptr;
    const uint64_t next = align_up(current, alignment);
    const uint64_t after = next + bytes;
    if (after >= next && after <= end) {
        current = after;
        result = reinterpret_cast<void *>(next);
    }
    anti_skill_unlock_irqrestore(g_lock, flags);
    return result;
}

} // namespace index
