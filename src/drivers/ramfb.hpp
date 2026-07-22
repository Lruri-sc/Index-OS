#pragma once
#include "drivers/artificial_heaven_canvas.hpp"

namespace index::drivers {

// Set up a QEMU `ramfb` framebuffer via the fw_cfg device and fill `out` with the
// resulting canvas. Returns false if fw_cfg has no etc/ramfb entry (no -device
// ramfb) or the DMA failed. Lets Index draw to a graphical display on a direct
// `-kernel` boot (no firmware-provided simple-framebuffer needed). Goal #5.
bool ramfb_init(ArtificialHeavenCanvas *out);

// Render the kernel console banner + a few text lines onto the canvas (a tiny
// built-in 8x8 font) so the display shows text, not just the Index glyph.
void canvas_console_banner(const ArtificialHeavenCanvas &canvas);

// /dev/fb0 geometry + physical base for the fbdev ioctls + EL0 mmap. Returns
// false if ramfb was never set up. Goal #5 follow-on: userspace graphics.
bool ramfb_info(uint64_t *pa, uint32_t *w, uint32_t *h, uint32_t *stride);

// Continuous framebuffer text console. canvas_putc mirrors one console char onto
// the screen (cursor + scroll); it no-ops until canvas_console_enable() turns it
// on (after the boot banner). The serial console's putc calls canvas_putc.
void canvas_putc(char c);
void canvas_console_enable();

} // namespace index::drivers
