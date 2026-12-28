#include "drivers/ramfb.hpp"
#include "index/mmio.hpp"
#include "index/personal_reality_v2.hpp" // pr2_set_devfb_range
#include "index/teleport.hpp"            // kHighHalfBase (VA -> PA for the fb)

#include <stdint.h>

namespace index::drivers {
namespace {

// QEMU `virt` fw_cfg device (also present on UTM's virt machine). The selector
// register is big-endian; the DMA address register triggers a transfer on write.
constexpr uint64_t kFwCfgBase = 0x09020000ULL;
volatile uint8_t  *fwcfg_data() { return reinterpret_cast<volatile uint8_t  *>(kFwCfgBase + 0x00); }
volatile uint16_t *fwcfg_sel()  { return reinterpret_cast<volatile uint16_t *>(kFwCfgBase + 0x08); }
volatile uint64_t *fwcfg_dma()  { return reinterpret_cast<volatile uint64_t *>(kFwCfgBase + 0x10); }

constexpr uint16_t kFwCfgFileDir   = 0x0019;
constexpr uint32_t kDmaCtlSelect   = 0x08;
constexpr uint32_t kDmaCtlWrite    = 0x10;
constexpr uint32_t kDmaCtlError    = 0x01;
constexpr uint32_t kFourccXrgb8888 = 0x34325258; // 'XR24'

// 640x480 XRGB8888. A static framebuffer keeps it at a fixed guest-physical
// address that is identity-mapped at boot (VA == PA), which is what QEMU's
// ramfb DMA needs and what draw_index_glyph writes through.
constexpr uint32_t kW = 640, kH = 480, kBpp = 4;
alignas(4096) uint8_t g_fb[kW * kH * kBpp];
uint64_t g_fb_phys = 0; // guest-physical base of g_fb, captured pre-teleport

struct __attribute__((packed)) FwCfgDmaAccess { uint32_t control; uint32_t length; uint64_t address; };
struct __attribute__((packed)) RamfbCfg {
    uint64_t addr; uint32_t fourcc; uint32_t flags; uint32_t width; uint32_t height; uint32_t stride;
};

inline uint16_t bswap16(uint16_t v) { return static_cast<uint16_t>((v >> 8) | (v << 8)); }
inline uint32_t bswap32(uint32_t v) { return __builtin_bswap32(v); }
inline uint64_t bswap64(uint64_t v) { return __builtin_bswap64(v); }

void fwcfg_select(uint16_t key) { *fwcfg_sel() = bswap16(key); }
uint8_t  fwcfg_byte()  { return *fwcfg_data(); }
uint32_t fwcfg_be32()  { uint32_t v = 0; for (int i = 0; i < 4; ++i) v = (v << 8) | fwcfg_byte(); return v; }
uint16_t fwcfg_be16()  { uint16_t v = 0; for (int i = 0; i < 2; ++i) v = static_cast<uint16_t>((v << 8) | fwcfg_byte()); return v; }

// Find a fw_cfg file's selector key by name via FW_CFG_FILE_DIR.
int fwcfg_find(const char *name) {
    fwcfg_select(kFwCfgFileDir);
    const uint32_t count = fwcfg_be32();
    for (uint32_t i = 0; i < count; ++i) {
        fwcfg_be32();                       // size
        const uint16_t sel = fwcfg_be16();  // select key
        fwcfg_be16();                       // reserved
        char nm[57];
        for (int j = 0; j < 56; ++j) nm[j] = static_cast<char>(fwcfg_byte());
        nm[56] = 0;
        bool match = true;
        for (int j = 0;; ++j) {
            if (name[j] != nm[j]) { match = false; break; }
            if (name[j] == 0) break;
        }
        if (match) return sel;
    }
    return -1;
}

} // namespace

bool ramfb_init(ArtificialHeavenCanvas *out) {
    const int sel = fwcfg_find("etc/ramfb");
    if (sel < 0) return false; // no -device ramfb

    static RamfbCfg cfg;
    cfg.addr   = bswap64(reinterpret_cast<uint64_t>(g_fb));
    cfg.fourcc = bswap32(kFourccXrgb8888);
    cfg.flags  = 0;
    cfg.width  = bswap32(kW);
    cfg.height = bswap32(kH);
    cfg.stride = bswap32(kW * kBpp);

    static FwCfgDmaAccess dma;
    dma.control = bswap32((static_cast<uint32_t>(sel) << 16) | kDmaCtlWrite | kDmaCtlSelect);
    dma.length  = bswap32(sizeof(RamfbCfg));
    dma.address = bswap64(reinterpret_cast<uint64_t>(&cfg));

    asm volatile("dsb sy" ::: "memory");
    *fwcfg_dma() = bswap64(reinterpret_cast<uint64_t>(&dma));
    asm volatile("dsb sy" ::: "memory");

    if (bswap32(dma.control) & kDmaCtlError) return false;

    if (out) {
        out->base   = reinterpret_cast<uint64_t>(g_fb);
        out->width  = kW;
        out->height = kH;
        out->stride = kW * kBpp;
        out->valid  = true;
    }
    // Capture the framebuffer's GUEST-PHYSICAL address + geometry for /dev/fb0
    // (EL0 mmap) and shield its pages from the page-refcounter. Index is a
    // higher-half kernel, so g_fb's symbol is a high VA -- strip kHighHalfBase to
    // get the PA the page tables / QEMU ramfb actually use (== to_phys(g_fb)).
    g_fb_phys = reinterpret_cast<uint64_t>(g_fb) & ~kHighHalfBase;
    pr2_set_devfb_range(g_fb_phys, static_cast<uint64_t>(kW) * kH * kBpp);
    return true;
}

// /dev/fb0 geometry + physical base (for the fbdev ioctls + mmap). Returns false
// if ramfb was never set up (no -device ramfb).
bool ramfb_info(uint64_t *pa, uint32_t *w, uint32_t *h, uint32_t *stride) {
    if (g_fb_phys == 0) return false;
    if (pa) *pa = g_fb_phys;
    if (w) *w = kW;
    if (h) *h = kH;
    if (stride) *stride = kW * kBpp;
    return true;
}

namespace {
// A compact 8x8 bitmap font for the ASCII glyphs Index's banner needs. Each
// byte is one row (MSB = leftmost pixel). Only the printable subset is filled;
// unknown chars render blank.
struct Glyph { char c; uint8_t rows[8]; };
const Glyph kFont[] = {
    {'I', {0x3E,0x08,0x08,0x08,0x08,0x08,0x3E,0x00}},
    {'N', {0x42,0x62,0x52,0x4A,0x46,0x42,0x42,0x00}},
    {'D', {0x7C,0x42,0x42,0x42,0x42,0x42,0x7C,0x00}},
    {'E', {0x7E,0x40,0x40,0x7C,0x40,0x40,0x7E,0x00}},
    {'X', {0x42,0x24,0x18,0x18,0x18,0x24,0x42,0x00}},
    {'A', {0x18,0x24,0x42,0x7E,0x42,0x42,0x42,0x00}},
    {'L', {0x40,0x40,0x40,0x40,0x40,0x40,0x7E,0x00}},
    {'V', {0x42,0x42,0x42,0x42,0x24,0x18,0x18,0x00}},
    {'S', {0x3C,0x42,0x40,0x3C,0x02,0x42,0x3C,0x00}},
    {'G', {0x3C,0x42,0x40,0x4E,0x42,0x42,0x3C,0x00}},
    {'R', {0x7C,0x42,0x42,0x7C,0x48,0x44,0x42,0x00}},
    {'P', {0x7C,0x42,0x42,0x7C,0x40,0x40,0x40,0x00}},
    {'H', {0x42,0x42,0x42,0x7E,0x42,0x42,0x42,0x00}},
    {'C', {0x3C,0x42,0x40,0x40,0x40,0x42,0x3C,0x00}},
    {'B', {0x7C,0x42,0x42,0x7C,0x42,0x42,0x7C,0x00}},
    {'F', {0x7E,0x40,0x40,0x7C,0x40,0x40,0x40,0x00}},
    {'M', {0x42,0x66,0x5A,0x42,0x42,0x42,0x42,0x00}},
    {'O', {0x3C,0x42,0x42,0x42,0x42,0x42,0x3C,0x00}},
    {'T', {0xFE,0x10,0x10,0x10,0x10,0x10,0x10,0x00}},
    {'U', {0x42,0x42,0x42,0x42,0x42,0x42,0x3C,0x00}},
    {'W', {0x42,0x42,0x42,0x5A,0x5A,0x66,0x42,0x00}},
    {'Y', {0x42,0x42,0x24,0x18,0x18,0x18,0x18,0x00}},
    {'K', {0x42,0x44,0x48,0x70,0x48,0x44,0x42,0x00}},
    {'Z', {0x7E,0x04,0x08,0x10,0x20,0x40,0x7E,0x00}},
    {'J', {0x1E,0x04,0x04,0x04,0x44,0x44,0x38,0x00}},
    {'Q', {0x3C,0x42,0x42,0x42,0x4A,0x44,0x3A,0x00}},
    {':', {0x00,0x18,0x18,0x00,0x18,0x18,0x00,0x00}},
    {'.', {0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x00}},
    {'0', {0x3C,0x42,0x46,0x5A,0x62,0x42,0x3C,0x00}},
    {'1', {0x08,0x18,0x28,0x08,0x08,0x08,0x3E,0x00}},
    {'2', {0x3C,0x42,0x02,0x0C,0x30,0x40,0x7E,0x00}},
    {'3', {0x3C,0x42,0x02,0x1C,0x02,0x42,0x3C,0x00}},
    {'4', {0x04,0x0C,0x14,0x24,0x7E,0x04,0x04,0x00}},
    {'5', {0x7E,0x40,0x7C,0x02,0x02,0x42,0x3C,0x00}},
    {'6', {0x1C,0x20,0x40,0x7C,0x42,0x42,0x3C,0x00}},
    {'7', {0x7E,0x02,0x04,0x08,0x10,0x10,0x10,0x00}},
    {'8', {0x3C,0x42,0x42,0x3C,0x42,0x42,0x3C,0x00}},
    {'9', {0x3C,0x42,0x42,0x3E,0x02,0x04,0x38,0x00}},
    {'/', {0x02,0x04,0x08,0x10,0x20,0x40,0x00,0x00}},
    {'-', {0x00,0x00,0x00,0x7E,0x00,0x00,0x00,0x00}},
    {'_', {0x00,0x00,0x00,0x00,0x00,0x00,0x7E,0x00}},
    {'+', {0x00,0x08,0x08,0x3E,0x08,0x08,0x00,0x00}},
    {'=', {0x00,0x00,0x7E,0x00,0x7E,0x00,0x00,0x00}},
    {',', {0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x30}},
    {';', {0x00,0x18,0x18,0x00,0x18,0x18,0x30,0x00}},
    {'!', {0x18,0x18,0x18,0x18,0x00,0x18,0x18,0x00}},
    {'?', {0x3C,0x42,0x04,0x08,0x08,0x00,0x08,0x00}},
    {'(', {0x0C,0x10,0x20,0x20,0x20,0x10,0x0C,0x00}},
    {')', {0x30,0x08,0x04,0x04,0x04,0x08,0x30,0x00}},
    {'[', {0x1C,0x10,0x10,0x10,0x10,0x10,0x1C,0x00}},
    {']', {0x38,0x08,0x08,0x08,0x08,0x08,0x38,0x00}},
    {'#', {0x24,0x24,0x7E,0x24,0x7E,0x24,0x24,0x00}},
    {'*', {0x00,0x24,0x18,0x7E,0x18,0x24,0x00,0x00}},
    {'%', {0x62,0x64,0x08,0x10,0x26,0x46,0x00,0x00}},
    {'@', {0x3C,0x42,0x5A,0x5A,0x5C,0x40,0x3C,0x00}},
    {'>', {0x20,0x10,0x08,0x04,0x08,0x10,0x20,0x00}},
    {'<', {0x04,0x08,0x10,0x20,0x10,0x08,0x04,0x00}},
    {'\'',{0x18,0x18,0x10,0x00,0x00,0x00,0x00,0x00}},
    {' ', {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}},
};

const uint8_t *glyph_for(char c) {
    if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    for (const auto &g : kFont) if (g.c == c) return g.rows;
    return kFont[sizeof(kFont) / sizeof(kFont[0]) - 1].rows; // space
}

void draw_text(const ArtificialHeavenCanvas &cv, uint32_t px, uint32_t py,
               const char *s, uint32_t color, uint32_t scale) {
    auto *fb = reinterpret_cast<volatile uint32_t *>(cv.base | mmio::g_mmio_offset);
    const uint32_t wpr = cv.stride / 4;
    for (uint32_t i = 0; s[i]; ++i) {
        const uint8_t *rows = glyph_for(s[i]);
        for (uint32_t ry = 0; ry < 8; ++ry) {
            for (uint32_t rx = 0; rx < 8; ++rx) {
                if (!(rows[ry] & (0x80u >> rx))) continue;
                for (uint32_t sy = 0; sy < scale; ++sy)
                    for (uint32_t sx = 0; sx < scale; ++sx) {
                        const uint32_t x = px + (i * 8 + rx) * scale + sx;
                        const uint32_t y = py + ry * scale + sy;
                        if (x < cv.width && y < cv.height) fb[y * wpr + x] = color;
                    }
            }
        }
    }
}
} // namespace

void canvas_console_banner(const ArtificialHeavenCanvas &canvas) {
    if (!canvas.valid || canvas.base == 0) return;
    draw_text(canvas, 200, 300, "INDEX ALIVE",      0x00E0E0FF, 3);
    draw_text(canvas, 200, 340, "GRAPHICS RAMFB",   0x0080C0FF, 2);
}

// ---- Continuous framebuffer text console -----------------------------------
// Mirrors the serial console (imaginary_number_district::putc calls canvas_putc)
// onto the screen: an 8x8-cell grid with a cursor + scrolling. Draws straight to
// g_fb (a high-VA kernel symbol -- reachable in kernel context after teleport).
// Only active once ramfb set up a framebuffer, so a serial-only deploy pays
// nothing. Lowercase renders as uppercase (the font is uppercase-only).
namespace {
bool     g_con_on  = false;
uint32_t g_con_col = 0, g_con_row = 0;
constexpr uint32_t kConCols = kW / 8; // 80
constexpr uint32_t kConRows = kH / 8; // 60
constexpr uint32_t kConFg   = 0x00C8C8C8; // light grey text on black

void con_draw_glyph(uint32_t cx, uint32_t cy, char c) {
    auto *fb = reinterpret_cast<volatile uint32_t *>(g_fb);
    const uint8_t *rows = glyph_for(c);
    const uint32_t ox = cx * 8, oy = cy * 8;
    for (uint32_t ry = 0; ry < 8; ++ry)
        for (uint32_t rx = 0; rx < 8; ++rx)
            fb[(oy + ry) * kW + (ox + rx)] = (rows[ry] & (0x80u >> rx)) ? kConFg : 0;
}

void con_scroll() {
    auto *fb = reinterpret_cast<volatile uint32_t *>(g_fb);
    for (uint32_t i = 0; i < (kH - 8) * kW; ++i) fb[i] = fb[i + 8 * kW];
    for (uint32_t i = (kH - 8) * kW; i < kH * kW; ++i) fb[i] = 0;
}
} // namespace

void canvas_putc(char c) {
    if (!g_con_on) return;
    if (c == '\n') { g_con_col = 0; ++g_con_row; }
    else if (c == '\r') { g_con_col = 0; }
    else if (c == '\t') { g_con_col = (g_con_col + 8) & ~7u; }
    else if (c == '\b') { if (g_con_col) --g_con_col; }
    else if (static_cast<uint8_t>(c) >= 32) { con_draw_glyph(g_con_col, g_con_row, c); ++g_con_col; }
    if (g_con_col >= kConCols) { g_con_col = 0; ++g_con_row; }
    if (g_con_row >= kConRows) { con_scroll(); g_con_row = kConRows - 1; }
}

void canvas_console_enable() { g_con_on = (g_fb_phys != 0); }

} // namespace index::drivers
