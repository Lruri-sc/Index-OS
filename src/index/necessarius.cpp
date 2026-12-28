#include "index/necessarius.hpp"

#include "arch/aarch64/cpu.hpp"
#include "drivers/artificial_heaven_canvas.hpp"
#include "drivers/electro_master.hpp"
#include "drivers/othinus.hpp"
#include "drivers/underline.hpp"
#include "index/bookshelf.hpp"
#include "index/dark_matter.hpp"
#include "index/esper.hpp"
#include "index/grimoire_fs.hpp"
#include "index/imagine_breaker.hpp"
#include "index/lateran.hpp"
#include "index/pilgrimage.hpp"
#include "index/usermode.hpp"
#include "index/net_shell.hpp"
#include "index/last_order.hpp"
#include "index/misaka_network.hpp"
#include "index/imaginary_number_district.hpp"
#include "index/teleport.hpp"
#include "index/tree_diagram.hpp"
#include "index/types.hpp"

// Start of the read-only executable .text segment (from linker.ld).
extern "C" char __text_start[];

namespace index {

namespace {

constexpr uint32_t kLineSize = 256;

bool streq(const char *a, const char *b) {
    while (*a && *b && *a == *b) {
        ++a;
        ++b;
    }
    return *a == *b;
}

// If `line` begins with `prefix`, return the pointer just past it (the
// argument); otherwise nullptr. Used for commands that take an operand.
const char *arg_after(const char *line, const char *prefix) {
    while (*prefix) {
        if (*line == 0 || *line != *prefix) {
            return nullptr;
        }
        ++line;
        ++prefix;
    }
    return line;
}

void prompt() {
    imaginary_number_district::write("Index> ");
}

uint64_t parse_u64(const char *s) {
    uint64_t v = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + static_cast<uint64_t>(*s - '0');
        ++s;
    }
    return v;
}

alignas(16) uint8_t g_sector_buf[drivers::kUnderlineSectorSize];
char g_fat_buf[2048]; // scratch for printing a Lateran (FAT) file

void dump_sector(uint64_t sector) {
    using namespace imaginary_number_district;

    const drivers::Underline &disk = drivers::underline_status();
    if (!disk.present) {
        writeln("Underline: no block device attached.");
        return;
    }
    if (sector >= disk.capacity_sectors) {
        writeln("sector out of range.");
        return;
    }
    if (!drivers::underline_read(disk, sector, g_sector_buf)) {
        writeln("Underline: read failed.");
        return;
    }

    write("sector ");
    dec(sector);
    write(" first 64 bytes:\n");
    for (uint32_t i = 0; i < 64; ++i) {
        const uint8_t c = g_sector_buf[i];
        putc((c >= 0x20 && c <= 0x7e) ? static_cast<char>(c) : '.');
    }
    write("\n");
}

void print_help() {
    using namespace imaginary_number_district;

    writeln("Necessarius commands:");
    writeln("  help    show this list");
    writeln("  status  show EL, ElectroMaster, ArtificialHeaven canvas");
    writeln("  mem     show Imaginary Number District memory ranges");
    writeln("  dtb     show device tree location");
    writeln("  heaven  redraw ArtificialHeaven canvas");
    writeln("  tree    show how many pages TreeDiagram has free, and in what runs");
    writeln("  uptime  show LastOrder timer beats and elapsed seconds");
    writeln("  sisters show MisakaNetwork threads and their counters");
    writeln("  smp     show online cores and the Sister each is running");
    writeln("  spawn   spawn a busy worker Sister into MisakaNetwork");
    writeln("  sleeper spawn a Sister that sleeps ~1s between counter bumps");
    writeln("  prodcons spawn a producer/consumer pair sharing an Imprimatur");
    writeln("  levels  spawn Lv4 + Lv2 workers to show priority scheduling");
    writeln("  judgement spawn two Sisters contending on a Judgement mutex");
    writeln("  invert  priority-inversion demo fixed by Level Upper (alias pi)");
    writeln("  radio   sender/receiver over a RadioNoise mailbox (alias mailbox)");
    writeln("  heap    show what the kernel has from the DarkMatter heap");
    writeln("  user    drop to EL0 and run a user program via syscalls");
    writeln("  userfault run an EL0 program that faults; kernel survives");
    writeln("  komoe   an EL0 shell: fork/exec/wait + read/write/open/close");
    writeln("  net     what the network is doing; 'net ping', 'net resolve <name>', 'net help'");
    writeln("  exec <n>  load a PIE ELF from the Lateran disk and run it at EL0");
    writeln("  coexec <a> <b>  run several ELF programs concurrently (cooperative)");
    writeln("  ps      list Espers (user processes): pid, state, exit code");
    writeln("  ls      list files (GrimoireFS [ro] + Bookshelf [rw] + Lateran [fat])");
    writeln("  cat <n> print file <n> (Bookshelf / Lateran disk / GrimoireFS)");
    writeln("  write <n> <text>  create/overwrite Bookshelf file <n>");
    writeln("  rm <n>  delete Bookshelf file <n>");
    writeln("  disk [s]  read sector s (default 0) from the Underline disk");
    writeln("  diskwrite write+readback a scratch sector (tests virtio-blk write)");
    writeln("  load <n> <s>  read disk sector s into Bookshelf file <n>");
    writeln("  wxtest  write to .text to prove W^X (faults + halts)");
    writeln("  halt    enter idle loop");
    writeln("  poweroff power the UTM VM off via Othinus (PSCI SYSTEM_OFF)");
    writeln("  reboot   reset the UTM VM via Othinus (PSCI SYSTEM_RESET)");
    writeln("  imagine trip Imagine Breaker");
}

void print_status(const ArtificialHeaven &heaven) {
    using namespace imaginary_number_district;

    write("EL: ");
    dec(arch::current_el());
    write("\nTestament: ");
    write(testament_kind_name(heaven.testament));
    write("\nElectroMaster: ");
    write(drivers::electro_master_kind_name(heaven.electro_master.kind));
    write(" @ ");
    hex(heaven.electro_master.base);
    write("\nOthinus (PSCI): ");
    if (heaven.othinus.available) {
        write("ready via ");
        write(drivers::psci_conduit_name(heaven.othinus.conduit));
    } else {
        write("absent");
    }
    write("\nTeleport (MMU): ");
    if (teleport_status().enabled) {
        write("on, ");
        dec(teleport_status().va_bits);
        write("-bit VA, ");
        dec(teleport_status().blocks);
        write(" GiB mapped");
        if (teleport_status().wx_protected) {
            write(", kernel W^X");
        }
    } else {
        write("off");
    }
    write("\nArtificialHeaven canvas: ");
    if (heaven.canvas.valid) {
        dec(heaven.canvas.width);
        write("x");
        dec(heaven.canvas.height);
        write(" stride ");
        dec(heaven.canvas.stride);
        write("\n");
    } else {
        writeln("not found");
    }
}

void print_memory(const ArtificialHeaven &heaven, const IndexLibrorumProhibitorum &grimoires) {
    using namespace imaginary_number_district;

    write("ImaginaryNumberDistrict ranges: ");
    dec(heaven.memory_count);
    write("\n");
    for (uint32_t i = 0; i < heaven.memory_count; ++i) {
        write("  [");
        dec(i);
        write("] ");
        hex(heaven.memory[i].base);
        write(" + ");
        hex(heaven.memory[i].size);
        write("\n");
    }

    write("AIMDiffusionField ranges: ");
    dec(heaven.aim_field_count);
    write("\n");
    for (uint32_t i = 0; i < heaven.aim_field_count; ++i) {
        write("  [");
        dec(i);
        write("] ");
        hex(heaven.aim_diffusion_field[i].base);
        write(" + ");
        hex(heaven.aim_diffusion_field[i].size);
        write("\n");
    }

    write("IndexLibrorumProhibitorum: ");
    if (!grimoires.ready) {
        writeln("sealed");
        return;
    }

    hex(grimoires.start);
    write(" .. ");
    hex(grimoires.end);
    write(" used ");
    dec(grimoires.used());
    write(" bytes, available ");
    dec(grimoires.available());
    writeln(" bytes");
}

void print_tree_diagram() {
    using namespace imaginary_number_district;
    const TreeDiagramState now = tree_diagram_state();

    write("TreeDiagram: ");
    dec(tree_diagram_total_pages() - tree_diagram_used_pages());
    write(" / ");
    dec(tree_diagram_total_pages());
    write(" pages available, ");
    dec(now.front);
    write(" of them at hand\n");
    for (uint32_t order = 0; order < kTreeDiagramOrders; ++order) {
        write("  runs of ");
        dec(uint64_t(1) << order);
        write(": ");
        dec(now.runs[order]);
        write("\n");
    }
}

void print_dark_matter() {
    using namespace imaginary_number_district;
    const DarkMatterStats now = dark_matter_stats();

    write("DarkMatter: ");
    dec(now.allocations - now.frees);
    write(" pieces, ");
    dec(now.used);
    write(" bytes, and ");
    dec(now.free_bytes);
    write(" bytes free in its pages\n");
}

void print_dtb(const ArtificialHeaven &heaven) {
    using namespace imaginary_number_district;

    write("DTB: ");
    hex(heaven.dtb_addr);
    write(" + ");
    hex(heaven.dtb_size);
    write("\n");
}

void execute(const char *line, const ArtificialHeaven &heaven,
             IndexLibrorumProhibitorum &grimoires) {
    using namespace imaginary_number_district;

    if (line[0] == 0) {
        return;
    }
    if (const char *name = arg_after(line, "cat ")) {
        if (const BookshelfFile *f = bookshelf_find(name)) {
            write(f->data);
            write("\n");
        } else if (int64_t n = lateran_pread(name, 0, g_fat_buf, sizeof(g_fat_buf) - 1); n >= 0) {
            for (uint64_t off = 0; n > 0; n = lateran_pread(name, off, g_fat_buf, sizeof(g_fat_buf) - 1)) {
                g_fat_buf[n] = 0;
                write(g_fat_buf);
                off += static_cast<uint64_t>(n);
            }
        } else if (const Grimoire *g = grimoire_fs_find(name)) {
            write(g->text);
        } else {
            write("No such file: ");
            writeln(name);
        }
        return;
    }
    if (const char *rest = arg_after(line, "write ")) {
        char namebuf[32];
        uint32_t n = 0;
        while (rest[n] != 0 && rest[n] != ' ' && n + 1 < sizeof(namebuf)) {
            namebuf[n] = rest[n];
            ++n;
        }
        namebuf[n] = 0;
        const char *text = rest + n;
        while (*text == ' ') {
            ++text;
        }
        if (namebuf[0] == 0) {
            writeln("usage: write <name> <text>");
        } else if (bookshelf_write(namebuf, text)) {
            write("wrote ");
            writeln(namebuf);
        } else {
            writeln("Bookshelf full or out of heap.");
        }
        return;
    }
    if (const char *name = arg_after(line, "rm ")) {
        if (bookshelf_remove(name)) {
            write("removed ");
            writeln(name);
        } else {
            write("no such file: ");
            writeln(name);
        }
        return;
    }
    if (const char *arg = arg_after(line, "disk ")) {
        dump_sector(parse_u64(arg));
        return;
    }
    if (const char *name = arg_after(line, "exec ")) {
        run_elf(name);
        return;
    }
    if (const char *rest = arg_after(line, "linuxrun ")) {
        // linuxrun <path> [args...] : spawn a Linux ELF with a real argv.
        // Tokenise on whitespace but keep "..."/'...' quoted strings together
        // so sh-style payloads like `sh -c "echo a; echo b"` reach the new
        // process intact. Quotes are stripped from the resulting argv entries.
        static char buf[kLineSize];
        uint32_t bn = 0;
        while (rest[bn] != 0 && bn + 1 < sizeof(buf)) { buf[bn] = rest[bn]; ++bn; }
        buf[bn] = 0;
        constexpr uint32_t kMost = 64;
        const char *argv[kMost] = {};
        uint32_t argc = 0;
        char *p = buf;
        while (*p == ' ') ++p;
        while (*p != 0 && argc < kMost) {
            char quote = 0;
            if (*p == '"' || *p == '\'') { quote = *p; ++p; }
            argv[argc++] = p;
            if (quote != 0) {
                while (*p != 0 && *p != quote) ++p;
                if (*p == quote) *p++ = 0;
            } else {
                while (*p != 0 && *p != ' ') ++p;
                if (*p == ' ') *p++ = 0;
            }
            while (*p == ' ') ++p;
        }
        if (argc == 0) {
            writeln("usage: linuxrun <prog> [args...]");
            return;
        }
        // argv[0] is also the path to load. busybox-style binaries get their
        // applet from argv[0], so passing the same path keeps "/bin/busybox"
        // running as "busybox".
        run_elf_argv(argv[0], argv, argc, nullptr, 0);
        return;
    }
    if (const char *rest = arg_after(line, "net")) {
        net_command(rest);
        return;
    }
    if (const char *names = arg_after(line, "coexec ")) {
        run_coexec(names);
        return;
    }
    if (const char *rest = arg_after(line, "load ")) {
        // load <name> <sector>: read a disk sector into a Bookshelf text file,
        // bridging the block device (Underline) to the writable FS (Bookshelf).
        char namebuf[32];
        uint32_t n = 0;
        while (rest[n] != 0 && rest[n] != ' ' && n + 1 < sizeof(namebuf)) {
            namebuf[n] = rest[n];
            ++n;
        }
        namebuf[n] = 0;
        const char *secstr = rest + n;
        while (*secstr == ' ') {
            ++secstr;
        }
        const drivers::Underline &disk = drivers::underline_status();
        if (namebuf[0] == 0) {
            writeln("usage: load <name> <sector>");
        } else if (!disk.present) {
            writeln("Underline: no block device attached.");
        } else if (!drivers::underline_read(disk, parse_u64(secstr), g_sector_buf)) {
            writeln("Underline: read failed.");
        } else {
            g_sector_buf[drivers::kUnderlineSectorSize - 1] = 0; // treat as text
            if (bookshelf_write(namebuf, reinterpret_cast<const char *>(g_sector_buf))) {
                write("loaded sector into ");
                writeln(namebuf);
            } else {
                writeln("Bookshelf full or out of heap.");
            }
        }
        return;
    }
    if (streq(line, "help")) {
        print_help();
    } else if (streq(line, "status")) {
        print_status(heaven);
    } else if (streq(line, "mem")) {
        print_memory(heaven, grimoires);
    } else if (streq(line, "dtb")) {
        print_dtb(heaven);
    } else if (streq(line, "heaven")) {
        drivers::draw_index_glyph(heaven.canvas);
        writeln("ArtificialHeaven canvas redrawn.");
    } else if (streq(line, "tree")) {
        print_tree_diagram();
    } else if (streq(line, "uptime") || streq(line, "ticks")) {
        const uint64_t beats = last_order_ticks();
        const uint32_t hz = last_order_hz();
        write("LastOrder beats: ");
        dec(beats);
        if (hz != 0) {
            write(" (");
            dec(beats / hz);
            write(" s at ");
            dec(hz);
            write(" Hz)");
        } else {
            write(" (timer offline)");
        }
        write("\n");
    } else if (streq(line, "sisters")) {
        misaka_network_report();
    } else if (streq(line, "smp")) {
        misaka_network_smp_report();
    } else if (streq(line, "spawn")) {
        if (misaka_network_spawn_demo()) {
            writeln("Spawned a worker Sister into MisakaNetwork.");
        } else {
            writeln("MisakaNetwork is full.");
        }
    } else if (streq(line, "sleeper")) {
        if (misaka_network_spawn_sleeper()) {
            writeln("Spawned a sleeper Sister into MisakaNetwork.");
        } else {
            writeln("MisakaNetwork is full.");
        }
    } else if (streq(line, "prodcons")) {
        if (misaka_network_spawn_prodcons()) {
            writeln("Spawned producer + consumer sharing an Imprimatur.");
        } else {
            writeln("Already running, or MisakaNetwork is full.");
        }
    } else if (streq(line, "levels")) {
        if (misaka_network_spawn_levels()) {
            writeln("Spawned lv4-high + lv2-low; watch lv4 outrun lv2.");
        } else {
            writeln("Already running, or MisakaNetwork is full.");
        }
    } else if (streq(line, "judgement") || streq(line, "judge")) {
        if (misaka_network_spawn_judgement()) {
            writeln("Spawned judge-A + judge-B contending on a Judgement lock.");
        } else {
            writeln("Already running, or MisakaNetwork is full.");
        }
    } else if (streq(line, "invert") || streq(line, "pi")) {
        if (misaka_network_spawn_priority_inversion()) {
            writeln("Spawned pi-low/pi-mid/pi-high; Level Upper resolves inversion.");
        } else {
            writeln("Already running, or not enough free slots.");
        }
    } else if (streq(line, "radio") || streq(line, "mailbox")) {
        if (misaka_network_spawn_radio()) {
            writeln("Spawned rn-send/rn-recv over a RadioNoise mailbox.");
        } else {
            writeln("Already running, or MisakaNetwork is full.");
        }
    } else if (streq(line, "disk")) {
        dump_sector(0);
    } else if (const char *fw = arg_after(line, "fwrite ")) {
        // fwrite <name> <text>: create/overwrite a real file on the FAT disk.
        char fname[16];
        uint32_t fn = 0;
        while (*fw == ' ') ++fw;
        while (*fw && *fw != ' ' && fn + 1 < sizeof(fname)) fname[fn++] = *fw++;
        fname[fn] = 0;
        while (*fw == ' ') ++fw;
        uint32_t tlen = 0;
        while (fw[tlen]) ++tlen;
        const int64_t w = lateran_write_file(fname, fw, tlen);
        if (w < 0) {
            writeln("fwrite: failed (disk/root full or not mounted)");
        } else {
            write("fwrite: wrote ");
            dec(static_cast<uint64_t>(w));
            write(" bytes to ");
            writeln(fname);
        }
    } else if (const char *fr = arg_after(line, "frm ")) {
        while (*fr == ' ') ++fr;
        writeln(lateran_unlink(fr).good() ? "frm: removed" : "frm: no such file");
    } else if (streq(line, "diskwrite")) {
        // Write a known pattern to a high scratch sector, read it back, verify.
        // Proves the virtio-blk write path (Underline) works end to end.
        const drivers::Underline &disk = drivers::underline_status();
        if (!disk.present || disk.capacity_sectors < 2) {
            writeln("diskwrite: no disk.");
        } else {
            const uint64_t scratch = disk.capacity_sectors - 1;
            for (uint32_t i = 0; i < 512; ++i) g_sector_buf[i] = static_cast<uint8_t>(i ^ 0x5a);
            bool ok = drivers::underline_write(disk, scratch, g_sector_buf);
            for (uint32_t i = 0; i < 512; ++i) g_sector_buf[i] = 0;
            ok = ok && drivers::underline_read(disk, scratch, g_sector_buf);
            bool match = ok;
            for (uint32_t i = 0; i < 512 && match; ++i) {
                if (g_sector_buf[i] != static_cast<uint8_t>(i ^ 0x5a)) match = false;
            }
            write("diskwrite: sector ");
            dec(scratch);
            writeln(match ? " write+readback OK (persisted)" : " FAILED");
        }
    } else if (streq(line, "ps")) {
        esper_report();
    } else if (streq(line, "user")) {
        run_user();
    } else if (streq(line, "userfault")) {
        run_user_fault();
    } else if (streq(line, "komoe")) {
        run_elf("KOMOE.ELF"); // EL0 shell: fork/exec/wait/read/write/open/close
    } else if (streq(line, "heap")) {
        print_dark_matter();
    } else if (streq(line, "ls")) {
        for (uint32_t i = 0; i < grimoire_fs_count(); ++i) {
            write("  ");
            write(grimoire_fs_at(i)->name);
            writeln(" [ro]");
        }
        for (uint32_t i = 0; i < bookshelf_capacity(); ++i) {
            const BookshelfFile *f = bookshelf_at(i);
            if (f->used) {
                write("  ");
                write(f->name);
                write(" [rw] ");
                dec(f->size);
                writeln(" bytes");
            }
        }
        LateranEntry fat[32];
        const uint32_t fatn = lateran_list(fat, 32);
        for (uint32_t i = 0; i < fatn; ++i) {
            write("  ");
            write(fat[i].name);
            write(fat[i].is_dir ? "/ [disk dir]" : " [disk] ");
            if (!fat[i].is_dir) dec(fat[i].size);
            writeln(fat[i].is_dir ? "" : " bytes");
        }
    } else if (streq(line, "cat")) {
        writeln("usage: cat <name>");
    } else if (streq(line, "halt")) {
        writeln("Entering idle loop.");
        arch::halt();
    } else if (streq(line, "dmesg")) {
        // Snapshot the whole ring once into a stack buffer before printing so
        // the act of printing (which itself feeds the ring) can't grow what
        // we're trying to read. 16 KiB on the kernel stack is fine.
        static char chunk[16384];
        const uint32_t n = imaginary_number_district::kmsg_read(chunk, sizeof(chunk));
        for (uint32_t i = 0; i < n; ++i) putc(chunk[i]);
    } else if (streq(line, "poweroff") || streq(line, "off")) {
        if (heaven.othinus.available) {
            writeln("Othinus ends the world. Goodbye.");
            lateran_mark_clean(); // (what has been written, and is not on the disk yet)
            drivers::othinus_system_off(heaven.othinus);
        }
        writeln("Othinus is absent; cannot power off. Entering idle loop.");
        arch::halt();
    } else if (streq(line, "reboot") || streq(line, "reset")) {
        if (heaven.othinus.available) {
            writeln("Othinus remakes the world. Resetting.");
            lateran_mark_clean();
            drivers::othinus_system_reset(heaven.othinus);
        }
        writeln("Othinus is absent; cannot reset. Entering idle loop.");
        arch::halt();
    } else if (streq(line, "wxtest")) {
        writeln("Writing to .text; W^X should trip a permission fault now...");
        auto *code = reinterpret_cast<volatile uint32_t *>(__text_start);
        *code = 0;
        writeln("No fault occurred -- W^X is NOT enforced!");
    } else if (streq(line, "imagine")) {
        imagine_breaker("manual Necessarius invocation");
    } else {
        write("Unknown spell: ");
        writeln(line);
        writeln("Type 'help'.");
    }
}

} // namespace

[[noreturn]] void enter_necessarius(const ArtificialHeaven &heaven,
                                    IndexLibrorumProhibitorum &grimoires) {
    using namespace imaginary_number_district;

    // Now in the high half with a stable VBAR + a live scheduler: safe to arm the
    // virtio-MMIO completion IRQ (arming it before the teleport hung -- the SPI was
    // taken against a transient vector mid-VBAR-switch).
    drivers::underline_listen();

    // [JohannsPen] The block WRITE path is live from here on: attach the ext2
    // journal now -- replaying a transaction an unclean shutdown left committed,
    // or creating /.journal on a volume that has none -- before PID 1 or anything
    // else reads the filesystem.
    lateran_journal_init();
    mounts_begin(); // [Pilgrimage] /proc, /sys, /tmp and the others, for everybody who will be

    // PID 1: try /sbin/init from the rootfs.  If it's there, hand the box
    // over to userspace -- run_elf only returns when every Esper has exited
    // (i.e. init crashed or chose to exit).  Falling through enters the
    // in-kernel shell as a safety net so a broken init never bricks the box.
    if (lateran_mounted()) {
        char probe[16];
        if (lateran_pread("/sbin/init", 0, probe, sizeof(probe)) > 0) {
            writeln("Index is alive; spawning /sbin/init as PID 1.");
            run_elf("/sbin/init");
            writeln("init returned; falling back to Necessarius.");
        }
    }

    writeln("Necessarius shell ready. Type 'help'.");

    char line[kLineSize];
    uint32_t len = 0;
    prompt();

    while (true) {
        // Poll for input, but sleep between tries so lower-Level Sisters get
        // the core. The shell is the highest Level, so it always wakes promptly
        // to service a keystroke yet never busy-starves the rest of the network.
        int raw = try_read();
        while (raw < 0) {
            misaka_network_sleep(1);
            raw = try_read();
        }
        const char ch = static_cast<char>(raw);

        if (ch == '\r' || ch == '\n') {
            write("\n");
            line[len] = 0;
            execute(line, heaven, grimoires);
            len = 0;
            prompt();
            continue;
        }

        if (ch == '\b' || ch == 0x7f) {
            if (len > 0) {
                --len;
                write("\b \b");
            }
            continue;
        }

        if (ch < 0x20 || ch > 0x7e) {
            continue;
        }

        if (len + 1 < kLineSize) {
            line[len++] = ch;
            putc(ch);
        }
    }
}

} // namespace index
