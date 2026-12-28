// ELF-loader hardening: a crafted ELF must be REJECTED cleanly, never trigger a
// kernel-heap OOB. build_image (the Index-native loader) is reached by any
// ELFCLASS64/EM_AARCH64/ET_DYN/OSABI=0/e_entry<0x400000/no-PT_INTERP file. Three
// malicious shapes: (A) filesz>memsz with vaddr+filesz past the 32 KiB image ->
// pre-fix OOB WRITE into kernel heap; (B) huge e_phnum/e_phoff -> pre-fix OOB READ
// walking the phdr table past the file; (C) wild p_offset -> pre-fix OOB read of
// the source. Each must make execve fail (child keeps running) with the kernel
// intact. We fork+execve each and require the child to report "exec returned"
// (execve failed gracefully) -- a PASS only reachable once the loader bounds-checks.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/wait.h>

static void w16(uint8_t *p, uint16_t v) { p[0] = v; p[1] = v >> 8; }
static void w32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = v >> (8 * i); }
static void w64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = v >> (8 * i); }

// Build a minimal ET_DYN aarch64 ELF with one PT_LOAD, into buf (>= flen bytes).
static void build_elf(uint8_t *buf, uint32_t flen, uint32_t phoff, uint16_t phnum,
                      uint64_t p_off, uint64_t p_vaddr, uint64_t p_filesz, uint64_t p_memsz) {
    memset(buf, 0, flen);
    buf[0] = 0x7f; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
    buf[4] = 2; buf[5] = 1; buf[6] = 1; buf[7] = 0; // 64-bit, LE, ver1, SysV OSABI
    w16(buf + 16, 3);       // e_type = ET_DYN
    w16(buf + 18, 183);     // e_machine = EM_AARCH64
    w32(buf + 20, 1);       // e_version
    w64(buf + 24, 0x1000);  // e_entry (< 0x400000 -> Index-native loader)
    w64(buf + 32, phoff);   // e_phoff
    w16(buf + 52, 64);      // e_ehsize
    w16(buf + 54, 56);      // e_phentsize
    w16(buf + 56, phnum);   // e_phnum
    if (phoff + 56 <= flen) {
        uint8_t *ph = buf + phoff;
        w32(ph + 0, 1);           // PT_LOAD
        w32(ph + 4, 7);           // RWX
        w64(ph + 8, p_off);
        w64(ph + 16, p_vaddr);
        w64(ph + 24, p_vaddr);
        w64(ph + 32, p_filesz);
        w64(ph + 40, p_memsz);
        w64(ph + 48, 0x1000);
    }
}

static int try_exec(const char *path, uint8_t *buf, uint32_t flen) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0) return -1;
    if (write(fd, buf, flen) != (long)flen) { close(fd); return -1; }
    close(fd);
    pid_t c = fork();
    if (c < 0) return -1;
    if (c == 0) {
        char *argv[] = { (char *)path, NULL };
        char *envp[] = { NULL };
        execve(path, argv, envp);
        _exit(77); // execve returned = rejected gracefully (the good outcome)
    }
    int st = 0;
    waitpid(c, &st, 0);
    // PASS for this case iff the child came back from execve and exited 77.
    return (WIFEXITED(st) && WEXITSTATUS(st) == 77) ? 0 : -1;
}


// (D) A *Linux-ABI* ELF (ET_EXEC, so sniff_abi routes it to the Linux loader,
// not the Index one) whose PT_INTERP names an interpreter that does not exist.
// This fails LATE -- after the kernel has already committed the new address
// space -- which is exactly the window where execve used to release the caller's
// OLD address space before it was sure of success. Pre-fix the child does not
// come back from execve: it resumes on a freed mm with TTBR0 on the kernel table
// and dies in a fault loop, so exit(77) never happens.
static void build_interp_elf(uint8_t *buf, uint32_t flen) {
    memset(buf, 0, flen);
    buf[0] = 0x7f; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
    buf[4] = 2; buf[5] = 1; buf[6] = 1; buf[7] = 0;
    w16(buf + 16, 2);          // e_type = ET_EXEC  -> Abi::Linux
    w16(buf + 18, 183);        // EM_AARCH64
    w32(buf + 20, 1);
    w64(buf + 24, 0x400000);   // e_entry
    w64(buf + 32, 64);         // e_phoff
    w16(buf + 52, 64);
    w16(buf + 54, 56);
    w16(buf + 56, 2);          // 2 phdrs: PT_LOAD + PT_INTERP
    const uint32_t interp_off = 64 + 56 * 2;
    const char *ip = "/lib/no-such-interpreter.so";
    uint32_t iplen = 0; while (ip[iplen]) ++iplen; ++iplen; // include NUL
    for (uint32_t i = 0; i < iplen; ++i) buf[interp_off + i] = (uint8_t)ip[i];
    uint8_t *ph = buf + 64;                 // PT_LOAD
    w32(ph + 0, 1); w32(ph + 4, 5);
    w64(ph + 8, 0); w64(ph + 16, 0x400000); w64(ph + 24, 0x400000);
    w64(ph + 32, flen); w64(ph + 40, flen); w64(ph + 48, 0x1000);
    uint8_t *pi = buf + 64 + 56;            // PT_INTERP
    w32(pi + 0, 3); w32(pi + 4, 4);
    w64(pi + 8, interp_off); w64(pi + 16, 0); w64(pi + 24, 0);
    w64(pi + 32, iplen); w64(pi + 40, iplen); w64(pi + 48, 1);
}

int main(void) {
    static uint8_t buf[0x10000];

    // (A) filesz(0x10000) > memsz(0) and vaddr+filesz past the 32 KiB image cap.
    build_elf(buf, sizeof buf, 64, 1, 0, 0x1000, 0x10000, 0);
    if (try_exec("/tmp/badA", buf, sizeof buf) != 0) { printf("ELFGUARD FAIL A (filesz>memsz OOB not rejected cleanly)\n"); return 1; }

    // (B) huge e_phnum with e_phoff near EOF -> phdr walk past the file.
    build_elf(buf, sizeof buf, 64, 0xfff0, 0, 0x1000, 0x10, 0x10);
    w32(buf + 32, sizeof buf - 8); // e_phoff near end so i*56 runs off the buffer
    if (try_exec("/tmp/badB", buf, sizeof buf) != 0) { printf("ELFGUARD FAIL B (phdr OOB read not rejected)\n"); return 1; }

    // (C) wild p_offset far past EOF (source OOB read).
    build_elf(buf, sizeof buf, 64, 1, 0xfffffff0ULL, 0x1000, 0x100, 0x100);
    if (try_exec("/tmp/badC", buf, sizeof buf) != 0) { printf("ELFGUARD FAIL C (wild p_offset not rejected)\n"); return 1; }

    // (D) Late failure: valid Linux ELF, missing PT_INTERP interpreter. The
    // caller must survive with execve merely returning an error.
    build_interp_elf(buf, 0x2000);
    if (try_exec("/tmp/badD", buf, 0x2000) != 0) { printf("ELFGUARD FAIL D (exec failing AFTER the point of no return killed the caller)\n"); return 1; }

    // Sanity: the kernel is still alive and can fork/exec a real program.
    pid_t c = fork();
    if (c == 0) { char *a[] = { (char *)"/bin/true", NULL }; execve("/bin/true", a, (char *[]){ NULL }); _exit(5); }
    int st = 0; waitpid(c, &st, 0);

    unlink("/tmp/badA"); unlink("/tmp/badB"); unlink("/tmp/badC"); unlink("/tmp/badD");
    printf("ELFGUARD PASS (crafted ELFs rejected cleanly; kernel intact)\n");
    return 0;
}
