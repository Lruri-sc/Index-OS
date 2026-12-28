// Programs that are loaded wherever there is room and that name no dynamic linker. There are two kinds: a static program
// made that way (this one is; it is what Rust and Go make for musl), and the dynamic linker itself, when somebody runs it by
// hand: `ld.so --list program` is what ldd does. Both look like a native program of this kernel, and were refused for that.
// What a program has the kernel run gets the Linux system calls, whatever it looks like.
// build with: -fPIE -pie
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/wait.h>
#include <unistd.h>

static int cases, wrong;
#define IS(got, want) do { const long g_ = (long)(got), w_ = (long)(want); \
    if (g_ != w_) { ++wrong; printf("staticpie: line %d: %s is %ld (%#lx), not %ld\n", __LINE__, #got, g_, (unsigned long)g_, w_); } } while (0)
static void done(const char *what) {
    static int before;
    ++cases;
    printf("  %s  %s\n", wrong == before ? "ok" : "--", what);
    before = wrong;
}

extern char _start[], __executable_start[], _end[];
static int number = 5, *const volatile pointer = &number, zero[1000];
static int (*volatile function)(const char *, ...) = printf;
static __thread int own = 7;
static int made;
__attribute__((constructor)) static void make(void) { made = 1; }

// Runs it; what it prints goes to `out`. Its status.
static int run(char *out, size_t cap, char *const argv[]) {
    int p[2], st = -1;
    if (pipe(p) != 0) return -1;
    const pid_t c = fork();
    if (c == 0) {
        alarm(60);
        dup2(p[1], 1);
        dup2(p[1], 2);
        close(p[0]);
        close(p[1]);
        execv(argv[0], argv);
        printf("execv: %s\n", strerror(errno));
        fflush(stdout);
        _exit(120);
    }
    close(p[1]);
    size_t n = 0;
    ssize_t r;
    while (n + 1 < cap && (r = read(p[0], out + n, cap - 1 - n)) > 0) n += (size_t)r;
    out[n] = 0;
    close(p[0]);
    waitpid(c, &st, 0);
    return st;
}

static void itself(void) {
    IS(getauxval(AT_BASE), 0); // nobody has loaded us but the kernel
    IS(getauxval(AT_ENTRY), (uintptr_t)_start);
    const Elf64_Ehdr *const head = (const Elf64_Ehdr *)(getauxval(AT_PHDR) & ~0xFFFul);
    IS(memcmp(head, ELFMAG, 4), 0);
    IS(head->e_type, ET_DYN);
    IS(getauxval(AT_PHNUM), head->e_phnum);
    const Elf64_Phdr *const ph = (const Elf64_Phdr *)getauxval(AT_PHDR);
    int names_one = 0;
    for (int i = 0; i < head->e_phnum; ++i) names_one += ph[i].p_type == PT_INTERP;
    IS(names_one, 0);
    IS(*pointer, 5);
    IS(function == printf, 1);
    IS(own, 7);
    IS(made, 1);
    for (int i = 0; i < 1000; ++i) if (zero[i] != 0) { IS(zero[i], 0); break; }
    void *const block = malloc(1 << 20);
    IS(block != NULL, 1);
    free(block);
    done("the program itself");
}

static void elsewhere(void) {
    char out[256];
    unsigned long first = 0;
    int others = 0;
    for (int i = 0; i < 6; ++i) {
        IS(run(out, sizeof out, (char *[]){"/proc/self/exe", "where", NULL}), 0);
        const unsigned long at = strtoul(out, NULL, 16);
        IS(at != 0, 1);
        if (i == 0) first = at;
        else others += at != first;
    }
    IS(others > 0, 1);
    done("somewhere else every time");
}

#define LINKER "/lib/ld-musl-aarch64.so.1"
static void by_hand(void) {
    static char out[8192];
    // (It says what it is, and that it wants to be told what to run.)
    int st = run(out, sizeof out, (char *[]){LINKER, NULL});
    IS(WIFEXITED(st) && WEXITSTATUS(st) == 1, 1);
    IS(strstr(out, "Dynamic Program Loader") != NULL, 1);
    done("the dynamic linker, alone");
    st = run(out, sizeof out, (char *[]){LINKER, "--list", "/bin/argvecho", NULL});
    IS(st, 0);
    IS(strstr(out, "ld-musl-aarch64.so.1 (0x") != NULL, 1);
    if (st != 0) printf("staticpie: --list says: %.300s\n", out);
    done("the dynamic linker lists what a program needs");
    // (argvecho has its own address, 16 MiB. The linker must never happen to lie there.)
    int refused = 0;
    for (int i = 0; i < 100; ++i) refused += run(out, sizeof out, (char *[]){LINKER, "--list", "/bin/argvecho", NULL}) != 0;
    IS(refused, 0);
    done("a hundred times");
    static char plain[8192];
    IS(run(plain, sizeof plain, (char *[]){"/bin/argvecho", "one", "two words", NULL}), 0);
    st = run(out, sizeof out, (char *[]){LINKER, "/bin/argvecho", "one", "two words", NULL});
    IS(st, 0);
    IS(strcmp(out, plain), 0);
    if (strcmp(out, plain) != 0) printf("staticpie: by hand: %.300s\nstaticpie: as always: %.300s\n", out, plain);
    done("the dynamic linker runs a program");
    st = run(out, sizeof out, (char *[]){LINKER, "/bin/there-is-no-such-program", NULL});
    IS(WIFEXITED(st) && WEXITSTATUS(st) != 0 && WEXITSTATUS(st) != 120, 1);
    done("the dynamic linker, asked for what is not there");
}

// A program that looks native: ET_DYN, no interpreter, an entry below 4 MiB. It makes the native getpid (2: an io_destroy
// of nothing for Linux, EINVAL) and then the Linux exit_group.
static void put(const char *path, const uint32_t *code, uint32_t words) {
    uint8_t file[0x1000 + 64];
    memset(file, 0, sizeof file);
    Elf64_Ehdr *const h = (Elf64_Ehdr *)file;
    memcpy(h->e_ident, ELFMAG, 4);
    h->e_ident[4] = ELFCLASS64;
    h->e_ident[5] = ELFDATA2LSB;
    h->e_ident[6] = 1;
    h->e_type = ET_DYN;
    h->e_machine = EM_AARCH64;
    h->e_version = 1;
    h->e_entry = 0x1000;
    h->e_phoff = 64;
    h->e_ehsize = 64;
    h->e_phentsize = 56;
    h->e_phnum = 1;
    Elf64_Phdr *const p = (Elf64_Phdr *)(file + 64);
    p->p_type = PT_LOAD;
    p->p_flags = PF_R | PF_X;
    p->p_filesz = p->p_memsz = sizeof file;
    p->p_align = 0x1000;
    memcpy(file + 0x1000, code, words * 4);
    const int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    IS(fd >= 0, 1);
    IS(write(fd, file, sizeof file), sizeof file);
    close(fd);
}
static void whose_calls(void) {
    const uint32_t code[] = {
        0xD2800000, // mov x0, #0
        0xD2800048, // mov x8, #2: native getpid; Linux io_destroy(0)
        0xD4000001, // svc #0
        0xB4000080, // cbz x0, +16      (no error?)
        0xB7F80080, // tbnz x0, #63, +16 (a negative number: Linux)
        0xD2800020, // mov x0, #1        (a process number: native)
        0x14000003, // b +12
        0xD2800020, // mov x0, #1  (zero)  [reached from cbz]
        0xD28000E0, // mov x0, #7  [reached from tbnz]
        0xD2800BC8, // mov x8, #94: Linux exit_group
        0xD4000001, // svc #0
        0xD4200000, // brk #0
    };
    char out[256];
    put("/tmp/staticpie-native", code, sizeof code / 4);
    const int st = run(out, sizeof out, (char *[]){"/tmp/staticpie-native", NULL});
    IS(WIFEXITED(st) && WEXITSTATUS(st) == 7, 1);
    if (!(WIFEXITED(st) && WEXITSTATUS(st) == 7)) printf("staticpie: status %#x: %.200s\n", st, out);
    unlink("/tmp/staticpie-native");
    done("whose system calls it gets");
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "where") == 0) {
        printf("%lx\n", (unsigned long)(uintptr_t)main);
        return 0;
    }
    alarm(240);
    setvbuf(stdout, NULL, _IOLBF, 0);
    itself();
    elsewhere();
    by_hand();
    whose_calls();
    printf(wrong == 0 ? "STATICPIE PASS cases=%d wrong=0\n" : "STATICPIE FAIL cases=%d wrong=%d\n", cases, wrong);
    return wrong != 0;
}
