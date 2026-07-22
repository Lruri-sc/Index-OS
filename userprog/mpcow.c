// mprotect-vs-CoW fork-isolation regression (pr2_mprotect). A private page is
// faulted in, then fork() makes it copy-on-write (shared RO, refcount 2). The
// child mprotect()s the region and writes. The buggy pr2_mprotect rewrote the
// PTE directly writable for the shared CoW page, so the child's store landed in
// the page the PARENT still shares -> the parent sees the child's bytes. The fix
// keeps a refcount>1 page RO across mprotect so the store faults into the CoW
// copy path, leaving the parent's page private and untouched.
#include <sys/mman.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>

int main(void) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    char *m = mmap(0, ps, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) { printf("MPCOW MMAP-FAIL\n"); return 1; }
    strcpy(m, "PARENT");   // fault in a private page + set the parent's value

    pid_t c = fork();
    if (c == 0) {
        // Toggle prot on the now-CoW region, then write. The mprotect PTE rewrite
        // must NOT grant direct write to the shared page.
        mprotect(m, ps, PROT_READ);
        mprotect(m, ps, PROT_READ | PROT_WRITE);
        strcpy(m, "CHILD-CORRUPTED-PARENT");
        _exit(0);
    }
    if (c < 0) { printf("MPCOW FORK-FAIL\n"); return 1; }
    int st = 0;
    waitpid(c, &st, 0);

    if (strcmp(m, "PARENT") == 0)
        printf("MPCOW PASS\n");
    else
        printf("MPCOW FAIL parent-page-now='%s'\n", m);
    return strcmp(m, "PARENT") == 0 ? 0 : 1;
}
