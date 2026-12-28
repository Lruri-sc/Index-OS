// pty ring shared-fd SPSC regression (sister_relay ring_lock). A pty master fd is
// shared across fork() so TWO processes read the SAME s2m ring concurrently. Each
// sr_master_try_read snapshots av=avail then does `av` get()s; two racing readers
// both snapshot the same av and together do 2*av get()s on `av` bytes -> torn
// s2m_head, duplicate/garbage bytes, and s2m_avail underflows (~4e9) so reads never
// stop (over-read). Post-fix the per-relay lock serializes the snapshot+drain so
// the two readers consume exactly the M bytes the writer sent, each value the right
// number of times.
#include <errno.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <termios.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/wait.h>

#define M (256 * 500)   // 128000 bytes; each value 0..255 appears exactly 500x

int main(void) {
    int *sh = mmap(0, sizeof(int) * 258, PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED) { printf("PTYSPSC MMAP-FAIL\n"); return 1; }
    int *counts = sh;                 // counts[0..255]
    volatile int *total = &sh[256];   // bytes read across both readers
    volatile int *over = &sh[257];    // over-read (corruption) flag

    int m = posix_openpt(O_RDWR | O_NOCTTY);
    if (m < 0) { printf("PTYSPSC OPENPT-FAIL\n"); return 1; }
    grantpt(m); unlockpt(m);
    char *sn = ptsname(m);
    if (!sn) { printf("PTYSPSC PTSNAME-FAIL\n"); return 1; }
    char spath[64]; strncpy(spath, sn, sizeof spath - 1); spath[sizeof spath - 1] = 0;

    pid_t w = fork();
    if (w == 0) {                     // writer: open slave raw, send M ramp bytes
        int s = open(spath, O_RDWR | O_NOCTTY);
        if (s < 0) _exit(3);
        struct termios t; tcgetattr(s, &t); cfmakeraw(&t); tcsetattr(s, TCSANOW, &t);
        unsigned char b[1024];
        long done = 0;
        while (done < M) {
            long chunk = (M - done > 1024) ? 1024 : (M - done);
            for (long i = 0; i < chunk; ++i) b[i] = (unsigned char)((done + i) & 0xff);
            long off = 0;
            while (off < chunk) { long r = write(s, b + off, chunk - off); if (r > 0) off += r; else sched_yield(); }
            done += chunk;
        }
        close(s);
        _exit(0);
    }
    if (w < 0) { printf("PTYSPSC FORK-W-FAIL\n"); return 1; }

    pid_t rd = fork();                 // second reader shares master fd m
    if (rd < 0) { printf("PTYSPSC FORK-R-FAIL\n"); return 1; }

    unsigned char buf[512];
    long mine = 0;
    for (;;) {
        long r = read(m, buf, sizeof buf);
        if (r > 0) {
            for (long i = 0; i < r; ++i) __atomic_add_fetch(&counts[buf[i]], 1, __ATOMIC_RELAXED);
            long t = __atomic_add_fetch(total, (int)r, __ATOMIC_RELAXED);
            mine += r;
            if (t >= M) break;
            if (mine > 2 * M) { __atomic_store_n(over, 1, __ATOMIC_RELAXED); break; } // over-read
        } else if (r == 0 || errno != EINTR) {
            break;                     // EIO: the writer has closed its side and all is read (it used to be 0)
        }
    }
    if (rd == 0) _exit(0);

    waitpid(rd, 0, 0);
    waitpid(w, 0, 0);
    close(m);

    int badcount = 0;
    for (int v = 0; v < 256; ++v) if (counts[v] != M / 256) badcount++;
    if (*total == M && !*over && badcount == 0)
        printf("PTYSPSC PASS total=%d\n", *total);
    else
        printf("PTYSPSC FAIL total=%d(want %d) over=%d badcount=%d\n", *total, M, *over, badcount);
    return (*total == M && !*over && badcount == 0) ? 0 : 1;
}
