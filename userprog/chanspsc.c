// AF_UNIX channel shared-fd SPSC regression (imaginary_number_channel g_chan_lock).
// A bound SOCK_DGRAM fd is shared across fork() so TWO processes read the SAME ring
// concurrently -> pre-fix their rx_head RMW tears: a datagram is double-read
// (duplicate seq), skipped (missing seq), or the next frame's header decodes wrong
// (a recvfrom returns a length != 4 = torn frame). Post-fix the per-slot lock
// serializes rx_head so each datagram is consumed whole by exactly one reader.
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sched.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>

#define N       3000
#define ROUNDS  4
#define SENT    0xFFFFFFFFu   // sentinel seq marking end-of-stream

static void put32(unsigned char *p, unsigned v) { p[0]=v; p[1]=v>>8; p[2]=v>>16; p[3]=v>>24; }
static unsigned get32(const unsigned char *p) { return p[0]|(p[1]<<8)|(p[2]<<16)|((unsigned)p[3]<<24); }

int main(void) {
    int *sh = mmap(0, sizeof(int) * (N + 3), PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED) { printf("CHANSPSC MMAP-FAIL\n"); return 1; }
    int *counts = sh;                 // counts[0..N-1]
    volatile int *total = &sh[N];     // real datagrams consumed across both readers
    volatile int *bad = &sh[N + 1];   // torn-frame (wrong-length) count
    volatile int *left = &sh[N + 2];  // readers that have left their loop

    for (int round = 0; round < ROUNDS; ++round) {
        memset(sh, 0, sizeof(int) * (N + 3));

        int srv = socket(AF_UNIX, SOCK_DGRAM, 0);
        struct sockaddr_un a; memset(&a, 0, sizeof a); a.sun_family = AF_UNIX;
        strcpy(a.sun_path, "/tmp/idxcs");
        unlink("/tmp/idxcs");
        if (bind(srv, (struct sockaddr *)&a, sizeof a) < 0) { printf("CHANSPSC BIND-FAIL r=%d\n", round); return 1; }

        pid_t reader = fork();              // reader==0: 2nd reader (shares srv)
        pid_t sender = -1;
        if (reader > 0) {
            sender = fork();
            if (sender == 0) {
                int cli = socket(AF_UNIX, SOCK_DGRAM, 0);
                struct sockaddr_un to; memset(&to, 0, sizeof to); to.sun_family = AF_UNIX;
                strcpy(to.sun_path, "/tmp/idxcs");
                unsigned char p[4];
                for (int i = 0; i < N; ++i) {
                    put32(p, (unsigned)i);
                    while (sendto(cli, p, 4, 0, (struct sockaddr *)&to, sizeof to) != 4) sched_yield();
                }
                put32(p, SENT);
                // Sentinels flush both readers out. (They are sent until both are: a queue that nobody reads any
                // more has room for eleven, and whoever sends a twelfth sleeps.)
                while (__atomic_load_n(left, __ATOMIC_RELAXED) < 2)
                    if (sendto(cli, p, 4, MSG_DONTWAIT, (struct sockaddr *)&to, sizeof to) != 4) sched_yield();
                _exit(0);
            }
        }

        // Drain loop (runs in BOTH the parent and the reader child, concurrently).
        unsigned char buf[64];
        int sentinels = 0;
        while (__atomic_load_n(total, __ATOMIC_RELAXED) < N && sentinels < 16) {
            long r = recvfrom(srv, buf, sizeof buf, 0, 0, 0);
            if (r == 4) {
                unsigned seq = get32(buf);
                if (seq == SENT) { sentinels++; continue; }
                if (seq < (unsigned)N) __atomic_add_fetch(&counts[seq], 1, __ATOMIC_RELAXED);
                __atomic_add_fetch(total, 1, __ATOMIC_RELAXED);
                sentinels = 0;
            } else if (r == 0) {
                sentinels++;               // empty yield -> stream likely drained
            } else if (r > 0) {
                __atomic_add_fetch(bad, 1, __ATOMIC_RELAXED); // torn frame: wrong length
            }
        }
        __atomic_add_fetch(left, 1, __ATOMIC_RELAXED);
        if (reader == 0) _exit(0);         // reader child done

        waitpid(reader, 0, 0);
        if (sender > 0) waitpid(sender, 0, 0);
        close(srv);

        int missing = 0, dup = 0;
        for (int i = 0; i < N; ++i) { if (counts[i] == 0) missing++; else if (counts[i] > 1) dup++; }
        if (missing || dup || *bad) {
            printf("CHANSPSC FAIL round=%d missing=%d dup=%d torn=%d total=%d\n",
                   round, missing, dup, *bad, *total);
            return 1;
        }
    }
    printf("CHANSPSC PASS rounds=%d n=%d\n", ROUNDS, N);
    return 0;
}
