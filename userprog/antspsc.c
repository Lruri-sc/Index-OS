// Antenna UDP MPMC regression: four producers and two consumers share one ring.
//
// A datagram that finds the receiver's buffer full is dropped, and sendto() does not say
// so. The producers must therefore not get further ahead than it holds: SO_RCVBUF is 212992
// bytes unless somebody says otherwise, and each of these takes 768 of them (what the packet
// takes in memory counts, not what is in it): 277. They used to trust that the consumers have
// their turn in time. Now at most WINDOW are on the way, whoever runs when.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

enum { PRODUCERS = 4, N = 1200, TOTAL = PRODUCERS * N, PORT = 20141, WINDOW = 256 };
struct packet { unsigned magic, producer, seq, check; };

static int wait_ok(pid_t p) {
    int st = 0;
    return waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

int main(void) {
    setbuf(stdout, 0);
    alarm(30);
    int *seen = mmap(0, sizeof(int) * (TOTAL + 3), PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (seen == MAP_FAILED) { printf("ANTSPSC FAIL mmap\n"); return 1; }
    volatile int *received = &seen[TOTAL];
    volatile int *bad = &seen[TOTAL + 1];
    volatile int *sent = &seen[TOTAL + 2];
    int srv = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (srv < 0 || bind(srv, (struct sockaddr *)&addr, sizeof addr) != 0) {
        printf("ANTSPSC FAIL bind errno=%d\n", errno); return 1;
    }
    int fl = fcntl(srv, F_GETFL);
    if (fl < 0 || fcntl(srv, F_SETFL, fl | O_NONBLOCK) != 0) {
        printf("ANTSPSC FAIL nonblock errno=%d\n", errno); return 1;
    }
    pid_t reader = fork();
    if (reader < 0) { printf("ANTSPSC FAIL reader-fork\n"); return 1; }
    if (reader == 0) alarm(30); // (an alarm is not inherited: nobody stays behind)
    pid_t senders[PRODUCERS] = {};
    if (reader > 0) {
        for (int p = 0; p < PRODUCERS; ++p) {
            senders[p] = fork();
            if (senders[p] == 0) {
                alarm(30);
                int s = socket(AF_INET, SOCK_DGRAM, 0);
                if (s < 0) _exit(10 + p);
                for (int n = 0; n < N; ++n) {
                    struct packet pkt = { 0x41504d43u, (unsigned)p, (unsigned)n,
                                          0x9e3779b9u ^ (unsigned)p ^ (unsigned)n };
                    while (__atomic_load_n(sent, __ATOMIC_ACQUIRE) -
                           __atomic_load_n(received, __ATOMIC_ACQUIRE) >= WINDOW) {
                        if (__atomic_load_n(bad, __ATOMIC_ACQUIRE)) _exit(20 + p);
                        sched_yield();
                    }
                    __atomic_add_fetch(sent, 1, __ATOMIC_ACQ_REL);
                    while (sendto(s, &pkt, sizeof pkt, 0,
                                  (struct sockaddr *)&addr, sizeof addr) != sizeof pkt)
                        sched_yield();
                }
                close(s);
                _exit(0);
            }
            if (senders[p] < 0) { printf("ANTSPSC FAIL sender-fork\n"); return 1; }
        }
    }
    // Parent and reader child concurrently consume the shared srv backend.
    while (__atomic_load_n(received, __ATOMIC_ACQUIRE) < TOTAL &&
           !__atomic_load_n(bad, __ATOMIC_ACQUIRE)) {
        struct packet pkt;
        ssize_t n = recvfrom(srv, &pkt, sizeof pkt, 0, 0, 0);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            sched_yield();
            continue;
        }
        if (n != sizeof pkt || pkt.magic != 0x41504d43u ||
            pkt.producer >= PRODUCERS || pkt.seq >= N ||
            pkt.check != (0x9e3779b9u ^ pkt.producer ^ pkt.seq)) {
            __atomic_store_n(bad, 1, __ATOMIC_RELEASE);
            break;
        }
        __atomic_add_fetch(&seen[pkt.producer * N + pkt.seq], 1, __ATOMIC_RELAXED);
        __atomic_add_fetch(received, 1, __ATOMIC_RELEASE);
    }
    if (reader == 0) _exit(*bad ? 2 : 0);
    int ok = wait_ok(reader);
    for (int p = 0; p < PRODUCERS; ++p) ok &= wait_ok(senders[p]);
    close(srv);
    int missing = 0, duplicate = 0;
    for (int i = 0; i < TOTAL; ++i) {
        if (seen[i] == 0) ++missing;
        else if (seen[i] != 1) ++duplicate;
    }
    if (!ok || *bad || *received != TOTAL || missing || duplicate) {
        printf("ANTSPSC FAIL received=%d bad=%d missing=%d dup=%d wait=%d\n",
               *received, *bad, missing, duplicate, ok);
        return 1;
    }
    printf("ANTSPSC PASS total=%d\n", TOTAL);
    return 0;
}
