// Blocking UDP recv path regression (antenna_recvfrom CPU0-gated drain/pump). The
// receiver blocks on recvfrom with an EMPTY ring (rx_avail==0) so it enters the
// modified drain block (CPU0: pump; off-CPU0: wait for CPU0's tick). A loopback
// sender then delivers 20 datagrams; the receiver must get every one. Confirms the
// gated recv still delivers (no hang, no lost datagram) for a blocking UDP reader.
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>
#include <time.h>
#include <sys/wait.h>

int main(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons(0); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s, (struct sockaddr *)&a, sizeof a) < 0) { printf("UDPLOOP BIND-FAIL\n"); return 1; }
    socklen_t al = sizeof a; getsockname(s, (struct sockaddr *)&a, &al);
    int port = ntohs(a.sin_port);

    pid_t snd = fork();
    if (snd == 0) {
        struct timespec ts = {0, 200L * 1000 * 1000}; nanosleep(&ts, 0); // let recv block first
        int c = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in to; memset(&to, 0, sizeof to);
        to.sin_family = AF_INET; to.sin_port = htons(port); to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        for (int i = 0; i < 20; ++i) {
            unsigned char p[4] = {(unsigned char)i, 0xAA, 0x55, (unsigned char)i};
            sendto(c, p, 4, 0, (struct sockaddr *)&to, sizeof to);
            struct timespec t2 = {0, 20L * 1000 * 1000}; nanosleep(&t2, 0);
        }
        _exit(0);
    }
    if (snd < 0) { printf("UDPLOOP FORK-FAIL\n"); return 1; }

    int got = 0; unsigned char b[16];
    for (int i = 0; i < 20; ++i) {
        long r = recvfrom(s, b, sizeof b, 0, 0, 0);
        if (r == 4 && b[1] == 0xAA && b[2] == 0x55) got++; else break;
    }
    waitpid(snd, 0, 0);
    printf("UDPLOOP %s got=%d\n", got == 20 ? "PASS" : "FAIL", got);
    return got == 20 ? 0 : 1;
}
