// 真原生 IPv6 milestone 1: native v6 loopback that preserves the FULL 16-byte
// address. The legacy AF_INET6 path collapses every v6 address to a v4 one, so
// recvfrom reports a v4-mapped source (::ffff:x.x.x.x) and two v6 addresses that
// share low bytes collide. A native path must deliver by full address and return
// the true 16-byte source. Self-contained (single process, synchronous).
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/wait.h>

int main(void) {
    struct sockaddr_in6 a1, a2;
    memset(&a1, 0, sizeof a1); memset(&a2, 0, sizeof a2);
    a1.sin6_family = AF_INET6; a1.sin6_port = htons(17001);
    a2.sin6_family = AF_INET6; a2.sin6_port = htons(17002);
    inet_pton(AF_INET6, "fec0::1111:2222:3333:4444", &a1.sin6_addr); // receiver
    inet_pton(AF_INET6, "fec0::aaaa:bbbb:cccc:dddd", &a2.sin6_addr); // sender

    int r = socket(AF_INET6, SOCK_DGRAM, 0);
    int s = socket(AF_INET6, SOCK_DGRAM, 0);
    if (r < 0 || s < 0) { printf("V6NAT FAIL socket\n"); return 1; }
    if (bind(r, (struct sockaddr *)&a1, sizeof a1) != 0) { printf("V6NAT FAIL bind r\n"); return 1; }
    if (bind(s, (struct sockaddr *)&a2, sizeof a2) != 0) { printf("V6NAT FAIL bind s\n"); return 1; }

    if (sendto(s, "hi", 2, 0, (struct sockaddr *)&a1, sizeof a1) != 2) { printf("V6NAT FAIL sendto\n"); return 1; }

    char buf[8] = {0};
    struct sockaddr_in6 from; socklen_t fl = sizeof from;
    int n = (int)recvfrom(r, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
    if (n != 2 || buf[0] != 'h' || buf[1] != 'i') { printf("V6NAT FAIL recv n=%d\n", n); return 1; }
    if (from.sin6_family != AF_INET6) { printf("V6NAT FAIL family=%d\n", from.sin6_family); return 1; }
    // The source must be the FULL sender address (native), not v4-mapped.
    if (memcmp(&from.sin6_addr, &a2.sin6_addr, 16) != 0) {
        char got[64] = {0}; inet_ntop(AF_INET6, &from.sin6_addr, got, sizeof got);
        printf("V6NAT FAIL src not native: %s (want fec0::aaaa:bbbb:cccc:dddd)\n", got);
        return 1;
    }
    if (ntohs(from.sin6_port) != 17002) { printf("V6NAT FAIL src port %d\n", ntohs(from.sin6_port)); return 1; }

    // ---- Phase 2: cross-process + BLOCKING recv (M2 wakeup) ----
    // Parent blocking-recvs on a3; a forked child sends to it. Proves v6_deliver
    // wakes a parked native-v6 receiver across processes.
    struct sockaddr_in6 a3; memset(&a3, 0, sizeof a3);
    a3.sin6_family = AF_INET6; a3.sin6_port = htons(17003);
    inet_pton(AF_INET6, "fd00::dead:beef:cafe:1", &a3.sin6_addr);
    int pr = socket(AF_INET6, SOCK_DGRAM, 0);
    if (pr < 0 || bind(pr, (struct sockaddr *)&a3, sizeof a3) != 0) { printf("V6NAT FAIL p2 bind\n"); return 1; }
    pid_t c = fork();
    if (c < 0) { printf("V6NAT FAIL fork\n"); return 1; }
    if (c == 0) {
        struct sockaddr_in6 ac; memset(&ac, 0, sizeof ac);
        ac.sin6_family = AF_INET6; ac.sin6_port = htons(17004);
        inet_pton(AF_INET6, "fd00::dead:beef:cafe:2", &ac.sin6_addr);
        int cs = socket(AF_INET6, SOCK_DGRAM, 0);
        bind(cs, (struct sockaddr *)&ac, sizeof ac);
        usleep(150000); // let the parent reach its blocking recvfrom
        sendto(cs, "yo", 2, 0, (struct sockaddr *)&a3, sizeof a3);
        _exit(0);
    }
    char b2[8] = {0};
    struct sockaddr_in6 f2; socklen_t f2l = sizeof f2;
    int n2 = (int)recvfrom(pr, b2, sizeof b2, 0, (struct sockaddr *)&f2, &f2l); // BLOCKS until child sends
    int st = 0; waitpid(c, &st, 0);
    if (n2 != 2 || b2[0] != 'y') { printf("V6NAT FAIL p2 recv n=%d\n", n2); return 1; }
    struct in6_addr want2; inet_pton(AF_INET6, "fd00::dead:beef:cafe:2", &want2);
    if (memcmp(&f2.sin6_addr, &want2, 16) != 0) { printf("V6NAT FAIL p2 src not native\n"); return 1; }

    printf("V6NAT PASS (native v6: full-addr loopback + cross-process blocking recv)\n");
    return 0;
}
