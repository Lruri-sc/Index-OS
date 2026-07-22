// 真 IPv6 M2 (first brick): ICMPv6 Echo over a raw/dgram ICMPv6 socket. Sending an
// Echo Request (type 128) to a v6 address gets an Echo Reply (type 129) back with
// the same id/seq/payload -- a self-contained loopback ping6 (no NDP / external v6
// needed). This exercises the ICMPv6 message path, the first piece of the native v6
// packet stack beyond UDP loopback.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

int main(void) {
    int s = socket(AF_INET6, SOCK_DGRAM, 58 /*IPPROTO_ICMPV6*/);
    if (s < 0) { printf("PING6 FAIL socket\n"); return 1; }

    unsigned char req[16] = {0};
    req[0] = 128; req[1] = 0;        // Echo Request
    req[4] = 0xab; req[5] = 0xcd;    // id
    req[6] = 0x00; req[7] = 0x07;    // seq
    memcpy(req + 8, "ping6!!", 7);

    struct sockaddr_in6 d; memset(&d, 0, sizeof d);
    d.sin6_family = AF_INET6;
    inet_pton(AF_INET6, "fec0::1234", &d.sin6_addr);
    if (sendto(s, req, 15, 0, (struct sockaddr *)&d, sizeof d) != 15) { printf("PING6 FAIL sendto\n"); return 1; }

    unsigned char rep[64] = {0};
    struct sockaddr_in6 from; socklen_t fl = sizeof from;
    int n = (int)recvfrom(s, rep, sizeof rep, 0, (struct sockaddr *)&from, &fl);
    if (n < 8) { printf("PING6 FAIL recv n=%d\n", n); return 1; }
    if (rep[0] != 129) { printf("PING6 FAIL type=%d (want 129)\n", rep[0]); return 1; }
    if (rep[4] != 0xab || rep[5] != 0xcd || rep[6] != 0x00 || rep[7] != 0x07) { printf("PING6 FAIL id/seq\n"); return 1; }
    if (memcmp(rep + 8, "ping6!!", 7) != 0) { printf("PING6 FAIL payload\n"); return 1; }
    struct in6_addr want; inet_pton(AF_INET6, "fec0::1234", &want);
    if (memcmp(&from.sin6_addr, &want, 16) != 0) { printf("PING6 FAIL src not the pinged addr\n"); return 1; }

    printf("PING6 PASS (ICMPv6 Echo Request->Reply loopback: type 129, id/seq/payload echoed, src fec0::1234)\n");
    return 0;
}
