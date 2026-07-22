// 真原生 IPv6 M2 packet stack: native v6 UDP now goes through a REAL IPv6+UDP
// wire-format encode/decode (build the frame, parse it back, verify the UDP
// checksum) before delivery. This test sends a 300-byte VARIED payload between
// two full native v6 addresses: a wrong checksum, a botched length field, or an
// address truncation in the packet path would drop or corrupt it. Byte-exact
// arrival + the full 16-byte source proves the encode/decode/checksum are right.
// Self-contained (loopback); no external v6 peer.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

int main(void) {
    struct sockaddr_in6 ra, sa;
    memset(&ra, 0, sizeof ra); memset(&sa, 0, sizeof sa);
    ra.sin6_family = AF_INET6; ra.sin6_port = htons(19001);
    sa.sin6_family = AF_INET6; sa.sin6_port = htons(19002);
    inet_pton(AF_INET6, "fd11::dead:beef:0:1", &ra.sin6_addr); // receiver
    inet_pton(AF_INET6, "fd22::cafe:f00d:0:2", &sa.sin6_addr); // sender (distinct high bytes)

    int r = socket(AF_INET6, SOCK_DGRAM, 0);
    int s = socket(AF_INET6, SOCK_DGRAM, 0);
    if (r < 0 || s < 0) { printf("V6PKT FAIL socket\n"); return 1; }
    if (bind(r, (struct sockaddr *)&ra, sizeof ra) != 0) { printf("V6PKT FAIL bind r\n"); return 1; }
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) != 0) { printf("V6PKT FAIL bind s\n"); return 1; }

    // A 300-byte payload with a non-trivial byte pattern (exercises the 16-bit
    // checksum folding, an odd length isn't hit here but varied bytes are).
    unsigned char msg[300];
    for (int i = 0; i < 300; ++i) msg[i] = (unsigned char)((i * 37 + 11) & 0xff);
    if (sendto(s, msg, sizeof msg, 0, (struct sockaddr *)&ra, sizeof ra) != (ssize_t)sizeof msg) {
        printf("V6PKT FAIL sendto\n"); return 1;
    }

    unsigned char got[512] = {0};
    struct sockaddr_in6 from; socklen_t fl = sizeof from;
    int n = (int)recvfrom(r, got, sizeof got, 0, (struct sockaddr *)&from, &fl);
    if (n != (int)sizeof msg) { printf("V6PKT FAIL recv n=%d (want 300)\n", n); return 1; }
    if (memcmp(got, msg, sizeof msg) != 0) { printf("V6PKT FAIL payload corrupted through packet path\n"); return 1; }
    struct in6_addr want; inet_pton(AF_INET6, "fd22::cafe:f00d:0:2", &want);
    if (from.sin6_family != AF_INET6 || memcmp(&from.sin6_addr, &want, 16) != 0) {
        char b[64] = {0}; inet_ntop(AF_INET6, &from.sin6_addr, b, sizeof b);
        printf("V6PKT FAIL src not native through packet: %s\n", b); return 1;
    }
    if (ntohs(from.sin6_port) != 19002) { printf("V6PKT FAIL src port %d\n", ntohs(from.sin6_port)); return 1; }

    printf("V6PKT PASS (native v6 UDP through real IPv6+UDP encode/decode: 300B checksum-verified round-trip, full src fd22::cafe:f00d:0:2)\n");
    return 0;
}
