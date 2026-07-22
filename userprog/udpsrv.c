// External NIC UDP recv regression: bind :5556 and receive datagrams that arrive
// over the virtio NIC (host -> guest via SLIRP hostfwd). This is the path where
// antenna_recvfrom's drain actually runs against real NIC RX -- confirms the
// CPU0-gated drain still delivers external UDP after the fix.
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>

int main(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons(5556); a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(s, (struct sockaddr *)&a, sizeof a) < 0) { printf("UDPSRV BIND-FAIL\n"); return 1; }
    printf("UDPSRV READY\n"); fflush(stdout);
    int got = 0; unsigned char b[64];
    for (int i = 0; i < 40; ++i) {           // blocking recvs; expect 20 from host
        long r = recvfrom(s, b, sizeof b, 0, 0, 0);
        if (r > 0) got++;
        if (got >= 20) break;
    }
    printf("UDPSRV %s got=%d\n", got >= 20 ? "PASS" : "FAIL", got);
    return got >= 20 ? 0 : 1;
}
