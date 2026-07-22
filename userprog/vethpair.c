// veth pair: a cross-network-namespace point-to-point link. A container (child in
// a fresh CLONE_NEWNET ns) wires a veth pair to the host netns and sends a datagram
// across it to a server in the host ns. This is the forwarding core of container
// networking -- packets actually cross namespaces (reusing the per-netns delivery
// the net_ns loopback work added). The pair is created via the Index veth control
// primitive (prctl); a netlink `ip link add type veth` front-end is a later block.
//
// Before the change a net_ns != 0 socket got ENETUNREACH on any non-loopback send,
// so this cross-ns delivery could not happen -- the test failing vs passing proves
// the veth forwarding.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sched.h>
#include <errno.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/wait.h>

#define PR_INDEX_VETH 0x49445856u          /* 'IDXV' */
#define HOST_IP  ((10u << 24) | (9u << 16) | (0u << 8) | 1u)  /* 10.9.0.1 (host end)  */
#define CHILD_IP ((10u << 24) | (9u << 16) | (0u << 8) | 2u)  /* 10.9.0.2 (child end) */

int main(void) {
    const int PORT = 16200;

    // Parent lives in the host netns and runs a UDP server.
    int srv = socket(AF_INET, SOCK_DGRAM, 0);
    if (srv < 0) { printf("VETH FAIL server socket\n"); return 1; }
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(PORT);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(srv, (struct sockaddr *)&a, sizeof a) != 0) { printf("VETH FAIL bind errno=%d\n", errno); return 1; }

    pid_t c = fork();
    if (c < 0) { printf("VETH FAIL fork\n"); return 1; }
    if (c == 0) {
        if (unshare(CLONE_NEWNET) != 0) _exit(21);   // enter a fresh container netns
        // Wire a veth pair: host end (netns 0, 10.9.0.1) <-> this end (child ns, 10.9.0.2).
        if (prctl(PR_INDEX_VETH, (unsigned long)HOST_IP, (unsigned long)CHILD_IP, 0, 0) != 0) _exit(22);
        int s = socket(AF_INET, SOCK_DGRAM, 0);      // in the container netns
        if (s < 0) _exit(23);
        struct sockaddr_in d; memset(&d, 0, sizeof d);
        d.sin_family = AF_INET;
        d.sin_port = htons(PORT);
        d.sin_addr.s_addr = htonl(HOST_IP);          // send across the veth to the host end
        if (sendto(s, "veth", 4, 0, (struct sockaddr *)&d, sizeof d) != 4) _exit(24);
        close(s);
        _exit(0);
    }

    // Parent: the datagram arrives only if it crossed the veth into the host netns.
    char buf[8] = {0};
    struct sockaddr_in from; socklen_t fl = sizeof from;
    int n = recvfrom(srv, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
    int st = 0; waitpid(c, &st, 0);
    close(srv);
    unsigned peer = ntohl(from.sin_addr.s_addr);
    if (n == 4 && memcmp(buf, "veth", 4) == 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        printf("VETH PASS (cross-netns veth: container 10.9.0.2 -> host 10.9.0.1:%d delivered, src=%u.%u.%u.%u)\n",
               PORT, (peer >> 24) & 0xff, (peer >> 16) & 0xff, (peer >> 8) & 0xff, peer & 0xff);
        return 0;
    }
    printf("VETH FAIL n=%d st=0x%x code=%d\n", n, st, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    return 1;
}
