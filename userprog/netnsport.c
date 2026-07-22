// Per-network-namespace port space. Each netns has its own bind table, so two
// different namespaces can each bind the SAME port, while a second bind of that
// port WITHIN one namespace still conflicts. Before the kernel change the port
// table was global, so the cross-namespace bind was wrongly rejected.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sched.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/wait.h>

static int bind_udp(int port) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0) { close(s); return -1; }
    return s;
}

int main(void) {
    const int PORT = 15500;

    // Namespace 1 (parent): bind PORT and keep it open.
    if (unshare(CLONE_NEWNET) != 0) { printf("NETNSPORT FAIL unshare errno=%d\n", errno); return 1; }
    int s1 = bind_udp(PORT);
    if (s1 < 0) { printf("NETNSPORT FAIL ns1 bind errno=%d\n", errno); return 1; }

    pid_t c = fork();
    if (c < 0) { printf("NETNSPORT FAIL fork\n"); return 1; }
    if (c == 0) {
        if (unshare(CLONE_NEWNET) != 0) _exit(21); // namespace 2
        int s2 = bind_udp(PORT);         // same port, different ns -> must SUCCEED
        if (s2 < 0) _exit(22);           // port space not isolated
        int s3 = bind_udp(PORT);         // same port, SAME ns -> must FAIL
        if (s3 >= 0) { close(s3); _exit(23); } // intra-ns conflict not enforced
        close(s2);
        _exit(0);
    }

    int st = 0; waitpid(c, &st, 0);
    close(s1);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        printf("NETNSPORT PASS (same UDP port bindable in two netns; conflict still enforced within one)\n");
        return 0;
    }
    printf("NETNSPORT FAIL child st=0x%x code=%d\n", st, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    return 1;
}
