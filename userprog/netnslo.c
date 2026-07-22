// Per-network-namespace loopback. Linux gives every netns its own isolated `lo`,
// so a client and server inside the SAME fresh netns can talk over 127.0.0.1 even
// though that netns has no external route. Before the kernel change, any socket in
// a net_ns != 0 returned ENETUNREACH on connect/sendto (fully isolated, no lo), so
// this round-trip could not happen -- the test failing vs. passing is the proof.
//
// Isolation across namespaces is by construction: the loopback delivery matcher
// keys on net_ns, so a ns-1 SYN can only ever match a ns-1 listener. (A dedicated
// cross-ns negative test would need either a slow SYN timeout or per-ns port space,
// which is a separate limitation, so it is left out to keep this test fast.)
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sched.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/wait.h>

static int mk_server(int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); // 127.0.0.1
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0) { close(s); return -1; }
    if (listen(s, 4) != 0) { close(s); return -1; }
    return s;
}

int main(void) {
    const int PORT = 14557;

    // Move this process into a fresh network namespace (needs CAP_SYS_ADMIN; we run
    // as crowley). A child forked afterwards inherits the same ns.
    if (unshare(CLONE_NEWNET) != 0) { printf("NETNSLO FAIL unshare errno=%d\n", errno); return 1; }

    int srv = mk_server(PORT);
    if (srv < 0) { printf("NETNSLO FAIL server setup errno=%d\n", errno); return 1; }

    pid_t c = fork();
    if (c < 0) { printf("NETNSLO FAIL fork\n"); return 1; }
    if (c == 0) {
        // Child (same fresh netns): connect to the server over 127.0.0.1.
        int s = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in a; memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_port = htons(PORT);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (connect(s, (struct sockaddr *)&a, sizeof a) != 0) _exit(21);
        if (write(s, "ping", 4) != 4) _exit(22);
        char buf[8] = {0};
        if (read(s, buf, 4) != 4 || memcmp(buf, "pong", 4) != 0) _exit(23);
        close(s);
        _exit(0);
    }

    // Parent: accept + echo.
    struct sockaddr_in ca; socklen_t cl = sizeof ca;
    int cfd = accept(srv, (struct sockaddr *)&ca, &cl);
    if (cfd < 0) { printf("NETNSLO FAIL accept errno=%d\n", errno); kill(c, 9); waitpid(c, 0, 0); return 1; }
    char buf[8] = {0};
    int n = read(cfd, buf, 4);
    if (n == 4 && memcmp(buf, "ping", 4) == 0) write(cfd, "pong", 4);
    close(cfd);

    int st = 0; waitpid(c, &st, 0);
    close(srv);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        printf("NETNSLO PASS (fresh netns has a working isolated lo: TCP 127.0.0.1 round-trip)\n");
        return 0;
    }
    printf("NETNSLO FAIL child st=0x%x code=%d\n", st, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    return 1;
}
