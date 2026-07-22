// veth pair, TCP: a full TCP connection crossing a veth link between a container
// netns and the host netns.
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
#define HOST_IP  ((10u << 24) | (9u << 16) | (1u << 8) | 1u)  /* 10.9.1.1 */
#define CHILD_IP ((10u << 24) | (9u << 16) | (1u << 8) | 2u)  /* 10.9.1.2 */

int main(void) {
    const int PORT = 16400;
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) { printf("VETHTCP FAIL server socket\n"); return 1; }
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons(PORT); a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(srv, (struct sockaddr *)&a, sizeof a) != 0) { printf("VETHTCP FAIL bind errno=%d\n", errno); return 1; }
    if (listen(srv, 4) != 0) { printf("VETHTCP FAIL listen errno=%d\n", errno); return 1; }

    pid_t c = fork();
    if (c < 0) { printf("VETHTCP FAIL fork\n"); return 1; }
    if (c == 0) {
        if (unshare(CLONE_NEWNET) != 0) _exit(21);
        if (prctl(PR_INDEX_VETH, (unsigned long)HOST_IP, (unsigned long)CHILD_IP, 0, 0) != 0) _exit(22);
        int s = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in d; memset(&d, 0, sizeof d);
        d.sin_family = AF_INET; d.sin_port = htons(PORT); d.sin_addr.s_addr = htonl(HOST_IP);
        if (connect(s, (struct sockaddr *)&d, sizeof d) != 0) _exit(23);
        if (write(s, "ping", 4) != 4) _exit(24);
        char b[8] = {0};
        int r = read(s, b, 4);
        if (r != 4 || memcmp(b, "pong", 4) != 0) _exit(25);
        close(s);
        _exit(0);
    }
    struct sockaddr_in ca; socklen_t cl = sizeof ca;
    int cfd = accept(srv, (struct sockaddr *)&ca, &cl);
    if (cfd < 0) { printf("VETHTCP FAIL accept errno=%d\n", errno); kill(c, 9); waitpid(c, 0, 0); return 1; }
    char b[8] = {0};
    int n = read(cfd, b, 4);
    if (n == 4 && memcmp(b, "ping", 4) == 0) write(cfd, "pong", 4);
    close(cfd);

    int st = 0; waitpid(c, &st, 0);
    close(srv);
    if (n == 4 && WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        printf("VETHTCP PASS (TCP connection across veth: container -> host, echo ok)\n");
        return 0;
    }
    printf("VETHTCP FAIL n=%d st=0x%x code=%d\n", n, st, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    return 1;
}
