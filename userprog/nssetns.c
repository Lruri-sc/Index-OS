// Network-namespace fd handle + setns(CLONE_NEWNET): the "join an existing network
// namespace" primitive (nsenter, `docker exec`, and the RTM_SETLINK netns move a
// veth uses). Open /proc/self/ns/net to get a handle to a netns, then setns() into
// it. Test: a child leaves into a fresh isolated netns, then rejoins the parent's
// netns via the inherited handle -- proven by a 127.0.0.1 datagram reaching the
// parent's loopback server (which only works if both ends share one netns).
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sched.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/wait.h>

static int udp_bind(int port) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0) { close(s); return -1; }
    return s;
}

int main(void) {
    const int PORT = 15888;

    // Parent stays in the initial netns with a loopback server + a handle to it.
    int srv = udp_bind(PORT);
    if (srv < 0) { printf("NSSETNS FAIL server bind errno=%d\n", errno); return 1; }
    int nsfd = open("/proc/self/ns/net", O_RDONLY);
    if (nsfd < 0) { printf("NSSETNS FAIL open /proc/self/ns/net errno=%d\n", errno); return 1; }

    pid_t c = fork();
    if (c < 0) { printf("NSSETNS FAIL fork\n"); return 1; }
    if (c == 0) {
        if (unshare(CLONE_NEWNET) != 0) _exit(21);      // leave into a fresh, isolated netns
        if (setns(nsfd, CLONE_NEWNET) != 0) _exit(22);  // rejoin the parent's netns via the handle
        int s = socket(AF_INET, SOCK_DGRAM, 0);         // now created back in the parent's netns
        if (s < 0) _exit(23);
        struct sockaddr_in a; memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_port = htons(PORT);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (sendto(s, "hi", 2, 0, (struct sockaddr *)&a, sizeof a) != 2) _exit(24);
        close(s);
        _exit(0);
    }

    // Parent: the datagram arrives only if the child rejoined this same netns.
    char buf[8] = {0};
    struct sockaddr_in from; socklen_t fl = sizeof from;
    int n = recvfrom(srv, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
    int st = 0; waitpid(c, &st, 0);
    close(srv); close(nsfd);
    if (n == 2 && WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        printf("NSSETNS PASS (/proc/self/ns/net + setns(CLONE_NEWNET) rejoined the netns; loopback delivered)\n");
        return 0;
    }
    printf("NSSETNS FAIL n=%d st=0x%x code=%d\n", n, st, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    return 1;
}
