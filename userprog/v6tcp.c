// 真原生 IPv6 M2: native v6 TCP loopback preserving the FULL 16-byte address.
// A server binds a native v6 address (fec0::/fd00::) and listens; a forked client
// binds a DISTINCT native v6 source and connects; they exchange bytes over the
// stream. The decisive check: accept() reports the client's true 16-byte address
// -- the legacy v4-mapped TCP path would collapse it to ::ffff:0.0.0.x. Fully
// self-contained (single machine, loopback), no external v6 needed.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/wait.h>

#define SPORT 18080
#define CPORT 18090
static const char *SADDR = "fec0::100:0:0:1"; // server
static const char *CADDR = "fec0::200:0:0:2"; // client (distinct high bytes)

static void fill(struct sockaddr_in6 *a, const char *ip, int port) {
    memset(a, 0, sizeof *a);
    a->sin6_family = AF_INET6;
    a->sin6_port = htons(port);
    inet_pton(AF_INET6, ip, &a->sin6_addr);
}

/* An address for lo, as `ip addr add IP/BITS dev lo` gives it one. (Nobody can bind to what is not his.) */
static int lo_has(int family,const char *ip,int bits) {
    struct { struct nlmsghdr n; struct ifaddrmsg a; struct rtattr r; unsigned char ip[16]; } q;
    struct { struct nlmsghdr n; struct nlmsgerr e; char more[200]; } a;
    memset(&q,0,sizeof q);
    q.n=(struct nlmsghdr){.nlmsg_type=RTM_NEWADDR,.nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK|NLM_F_CREATE|NLM_F_EXCL,.nlmsg_seq=1};
    q.a=(struct ifaddrmsg){.ifa_family=family,.ifa_prefixlen=bits,.ifa_flags=IFA_F_NODAD,.ifa_index=1};
    q.r.rta_type=IFA_LOCAL;
    q.r.rta_len=RTA_LENGTH(family==AF_INET?4:16);
    q.n.nlmsg_len=NLMSG_LENGTH(sizeof q.a)+q.r.rta_len;
    inet_pton(family,ip,q.ip);
    int s=socket(AF_NETLINK,SOCK_RAW,NETLINK_ROUTE);
    int ok=s>=0 && send(s,&q,q.n.nlmsg_len,0)==(ssize_t)q.n.nlmsg_len && recv(s,&a,sizeof a,0)>=(ssize_t)NLMSG_LENGTH(4)
        && a.n.nlmsg_type==NLMSG_ERROR && (!a.e.error || a.e.error==-EEXIST);
    close(s);
    return ok;
}

int main(void) {
    if (!lo_has(AF_INET6, SADDR, 128) || !lo_has(AF_INET6, CADDR, 128)) { printf("V6TCP FAIL addresses for lo\n"); return 1; }
    int lf = socket(AF_INET6, SOCK_STREAM, 0);
    if (lf < 0) { printf("V6TCP FAIL socket\n"); return 1; }
    struct sockaddr_in6 sa; fill(&sa, SADDR, SPORT);
    if (bind(lf, (struct sockaddr *)&sa, sizeof sa) != 0) { printf("V6TCP FAIL bind\n"); return 1; }
    if (listen(lf, 4) != 0) { printf("V6TCP FAIL listen\n"); return 1; }

    pid_t pid = fork();
    if (pid < 0) { printf("V6TCP FAIL fork\n"); return 1; }
    if (pid == 0) {
        int c = socket(AF_INET6, SOCK_STREAM, 0);
        struct sockaddr_in6 ca; fill(&ca, CADDR, CPORT);
        if (bind(c, (struct sockaddr *)&ca, sizeof ca) != 0) _exit(2);
        usleep(150000); // let the parent reach accept()
        struct sockaddr_in6 da; fill(&da, SADDR, SPORT);
        if (connect(c, (struct sockaddr *)&da, sizeof da) != 0) _exit(3);
        if (write(c, "HELLO6", 6) != 6) _exit(4);
        char b[16] = {0};
        int n = (int)read(c, b, sizeof b - 1);
        if (n != 4 || strcmp(b, "ACK6") != 0) _exit(5);
        _exit(0);
    }

    struct sockaddr_in6 pa; socklen_t pl = sizeof pa;
    int a = accept(lf, (struct sockaddr *)&pa, &pl);
    if (a < 0) { printf("V6TCP FAIL accept\n"); return 1; }
    char b[16] = {0};
    int n = (int)read(a, b, sizeof b - 1);
    if (n != 6 || strcmp(b, "HELLO6") != 0) { printf("V6TCP FAIL server read n=%d '%s'\n", n, b); return 1; }
    // Decisive native-v6 check: the accepted peer address is the FULL client addr.
    struct in6_addr want; inet_pton(AF_INET6, CADDR, &want);
    if (pa.sin6_family != AF_INET6 || memcmp(&pa.sin6_addr, &want, 16) != 0) {
        char got[64] = {0}; inet_ntop(AF_INET6, &pa.sin6_addr, got, sizeof got);
        printf("V6TCP FAIL peer not native: %s (want %s)\n", got, CADDR);
        return 1;
    }
    if (write(a, "ACK6", 4) != 4) { printf("V6TCP FAIL server write\n"); return 1; }

    int st = 0; waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) { printf("V6TCP FAIL client exit=%d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1); return 1; }
    printf("V6TCP PASS (native v6 TCP loopback: stream over fec0::, accept reports full 16-byte peer %s)\n", CADDR);
    close(a); close(lf);
    return 0;
}
