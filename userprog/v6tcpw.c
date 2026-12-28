// 真原生 IPv6 TCP wire-format: native v6 TCP now carries every byte through a
// REAL IPv6+TCP encode/decode/checksum round-trip (v6_tcp_roundtrip) before
// delivery. This test streams a 3000-byte VARIED payload EACH WAY over a
// native-v6 loopback connection and checks byte-exact arrival: a wrong TCP
// checksum, a botched data-offset, or an address/length slip in the wire path
// would corrupt or drop bytes. The 3000 bytes span multiple 1024-byte wire
// segments, exercising the segmentation loop + checksum folding over varied
// data. Self-contained (loopback); no external v6 peer.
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

#define SPORT 18100
#define CPORT 18110
static const char *SADDR = "fd33::11:22:33:1"; // server
static const char *CADDR = "fd44::aa:bb:cc:2"; // client (distinct high bytes)
#define N 3000

// File-scope buffers (keep the user stack small).
static unsigned char c2s[N], s2c[N], rbuf[N];

static void fill(struct sockaddr_in6 *a, const char *ip, int port) {
    memset(a, 0, sizeof *a);
    a->sin6_family = AF_INET6;
    a->sin6_port = htons(port);
    inet_pton(AF_INET6, ip, &a->sin6_addr);
}
// read exactly n bytes (loop); 0 on success, -1 on short/eof/error.
static int readn(int fd, unsigned char *buf, int n) {
    int off = 0;
    while (off < n) {
        int r = (int)read(fd, buf + off, n - off);
        if (r <= 0) return -1;
        off += r;
    }
    return 0;
}
// write exactly n bytes (loop, tolerating a full ring); 0 on success.
static int writen(int fd, const unsigned char *buf, int n) {
    int off = 0;
    while (off < n) {
        int w = (int)write(fd, buf + off, n - off);
        if (w <= 0) { usleep(2000); continue; } // ring full: let reader drain
        off += w;
    }
    return 0;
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
    if (!lo_has(AF_INET6, SADDR, 128) || !lo_has(AF_INET6, CADDR, 128)) { printf("V6TCPW FAIL addresses for lo\n"); return 1; }
    for (int i = 0; i < N; ++i) c2s[i] = (unsigned char)((i * 37 + 11) & 0xff);
    for (int i = 0; i < N; ++i) s2c[i] = (unsigned char)((i * 53 + 7) & 0xff);

    int lf = socket(AF_INET6, SOCK_STREAM, 0);
    if (lf < 0) { printf("V6TCPW FAIL socket\n"); return 1; }
    struct sockaddr_in6 sa; fill(&sa, SADDR, SPORT);
    if (bind(lf, (struct sockaddr *)&sa, sizeof sa) != 0) { printf("V6TCPW FAIL bind\n"); return 1; }
    if (listen(lf, 4) != 0) { printf("V6TCPW FAIL listen\n"); return 1; }

    pid_t pid = fork();
    if (pid < 0) { printf("V6TCPW FAIL fork\n"); return 1; }
    if (pid == 0) {
        int c = socket(AF_INET6, SOCK_STREAM, 0);
        struct sockaddr_in6 ca; fill(&ca, CADDR, CPORT);
        if (bind(c, (struct sockaddr *)&ca, sizeof ca) != 0) _exit(2);
        usleep(150000); // let the parent reach accept()
        struct sockaddr_in6 da; fill(&da, SADDR, SPORT);
        if (connect(c, (struct sockaddr *)&da, sizeof da) != 0) _exit(3);
        if (writen(c, c2s, N) != 0) _exit(4);
        if (readn(c, rbuf, N) != 0) _exit(5);
        if (memcmp(rbuf, s2c, N) != 0) _exit(6);
        _exit(0);
    }

    struct sockaddr_in6 pa; socklen_t pl = sizeof pa;
    int a = accept(lf, (struct sockaddr *)&pa, &pl);
    if (a < 0) { printf("V6TCPW FAIL accept\n"); return 1; }
    if (readn(a, rbuf, N) != 0) { printf("V6TCPW FAIL server read\n"); return 1; }
    if (memcmp(rbuf, c2s, N) != 0) { printf("V6TCPW FAIL c2s payload corrupted through v6+TCP wire\n"); return 1; }
    if (writen(a, s2c, N) != 0) { printf("V6TCPW FAIL server write\n"); return 1; }

    int st = 0; waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        printf("V6TCPW FAIL client exit=%d (6=s2c corrupted)\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        return 1;
    }
    printf("V6TCPW PASS (native v6 TCP over real IPv6+TCP wire: 3000B varied checksum-verified round-trip each way)\n");
    close(a); close(lf);
    return 0;
}
