// veth block-4: move an interface into a netns by IFLA_NET_NS_FD (attr 28) --
// how real `ip link set <if> netns <name>` and container runtimes (runc/docker)
// do it: they pass the target netns as an OPEN fd (/proc/<pid>/ns/net), not a pid.
// Identical to vethnlw.c except step 3 carries an nsfd (attr 28) rather than a pid
// (attr 19). If the kernel ignores attr 28 the peer stays in ns 0, the veth is
// never wired, and the child's cross-ns UDP never arrives -> recvfrom times out.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <sys/wait.h>

#define RTM_NEWLINK 16
#define RTM_GETLINK 18
#define RTM_NEWADDR 20
#define NLM_F_REQUEST 0x001
#define NLM_F_ACK     0x004
#define NLM_F_EXCL    0x200
#define NLM_F_CREATE  0x400
#define NLM_F_DUMP    0x300
#define IFLA_IFNAME    3
#define IFLA_LINKINFO  18
#define IFLA_NET_NS_FD 28
#define IFLA_INFO_KIND 1
#define IFLA_INFO_DATA 2
#define VETH_INFO_PEER 1
#define IFA_LOCAL 2

static int align4(int x) { return (x + 3) & ~3; }
static int put(unsigned char *b, int off, unsigned short type, const void *p, int plen) {
    int len = 4 + plen;
    b[off] = len & 0xff; b[off + 1] = (len >> 8) & 0xff;
    b[off + 2] = type & 0xff; b[off + 3] = (type >> 8) & 0xff;
    if (p && plen) memcpy(b + off + 4, p, plen);
    return align4(off + len);
}
static void hdr(unsigned char *m, uint32_t len, unsigned short type, unsigned short flags, uint32_t seq) {
    m[0]=len&0xff; m[1]=(len>>8)&0xff; m[2]=0; m[3]=0;
    m[4]=type&0xff; m[5]=(type>>8)&0xff; m[6]=flags&0xff; m[7]=(flags>>8)&0xff;
    m[8]=seq&0xff; m[9]=(seq>>8)&0xff; m[10]=0; m[11]=0;
}
static int nlreq(int fd, unsigned char *msg, int len, int seq) {
    if (write(fd, msg, len) != len) return -1;
    unsigned char r[256];
    int n = (int)read(fd, r, sizeof r);
    if (n < 20) return -2;
    int32_t err = (int32_t)(r[16] | (r[17]<<8) | (r[18]<<16) | ((uint32_t)r[19]<<24));
    (void)seq;
    return err;
}
static int getifindex(int fd, const char *want) {
    unsigned char req[32]; memset(req,0,sizeof req);
    hdr(req, 20, RTM_GETLINK, NLM_F_REQUEST|NLM_F_DUMP, 9);
    if (write(fd, req, 20) != 20) return -1;
    unsigned char d[2048]; int dn = (int)read(fd, d, sizeof d);
    int off = 0;
    while (off + 16 <= dn) {
        uint32_t len = d[off]|(d[off+1]<<8)|(d[off+2]<<16)|((uint32_t)d[off+3]<<24);
        uint16_t t = d[off+4]|(d[off+5]<<8);
        if (len < 16 || off+(int)len > dn) break;
        if (t == RTM_NEWLINK && len >= 32) {
            uint32_t idx = d[off+20]|(d[off+21]<<8)|(d[off+22]<<16)|((uint32_t)d[off+23]<<24);
            int ao = off+32;
            while (ao+4 <= off+(int)len) {
                uint16_t alen=d[ao]|(d[ao+1]<<8), atype=d[ao+2]|(d[ao+3]<<8);
                if (alen<4||ao+alen>off+(int)len) break;
                if (atype==IFLA_IFNAME && strcmp((char*)&d[ao+4], want)==0) return (int)idx;
                ao += align4(alen);
            }
        }
        off += align4(len);
    }
    return -1;
}

int main(void) {
    const int PORT = 16700;
    unsigned char hostip[4] = {10,9,7,1}, childip[4] = {10,9,7,2};
    int p2c[2], c2p[2];
    if (pipe(p2c) != 0 || pipe(c2p) != 0) { printf("VETHNSFD FAIL pipe\n"); return 1; }

    pid_t child = fork();
    if (child < 0) { printf("VETHNSFD FAIL fork\n"); return 1; }
    if (child == 0) {
        if (unshare(CLONE_NEWNET) != 0) _exit(21);
        char x; write(c2p[1], "u", 1);
        if (read(p2c[0], &x, 1) != 1) _exit(22);
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in d; memset(&d,0,sizeof d);
        d.sin_family=AF_INET; d.sin_port=htons(PORT);
        memcpy(&d.sin_addr, hostip, 4);
        if (sendto(s, "hi", 2, 0, (struct sockaddr*)&d, sizeof d) != 2) _exit(23);
        close(s);
        _exit(0);
    }

    char x; read(c2p[0], &x, 1);
    // Open the child's net namespace as an fd -- this is what we hand netlink.
    char nspath[64];
    snprintf(nspath, sizeof nspath, "/proc/%d/ns/net", (int)child);
    int nsfd = open(nspath, O_RDONLY);
    if (nsfd < 0) { printf("VETHNSFD FAIL open nsfd\n"); return 1; }

    int fd = socket(16, 3, 0 /*NETLINK_ROUTE*/);
    if (fd < 0) { printf("VETHNSFD FAIL netlink socket\n"); return 1; }

    // 1) create pair vfA/vfB
    unsigned char msg[512]; memset(msg,0,sizeof msg);
    unsigned char peer[64]; memset(peer,0,sizeof peer);
    int po = put(peer, 16, IFLA_IFNAME, "vfB", 4);
    unsigned char idata[96]; memset(idata,0,sizeof idata);
    int io = put(idata, 0, VETH_INFO_PEER, peer, po);
    unsigned char linfo[160]; memset(linfo,0,sizeof linfo);
    int lo = put(linfo, 0, IFLA_INFO_KIND, "veth", 4);
    lo = put(linfo, lo, IFLA_INFO_DATA, idata, io);
    int o = put(msg, 32, IFLA_IFNAME, "vfA", 4);
    o = put(msg, o, IFLA_LINKINFO, linfo, lo);
    hdr(msg, o, RTM_NEWLINK, NLM_F_REQUEST|NLM_F_ACK|NLM_F_CREATE|NLM_F_EXCL, 1);
    if (nlreq(fd, msg, o, 1) != 0) { printf("VETHNSFD FAIL create\n"); return 1; }

    int ia = getifindex(fd, "vfA"), ib = getifindex(fd, "vfB");
    if (ia < 0 || ib < 0) { printf("VETHNSFD FAIL ifindex a=%d b=%d\n", ia, ib); return 1; }

    // 2) addr add on each end
    for (int e = 0; e < 2; ++e) {
        memset(msg,0,sizeof msg);
        msg[16]=2 /*AF_INET*/; msg[17]=24 /*prefixlen*/; msg[19]=0;
        uint32_t idx = e ? (uint32_t)ib : (uint32_t)ia;
        msg[20]=idx&0xff; msg[21]=(idx>>8)&0xff;
        int ao = put(msg, 24, IFA_LOCAL, e ? childip : hostip, 4);
        hdr(msg, ao, RTM_NEWADDR, NLM_F_REQUEST|NLM_F_ACK|NLM_F_CREATE, 2+e);
        if (nlreq(fd, msg, ao, 2+e) != 0) { printf("VETHNSFD FAIL addr %d\n", e); return 1; }
    }

    // 3) *** move vfB into the child's netns via IFLA_NET_NS_FD (attr 28) ***
    memset(msg,0,sizeof msg);
    { uint32_t idx=(uint32_t)ib; msg[20]=idx&0xff; msg[21]=(idx>>8)&0xff; }
    int32_t nsfd_i = nsfd;
    unsigned char fdb[4] = {(unsigned char)(nsfd_i&0xff),(unsigned char)((nsfd_i>>8)&0xff),
                            (unsigned char)((nsfd_i>>16)&0xff),(unsigned char)((nsfd_i>>24)&0xff)};
    int so = put(msg, 32, IFLA_NET_NS_FD, fdb, 4);
    hdr(msg, so, RTM_NEWLINK, NLM_F_REQUEST|NLM_F_ACK, 5);
    if (nlreq(fd, msg, so, 5) != 0) { printf("VETHNSFD FAIL setnsfd\n"); return 1; }

    // 4) bring both ends up
    for (int e = 0; e < 2; ++e) {
        memset(msg,0,sizeof msg);
        uint32_t idx = e ? (uint32_t)ib : (uint32_t)ia;
        msg[20]=idx&0xff; msg[21]=(idx>>8)&0xff;
        msg[24]=1; msg[28]=1;
        hdr(msg, 32, RTM_NEWLINK, NLM_F_REQUEST|NLM_F_ACK, 6+e);
        if (nlreq(fd, msg, 32, 6+e) != 0) { printf("VETHNSFD FAIL up %d\n", e); return 1; }
    }
    close(fd);
    close(nsfd);

    // 5) host-ns UDP server; a bounded timeout so a dropped move FAILs (not hangs).
    int srv = socket(AF_INET, SOCK_DGRAM, 0);
    struct timeval tv = { 4, 0 };
    setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct sockaddr_in a; memset(&a,0,sizeof a);
    a.sin_family=AF_INET; a.sin_port=htons(PORT); memcpy(&a.sin_addr, hostip, 4);
    if (bind(srv, (struct sockaddr*)&a, sizeof a) != 0) { printf("VETHNSFD FAIL bind\n"); return 1; }
    write(p2c[1], "g", 1);
    char buf[8]={0}; struct sockaddr_in from; socklen_t fl=sizeof from;
    int n = (int)recvfrom(srv, buf, sizeof buf, 0, (struct sockaddr*)&from, &fl);
    close(srv);
    int st=0; waitpid(child, &st, 0);
    if (n == 2 && buf[0]=='h' && buf[1]=='i') {
        printf("VETHNSFD PASS (veth peer moved into netns via IFLA_NET_NS_FD: child->host UDP delivered)\n");
        return 0;
    }
    printf("VETHNSFD FAIL n=%d st=0x%x\n", n, st);
    return 1;
}
