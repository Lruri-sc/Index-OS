// Regression for the 2026-07 "修修补补" batch:
//   B2 fsuid/fsgid reset on set*id  (linux_abi setuid/setresuid/setgid/setresgid)
//   B6 netlink RTM_GETADDR dump     (linux_abi netlink_build_getaddr)
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/fsuid.h>

// ---- B2: pinning fsuid/fsgid then a set*id call must reset it to follow the
// new euid/egid (Linux semantics). Read back via setfsuid/setfsgid's return
// value, which is the PREVIOUS fs id -- no filesystem needed. -----------------
static int test_fsuidrst(void) {
    if (geteuid() != 0) { printf("FSUIDRST SKIP (needs uid0, euid=%d)\n", (int)geteuid()); return 1; }

    // uid side, via setuid: pin fsuid=1000, then setuid(0) must reset it.
    setfsuid(1000);                 // fsuid <- 1000 (returns old)
    setuid(0);                      // must reset fsuid to follow euid (=0)
    int ou = setfsuid(2000);        // returns the fsuid in effect BEFORE this call
    // (ou is now the observed post-setuid fsuid: 0 if reset, 1000 if not.)

    // gid side, via setresgid: pin fsgid=1000, then setresgid(0,0,0) must reset.
    setfsgid(1000);
    setresgid(0, 0, 0);
    int og = setfsgid(2000);

    if (ou != 0) { printf("FSUIDRST FAIL fsuid=%d after setuid(0) (want 0; not reset)\n", ou); return 0; }
    if (og != 0) { printf("FSUIDRST FAIL fsgid=%d after setresgid (want 0; not reset)\n", og); return 0; }
    printf("FSUIDRST PASS (fsuid & fsgid reset by set*id)\n");
    return 1;
}

// ---- B6: RTM_GETADDR must dump at least lo = 127.0.0.1. --------------------
static unsigned le32(const unsigned char *b) { return b[0] | (b[1] << 8) | (b[2] << 16) | ((unsigned)b[3] << 24); }
static unsigned le16(const unsigned char *b) { return b[0] | (b[1] << 8); }

static int test_nladdr(void) {
    int fd = socket(16 /*AF_NETLINK*/, 3 /*SOCK_RAW*/, 0 /*NETLINK_ROUTE*/);
    if (fd < 0) { printf("NLADDR FAIL socket\n"); return 0; }

    unsigned char req[24];
    memset(req, 0, sizeof req);
    req[0] = 24;                         // nlmsg_len = 24 (LE32)
    req[4] = 22;                         // nlmsg_type = RTM_GETADDR (LE16)
    req[6] = 0x01; req[7] = 0x03;        // nlmsg_flags = NLM_F_REQUEST|NLM_F_DUMP (0x0301)
    req[8] = 1;                          // nlmsg_seq
    // req[16] = ifaddrmsg.ifa_family = AF_UNSPEC (0)
    if (write(fd, req, sizeof req) != (ssize_t)sizeof req) { printf("NLADDR FAIL write\n"); close(fd); return 0; }

    unsigned char buf[2048];
    ssize_t n = read(fd, buf, sizeof buf);
    close(fd);
    if (n <= 0) { printf("NLADDR FAIL read n=%zd\n", n); return 0; }

    int found_lo = 0, newaddr_msgs = 0;
    unsigned o = 0;
    while (o + 16 <= (unsigned)n) {
        unsigned mlen = le32(buf + o);
        unsigned mtype = le16(buf + o + 4);
        if (mlen < 16 || o + mlen > (unsigned)n) break;
        if (mtype == 3 /*NLMSG_DONE*/) break;
        if (mtype == 20 /*RTM_NEWADDR*/) {
            newaddr_msgs++;
            unsigned a = o + 16 + 8; // skip nlmsghdr(16)+ifaddrmsg(8) -> first rtattr
            while (a + 4 <= o + mlen) {
                unsigned rlen = le16(buf + a);
                unsigned rtype = le16(buf + a + 2);
                if (rlen < 4 || a + rlen > o + mlen) break;
                if ((rtype == 1 /*IFA_ADDRESS*/ || rtype == 2 /*IFA_LOCAL*/) && rlen >= 8) {
                    const unsigned char *ip = buf + a + 4;
                    if (ip[0] == 127 && ip[1] == 0 && ip[2] == 0 && ip[3] == 1) found_lo = 1;
                }
                a += (rlen + 3) & ~3u;
            }
        }
        o += (mlen + 3) & ~3u;
    }
    if (!found_lo) { printf("NLADDR FAIL (no lo 127.0.0.1 in %d RTM_NEWADDR msgs)\n", newaddr_msgs); return 0; }
    printf("NLADDR PASS (%d addr msgs, lo present)\n", newaddr_msgs);
    return 1;
}

// RTM_GETROUTE must return at least one RTM_NEWROUTE (24). eth0 gets a DHCP addr
// under SLIRP, so the default route + subnet route should be present.
static int test_nlroute(void) {
    int fd = socket(16, 3, 0);
    if (fd < 0) { printf("NLROUTE FAIL socket\n"); return 0; }
    unsigned char req[24];
    memset(req, 0, sizeof req);
    req[0] = 24; req[4] = 26 /*RTM_GETROUTE*/; req[6] = 0x01; req[7] = 0x03; req[8] = 1;
    if (write(fd, req, sizeof req) != (ssize_t)sizeof req) { printf("NLROUTE FAIL write\n"); close(fd); return 0; }
    unsigned char buf[2048];
    ssize_t n = read(fd, buf, sizeof buf);
    close(fd);
    if (n <= 0) { printf("NLROUTE FAIL read n=%zd\n", n); return 0; }
    int routes = 0;
    unsigned o = 0;
    while (o + 16 <= (unsigned)n) {
        unsigned mlen = le32(buf + o), mtype = le16(buf + o + 4);
        if (mlen < 16 || o + mlen > (unsigned)n) break;
        if (mtype == 3 /*DONE*/) break;
        if (mtype == 24 /*RTM_NEWROUTE*/) routes++;
        o += (mlen + 3) & ~3u;
    }
    if (routes < 1) { printf("NLROUTE FAIL (no RTM_NEWROUTE)\n"); return 0; }
    printf("NLROUTE PASS (%d route msgs)\n", routes);
    return 1;
}

int main(void) {
    int ok = 1;
    ok &= test_fsuidrst();
    ok &= test_nladdr();
    ok &= test_nlroute();
    printf("FIXUPS %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
