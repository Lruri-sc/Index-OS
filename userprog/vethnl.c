// veth block-4 milestone 1: drive veth-pair creation over NETLINK_ROUTE with the
// exact wire format iproute2's `ip link add <a> type veth peer name <b>` sends --
// a single RTM_NEWLINK carrying nested IFLA_LINKINFO{INFO_KIND="veth",
// INFO_DATA{VETH_INFO_PEER{ifinfomsg + IFLA_IFNAME}}}. Then RTM_GETLINK-dumps and
// checks both ends show up. This validates the kernel's nested-attribute parser
// against the real iproute2 layout (no iproute2 binary needed in the rootfs).
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <sys/socket.h>

#define NETLINK_ROUTE   0
#define RTM_NEWLINK     16
#define RTM_GETLINK     18
#define NLM_F_REQUEST   0x001
#define NLM_F_ACK       0x004
#define NLM_F_EXCL      0x200
#define NLM_F_CREATE    0x400
#define NLM_F_DUMP      0x300
#define IFLA_IFNAME     3
#define IFLA_LINKINFO   18
#define IFLA_INFO_KIND  1
#define IFLA_INFO_DATA  2
#define VETH_INFO_PEER  1
#define NLMSG_ERROR     2

static int align4(int x) { return (x + 3) & ~3; }

// Append an rtattr {u16 len, u16 type, payload} at off; return new aligned off.
static int put(unsigned char *b, int off, unsigned short type, const void *p, int plen) {
    int len = 4 + plen;
    b[off] = len & 0xff; b[off + 1] = (len >> 8) & 0xff;
    b[off + 2] = type & 0xff; b[off + 3] = (type >> 8) & 0xff;
    if (p && plen) memcpy(b + off + 4, p, plen);
    return align4(off + len);
}

int main(void) {
    int fd = socket(16 /*AF_NETLINK*/, 3 /*SOCK_RAW*/, NETLINK_ROUTE);
    if (fd < 0) { printf("VETHNL FAIL socket\n"); return 1; }

    // ---- Build RTM_NEWLINK create for veth pair vnlA <-> vnlB ----
    unsigned char msg[512];
    memset(msg, 0, sizeof msg);
    // nlmsghdr(16) + ifinfomsg(16) then attrs
    int o = 32;
    // Nested VETH_INFO_PEER inner = ifinfomsg(16 zero) + IFLA_IFNAME("vnlB")
    unsigned char peer[64]; memset(peer, 0, sizeof peer);
    int po = 16; // after the peer's ifinfomsg
    po = put(peer, po, IFLA_IFNAME, "vnlB", 5);
    // INFO_DATA = VETH_INFO_PEER{peer}
    unsigned char idata[96]; memset(idata, 0, sizeof idata);
    int io = put(idata, 0, VETH_INFO_PEER, peer, po);
    // LINKINFO = INFO_KIND("veth") + INFO_DATA{idata}
    unsigned char linfo[160]; memset(linfo, 0, sizeof linfo);
    int lo = 0;
    lo = put(linfo, lo, IFLA_INFO_KIND, "veth", 4);
    lo = put(linfo, lo, IFLA_INFO_DATA, idata, io);
    // top attrs: IFLA_IFNAME("vnlA") + IFLA_LINKINFO{linfo}
    o = put(msg, o, IFLA_IFNAME, "vnlA", 5);
    o = put(msg, o, IFLA_LINKINFO, linfo, lo);
    // nlmsghdr
    uint32_t mlen = o;
    msg[0] = mlen & 0xff; msg[1] = (mlen >> 8) & 0xff; msg[2] = 0; msg[3] = 0;
    msg[4] = RTM_NEWLINK & 0xff; msg[5] = (RTM_NEWLINK >> 8) & 0xff;
    uint16_t flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    msg[6] = flags & 0xff; msg[7] = (flags >> 8) & 0xff;
    msg[8] = 1; // seq

    if (write(fd, msg, mlen) != (long)mlen) { printf("VETHNL FAIL write newlink\n"); return 1; }
    unsigned char resp[512];
    int r = (int)read(fd, resp, sizeof resp);
    if (r < 20) { printf("VETHNL FAIL short ack r=%d\n", r); return 1; }
    uint16_t rtype = resp[4] | (resp[5] << 8);
    int32_t err = (int32_t)(resp[16] | (resp[17] << 8) | (resp[18] << 16) | ((uint32_t)resp[19] << 24));
    if (rtype != NLMSG_ERROR || err != 0) { printf("VETHNL FAIL newlink ack type=%d err=%d\n", rtype, err); return 1; }

    // ---- RTM_GETLINK dump, verify vnlA + vnlB present ----
    unsigned char req[32]; memset(req, 0, sizeof req);
    req[0] = 20; req[4] = RTM_GETLINK & 0xff; req[5] = (RTM_GETLINK >> 8) & 0xff;
    uint16_t gflags = NLM_F_REQUEST | NLM_F_DUMP;
    req[6] = gflags & 0xff; req[7] = (gflags >> 8) & 0xff; req[8] = 2; // seq
    req[16] = 0 /*AF_UNSPEC ifinfomsg*/;
    if (write(fd, req, 20) != 20) { printf("VETHNL FAIL write getlink\n"); return 1; }
    unsigned char dump[2048];
    int dn = (int)read(fd, dump, sizeof dump);
    if (dn <= 0) { printf("VETHNL FAIL getlink read\n"); return 1; }
    // Walk the RTM_NEWLINK messages: collect names + vnlA's ifindex.
    uint32_t idx_a = 0;
    int found_a = 0, found_b = 0, off = 0;
    while (off + 16 <= dn) {
        uint32_t len = dump[off] | (dump[off+1]<<8) | (dump[off+2]<<16) | ((uint32_t)dump[off+3]<<24);
        uint16_t t = dump[off+4] | (dump[off+5]<<8);
        if (len < 16 || off + (int)len > dn) break;
        if (t == RTM_NEWLINK && len >= 32) {
            uint32_t idx = dump[off+20]|(dump[off+21]<<8)|(dump[off+22]<<16)|((uint32_t)dump[off+23]<<24);
            int ao = off + 32;
            while (ao + 4 <= off + (int)len) {
                uint16_t alen = dump[ao] | (dump[ao+1]<<8);
                uint16_t atype = dump[ao+2] | (dump[ao+3]<<8);
                if (alen < 4 || ao + alen > off + (int)len) break;
                if (atype == IFLA_IFNAME) {
                    const char *nm = (const char *)&dump[ao+4];
                    if (strcmp(nm, "vnlA") == 0) { found_a = 1; idx_a = idx; }
                    if (strcmp(nm, "vnlB") == 0) found_b = 1;
                }
                ao += align4(alen);
            }
        }
        off += align4(len);
    }
    if (!found_a || !found_b) { printf("VETHNL FAIL not listed a=%d b=%d\n", found_a, found_b); return 1; }

    // ---- RTM_DELLINK vnlA: both ends must disappear from the next dump ----
    #define RTM_DELLINK 17
    unsigned char del[32]; memset(del, 0, sizeof del);
    del[0] = 32; del[4] = RTM_DELLINK & 0xff; del[5] = (RTM_DELLINK >> 8) & 0xff;
    del[6] = (NLM_F_REQUEST | NLM_F_ACK) & 0xff; del[8] = 3; // seq
    del[20] = idx_a & 0xff; del[21] = (idx_a >> 8) & 0xff; // ifi_index
    if (write(fd, del, 32) != 32) { printf("VETHNL FAIL write dellink\n"); return 1; }
    unsigned char dresp[64]; int dr = (int)read(fd, dresp, sizeof dresp);
    int32_t derr = (dr >= 20) ? (int32_t)(dresp[16]|(dresp[17]<<8)|(dresp[18]<<16)|((uint32_t)dresp[19]<<24)) : -999;
    if (derr != 0) { printf("VETHNL FAIL dellink err=%d\n", derr); return 1; }
    // re-dump, verify vnlA/vnlB gone
    req[8] = 4;
    write(fd, req, 20);
    int dn2 = (int)read(fd, dump, sizeof dump);
    int still = 0, o2 = 0;
    while (o2 + 16 <= dn2) {
        uint32_t len = dump[o2]|(dump[o2+1]<<8)|(dump[o2+2]<<16)|((uint32_t)dump[o2+3]<<24);
        uint16_t t = dump[o2+4]|(dump[o2+5]<<8);
        if (len < 16 || o2+(int)len > dn2) break;
        if (t == RTM_NEWLINK && len >= 32) {
            int ao = o2+32;
            while (ao+4 <= o2+(int)len) {
                uint16_t alen=dump[ao]|(dump[ao+1]<<8), atype=dump[ao+2]|(dump[ao+3]<<8);
                if (alen<4||ao+alen>o2+(int)len) break;
                if (atype==IFLA_IFNAME) { const char*nm=(const char*)&dump[ao+4]; if(!strcmp(nm,"vnlA")||!strcmp(nm,"vnlB")) still=1; }
                ao += align4(alen);
            }
        }
        o2 += align4(len);
    }
    close(fd);
    if (still) { printf("VETHNL FAIL dellink left interfaces behind\n"); return 1; }
    printf("VETHNL PASS (RTM_NEWLINK create + GETLINK show + RTM_DELLINK remove, slots reclaimed)\n");
    return 0;
}
