#pragma once

#include <stdint.h>

#include "index/railgun.hpp"

namespace index {

struct PollStamp;

// Goalkeeper (守護神, "the guardian"): who answers questions about links, addresses, routes and
// neighbours, and takes orders for them: by netlink (rtnetlink), by the older ioctls and in
// /proc/net. It keeps nothing itself: all of it is Railgun's and AIMStalker's.

// ---- netlink sockets: `idx` is one that the caller has a reference to ------------------------

int keeper_socket(uint8_t type, int32_t protocol, int ns); // its number, or -errno
void keeper_hold(int idx);
void keeper_drop(int idx);
void keeper_facts(int idx, uint8_t *type, int32_t *protocol);
int keeper_ns(int idx);
// The address `portid`; 0: `own`, the process's number, or another one if that is taken.
// `rights`, here and below: CAP_NET_ADMIN 1.
int64_t keeper_bind(int idx, uint32_t portid, uint32_t groups, uint32_t own, uint32_t rights);
int64_t keeper_connect(int idx, uint32_t portid, uint32_t groups, uint32_t own, uint32_t rights);
void keeper_disconnect(int idx);
void keeper_name(int idx, bool peer, uint32_t *portid, uint32_t *groups);
struct KeeperMail { // where a message goes, or comes from
    bool named = false;
    uint32_t portid = 0, groups = 0;
};
// It never waits: -11 if whoever it is for has no room.
int64_t keeper_send(int idx, const KeeperMail &to, const uint8_t *data, uint32_t len, uint32_t own, uint32_t rights);
int64_t keeper_receive(int idx, bool peek, Letter **out, KeeperMail *from); // -11: nothing there
bool keeper_ready(int idx);
uint32_t keeper_poll(int idx, PollStamp *stamp);
int64_t keeper_error(int idx);                   // SO_ERROR
int64_t keeper_set(int idx, int level, int name, const uint8_t *value, uint32_t len, uint32_t rights);
int64_t keeper_get(int idx, int level, int name, uint8_t *value, uint32_t len);
uint32_t keeper_notes(int idx, Letter *l, uint8_t *to, uint32_t room, bool *cut);

// Something has changed: whoever listens is told. (Under the lock.)
void goalkeeper_link(const Link &l, bool gone);
void goalkeeper_address(const LinkAddr &a, bool gone);
void goalkeeper_route(const NetRoute &r, bool gone);

// ---- the ioctls of sockets about links (netdevice(7), arp(7)) ---------------------------------

// How large the argument is: 0: it is none of these.
uint32_t goalkeeper_size(uint32_t request);
int64_t goalkeeper_ioctl(int ns, uint32_t request, uint8_t *arg, uint32_t rights);
// SIOCADDRT, SIOCDELRT: struct rtentry, and the name that its pointer leads to ("": none).
constexpr uint32_t kRouteEntry = 120, kRouteDevice = 88;
int64_t goalkeeper_route(int ns, bool add, const uint8_t *entry, const char *device, uint32_t rights);
// SIOCGIFCONF: a struct ifreq (40 bytes) for each IPv4 address, as many as fit. How many bytes.
uint32_t goalkeeper_list(int ns, uint8_t *to, uint32_t room);
// (prctl 'IDXV') A pair of links between the first namespace and `ns`, both up, with an address at
// each end and the way to the other.
int64_t goalkeeper_pair(const uint8_t *here, int ns, const uint8_t *there);

// ---- /proc/net, /sys/class/net -----------------------------------------------------------------

// `i`: the i-th link of the namespace. false: there are no more.
bool goalkeeper_seen(int ns, uint32_t i, Link *out);
struct KeeperSeen {
    int number;
    int32_t protocol;
    uint32_t portid, groups, waiting, refs, dropped;
};
bool keeper_look(int ns, uint32_t i, KeeperSeen *s);

} // namespace index
