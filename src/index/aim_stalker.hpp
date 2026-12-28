#pragma once

#include <stdint.h>

#include "index/railgun.hpp"

namespace index {

// [AIMStalker] 能力追跡: who on the wire has which address (ARP, RFC 826; the states of RFC 4861,
// as Linux keeps them). A packet for somebody whose hardware address is not known yet waits here
// until it is, or until nobody has answered three times. So does one for the other end of a pair,
// if nobody has that address there yet; but nothing is asked, one can look. (Who is there is not
// a Neighbour: Way::local.)

enum class Trace : uint8_t { incomplete, reachable, stale, delay, probe, failed, permanent };
struct Neighbour {
    Neighbour *next;
    Link *link;
    Addr ip;
    uint8_t mac[6];
    Trace state;
    uint8_t asked;          // questions without an answer
    uint64_t heard, used;   // when it was last known to be right, and last needed
    Letter *first, **end;   // what waits for the address
    uint32_t waiting;       // ... in bytes
    Due due;
};
extern Neighbour *g_neighbours;
Trace stalker_state(const Neighbour &n); // as of now: reachable for so long, then stale

void stalker_send(const Way &way, Letter *l);    // an IP packet goes to way.next: takes the letter
void stalker_arp(Link *link, const uint8_t *m, uint32_t len); // one has come
void stalker_look();                             // an address is there, or a link is up
void stalker_confirm(const Way &way);            // it works: something has come back from there
void stalker_announce(Link *link, const Addr &ip); // this address is ours now
void stalker_forget(Link *link);                 // everybody on it
// For netlink and the ioctls. 0 or -errno.
Neighbour *stalker_find(Link *link, const Addr &ip);
int64_t stalker_set(Link *link, const Addr &ip, const uint8_t *mac, bool permanent);
int64_t stalker_drop(Link *link, const Addr &ip);

} // namespace index
