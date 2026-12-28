#pragma once

#include <stdint.h>

#include "index/railgun.hpp"

namespace index {

// The DHCP client (RFC 2131): asks on the card's wire for an address, a router and a name server,
// and asks again before the time for which they were given is over. If nobody answers for a while,
// the machine takes the address it always has had (10.0.2.15 in 10.0.2.0/24, the router is
// 10.0.2.2) and goes on asking. As soon as somebody has given the card another address or has taken
// this one away, it is their business.
void dhcp_begin(Link *card);                     // under the lock
void dhcp_again();                               // from the beginning (console)
// A datagram for this machine that no socket has asked for. true: it was for the client.
bool dhcp_input(const Packet &p, const uint8_t *data, uint32_t len);
void dhcp_tell();                                // says what has changed, without the lock

struct DhcpState {
    bool asking, bound;
    Addr ip, router, name_servers[3], server;
    uint32_t prefix, seconds;
    uint64_t since;                              // CNTVCT
};
DhcpState dhcp_state();

} // namespace index
