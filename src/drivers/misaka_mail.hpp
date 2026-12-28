#pragma once

#include <stdint.h>

namespace index {
struct Letter;
}
namespace index::drivers {

// MisakaMail: the Sisters pass signals to one another across the Misaka Network; this is the
// kernel's letterbox to the outside world, a virtio-net card on the Underground. It takes frames
// and brings frames, and never waits for anything: what is in them is Railgun's business.
struct MisakaMail {
    bool present = false;
    uint8_t mac[6] = {};
    uint32_t line = 0;                  // the interrupt it calls with, 0: none
    uint16_t in_ring = 0, out_ring = 0; // so many letters go into them
};
const MisakaMail &misaka_mail_probe();
const MisakaMail &misaka_mail_status();
// Once nothing else pulls at its interrupt line (underground_quiesce_unused()).
void misaka_mail_listen();

// ---- under g_net_lock -----------------------------------------------------------

// A frame, from the Ethernet header on, with so many free bytes before it. The letter is freed
// when it has gone. false: it is dropped, too many wait already.
constexpr uint32_t kMailHead = 12;
bool misaka_mail_send(Letter *l);
// Tells the device what it has been given, if it wants to be told. (At a section's end.)
void misaka_mail_ring();
// The next frame that has come, or null. After a null the next one calls.
Letter *misaka_mail_take();

// ---- without it -------------------------------------------------------------------

// Has something come, or gone that somebody waits for?
bool misaka_mail_stirs();
// It has called at least once. As long as it has not, somebody has to look 100 times a second.
bool misaka_mail_calls();

} // namespace index::drivers
