#pragma once

#include <stdint.h>

namespace index::drivers {

// UnderLine アンダーライン: what runs below Academy City and carries everything there is to know to where
// it is kept. Here it is the disk: a virtio-blk device, in one of the board's virtio-mmio places
// (`-device virtio-blk-device`) or behind PCIe (`-device virtio-blk-pci`, what UTM's "VirtIO" disk is).
//
// It is sent on errands, as many at a time as its queue has room for, and brings them back in whatever
// order they get done. Nobody has to stand there until then: it calls (an interrupt), and
// underline_finish() tells the senders. But a call costs whoever it reaches more than a look costs the one who stands
// there; so for what most often is waited for on the spot it calls only when somebody lies down (underline_calls()).
constexpr uint32_t kUnderlineSectorSize = 512;
constexpr uint32_t kErrandParts = 33; // (128 KiB of pages, wherever in the first one they begin)

enum class UnderlineTransport : uint8_t { none, mmio, pci };

struct Underline {
    uint64_t capacity_sectors = 0;
    uint32_t line = 0;     // the interrupt it calls with; 0: none
    uint32_t parts = 0;    // an errand may have so many
    uint16_t queue = 0;    // places in its queue
    UnderlineTransport transport = UnderlineTransport::none;
    bool present = false;  // it is there, and has been set up
    bool keeps = false;    // it keeps what it is given for itself until Haul::flush; false: a write is
                           // on the disk when it is back
    bool indirect = false;
};

// One after the other: the places that virtio-mmio has, then PCIe (which underground_init() has to have
// looked at).
const Underline &underline_probe();
const Underline &underline_status();

enum class Haul : uint8_t { read = 0, write = 1, flush = 4 }; // (virtio's numbers)

// Something for the disk to do. From underline_send() on it is the disk's, with all the memory that its
// parts name, until it is back; that takes as long as it takes, and nobody can call it back.
struct Errand {
    // The sender's:
    Haul what = Haul::read;
    bool ok = false;      // when it is back: done
    uint32_t parts = 0;
    uint64_t sector = 0;
    void (*done)(Errand &) = nullptr; // underline_finish() calls it; nullptr: somebody waits for it
    void *of = nullptr;
    bool calls = true;    // when it is back the disk is to call, if there is a `done`. false: not until underline_calls()

    // One more piece of memory, sectors long; one that follows the last becomes part of it. False: it
    // has as many as it may have.
    bool add(const volatile void *bytes, uint32_t n);
    uint32_t sectors() const;

    // The driver's:
    struct Part {
        uint64_t address;
        uint32_t bytes;
        uint16_t flags, next;
    };
    Errand *next = nullptr;
    uint64_t begun = 0;
    uint32_t back = 0;
    alignas(16) struct {
        uint32_t type, reserved;
        uint64_t sector;
    } head = {};
    Part table[1 + kErrandParts + 1] = {}; // the head, the parts, the answer
    uint8_t answer = 0;
};

void underline_send(Errand &e); // (never waits; below every lock but the page allocator's)
bool underline_stirs();         // is there anybody to be told?
void underline_finish();        // tells them. None of the locks that a `done` takes may be held
// Somebody is about to lie down until `e` is back: the disk is to call then. True: not yet, there is something that has
// come before it knew of that, `e` perhaps (`e` may be at home, or out once more: it is not looked into).
bool underline_calls(const Errand &e);

// For somebody who waits for what the disk is to do: again and again, with `looks` at 0 for the first time.
void underline_round(uint64_t &looks);
bool underline_wait(Errand &e); // until it is back, one without `done`. What it says: whether it is done

// From now on it calls. (Interrupts have to be possible.)
void underline_listen();

// One errand, waited for. `buffer`: the kernel's own memory, sectors long.
bool underline_read(const Underline &disk, uint64_t sector, void *buffer, uint32_t bytes = kUnderlineSectorSize);
bool underline_write(const Underline &disk, uint64_t sector, const void *buffer, uint32_t bytes = kUnderlineSectorSize);

// For the tests: `pieces` more of `sectors` sectors each get written, then the power is gone. And how many
// have been written since that was said.
void underline_lose_power(uint64_t pieces, uint32_t sectors);
void underline_keep_power();
uint64_t underline_pieces();

} // namespace index::drivers
