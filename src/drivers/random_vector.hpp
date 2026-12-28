#pragma once

#include <stdint.h>

namespace index::drivers {

// RandomVector: each Misaka Sister is generated with a unique random vector
// of individual differences that distinguishes her from the others -- in this
// kernel the same metaphor names the hardware entropy source: a virtio-rng (PCI device
// 0x1005). What it gives goes into the pool of BookOfTheLaw, from which all random numbers come.
struct RandomVector {
    bool present = false;
};

RandomVector random_vector_probe();

// `len` bytes that nobody outside can know go to `buf`. Returns how many there were: all of them, or none
// if there is no such device, or it does not answer.
uint32_t random_vector_read(uint8_t *buf, uint32_t len);

} // namespace index::drivers
