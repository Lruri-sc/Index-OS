#pragma once

#include <stdint.h>

#include "drivers/electro_master.hpp"

namespace index { struct PollStamp; }

namespace index::imaginary_number_district {

void init(const drivers::ElectroMaster &line);
bool ready();
// What the kernel says. It comes out when the line is complete, in one piece, whatever other
// CPUs say meanwhile, or with flush().
void putc(char c);
void write(const char *s);
void writeln(const char *s);
void hex(uint64_t value);
void dec(uint64_t value);
// What this CPU has said of a line so far. (Each CPU does it at its ticks as well.)
void flush();
int try_read();
char read_blocking();
void banner();

// Register the UART SPI as an Aleister IRQ source and enable RX-interrupt
// generation in the UART itself. After this, each character arriving in the
// PL011 RX FIFO raises the SPI; the handler passes it on (take_typed), and
// whoever reads the terminal is woken there.
void enable_rx_irq();

// While there is one, the serial line is this CPU's alone, and its interrupts are masked. It
// may be taken inside of another. Nothing else is to be waited for with it.
class Turn {
public:
    Turn();
    ~Turn();
    Turn(const Turn &) = delete;
    Turn &operator=(const Turn &) = delete;

private:
    uint64_t flags;
    bool mine = false;
};
// What programs write, which is not for the kernel's log. One byte as it is: what a
// terminal's line discipline has made of the output.
void put_raw(char c);
// The output of a native program, with a CR before each LF.
void put_text(const char *text, uint64_t length);

// Whose is what is typed: the terminal's (kConsoleRelay, whose line discipline it goes
// through), while there are processes, else the kernel's own shell's (try_read).
void typed_to_terminal(bool on);
// What has arrived at the UART, as far as the terminal has room. The rest stays there
// (typed_waits), and whoever sends it waits; the terminal calls again when somebody has read.
void take_typed();
bool typed_waits();

// evdev mirror (/dev/input/event0): console keystrokes appear as Linux input_event
// records. evdev_read drains up to `cap` bytes (24-byte events). evdev_poll: is there one?
// Every key rings {Thing::keys, 0} (item.hpp).
int evdev_read(void *dst, int cap);
bool evdev_poll(PollStamp *stamp = nullptr);

// The kernel's log: the last 16 KiB of what the kernel has said, for `dmesg` (Necessarius)
// and /proc/kmsg.
uint32_t kmsg_size();                 // current bytes in the ring (<= 16 KiB)
constexpr uint32_t kKmsgSize = 16384;
uint64_t kmsg_total(); // the bytes there ever were, of which the last kmsg_size() are kept
uint32_t kmsg_read(char *out, uint32_t cap, uint32_t from = 0); // copy ring contents from oldest (byte `from` of them on)

} // namespace index::imaginary_number_district
