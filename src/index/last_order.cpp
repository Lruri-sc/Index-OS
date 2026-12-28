#include "index/last_order.hpp"

#include "arch/aarch64/cpu.hpp"
#include "drivers/aleister.hpp"

namespace index {

namespace {

// Virtual timer = PPI 11 = GIC interrupt ID 27 on the virt SoC. The virtual
// timer (not the physical CNTP) is the one reachable from EL1 whether the
// kernel runs on bare QEMU (TCG) or under a hypervisor like HVF, which owns
// EL2 and traps EL1 physical-timer access.
constexpr uint32_t kTimerIntId = 27;

LastOrder *g_clock = nullptr;
volatile uint64_t g_ticks = 0;
// The counter when the heartbeat started: last_order_ticks() counts beats from here.
uint64_t g_epoch_cntpct = 0;
// Accessed by CPU 0 only, with IRQs masked. Times are values of arch::counter(), the counter
// the comparator compares with: what is written there is the time itself. (A distance from
// "now" is too long by whatever happens between reading the counter and writing it.)
uint64_t g_cpu0_next = 0;
uint64_t g_cpu0_beat = 0;
bool g_cpu0_charge = false;

uint64_t read_cntfrq() {
    uint64_t value = 0;
    asm volatile("mrs %0, cntfrq_el0" : "=r"(value));
    return value;
}

void write_cval(uint64_t at) {
    asm volatile("msr cntv_cval_el0, %0; isb" ::"r"(at) : "memory");
}

void write_ctl(uint64_t value) {
    asm volatile("msr cntv_ctl_el0, %0" ::"r"(value) : "memory");
    asm volatile("isb");
}

bool virtual_timer_firing() {
    // ISTATUS reports the timer condition while ENABLE is set.
    uint64_t ctl;
    asm volatile("isb; mrs %0, cntv_ctl_el0" : "=r"(ctl) :: "memory");
    constexpr uint64_t enabled = 1u, status = 1u << 2;
    return (ctl & (enabled | status)) == (enabled | status);
}

bool on_beat(void *) {
    // Every core reprograms its own (banked) timer so it keeps beating, but only
    // the boot core advances the shared heartbeat -- otherwise N cores would
    // inflate the tick count N-fold and break sleep deadlines.
    if (g_clock == nullptr) return true;
    const uint64_t now = arch::counter();
    if (arch::this_cpu_id() == 0) {
        g_cpu0_charge = now >= g_cpu0_beat;
        if (!g_cpu0_charge) {
            // A deadline interrupted a timeslice. Preserve its end.
            g_cpu0_next = g_cpu0_beat;
            write_cval(g_cpu0_beat);
            return true;
        }
        g_cpu0_next = g_cpu0_beat = now + g_clock->interval;
        g_ticks = g_ticks + 1;
    }
    write_cval(now + g_clock->interval); // schedule the next beat
    return true;
}

} // namespace

void last_order_init(LastOrder &clock, uint32_t hz) {
    clock.frequency = read_cntfrq();
    clock.hz = hz;
    clock.interval = hz != 0 ? clock.frequency / hz : clock.frequency;
    if (clock.interval == 0) {
        clock.interval = 1;
    }

    g_clock = &clock;
    g_ticks = 0;
    g_epoch_cntpct = arch::counter();

    drivers::aleister_register(kTimerIntId, on_beat, nullptr, "arch_timer");
    drivers::aleister_enable(kTimerIntId, 0x00);

    g_cpu0_next = g_cpu0_beat = arch::counter() + clock.interval;
    write_cval(g_cpu0_beat);
    write_ctl(1); // ENABLE=1, IMASK=0
    clock.armed = true;
}

void last_order_arm_secondary() {
    if (g_clock == nullptr) {
        return; // boot core never armed the heartbeat
    }
    drivers::aleister_enable(kTimerIntId, 0x00); // enable this core's banked PPI 27
    write_cval(arch::counter() + g_clock->interval);
    write_ctl(1); // ENABLE=1, IMASK=0
}

// Heartbeats elapsed since boot, derived from the system counter rather than
// from counting taken timer IRQs. Tickless idle stops core 0's beat for up to a
// second at a time, and every skipped beat used to be lost: an idle guest's
// /proc/uptime ran at a fraction of real time (0.05x on the UTM VM), and every
// deadline kept in beats -- ppoll/pselect timeouts, cgroup cpu.max/io.max
// periods, TCP timers -- stretched by the same factor. It also keeps moving
// with IRQs masked, which loops bounded by it relied on.
uint64_t last_order_ticks() {
    if (g_clock == nullptr || g_clock->interval == 0) return g_ticks;
    return (arch::counter() - g_epoch_cntpct) / g_clock->interval;
}

uint32_t last_order_hz() {
    return g_clock != nullptr ? g_clock->hz : 0;
}

uint64_t last_order_interval_cycles() {
    return g_clock != nullptr ? g_clock->interval : 0;
}

uint64_t last_order_idle_deadline(uint64_t deadline) {
    if (!g_clock || arch::this_cpu_id() != 0) return 0;
    // A tick that is firing already stays; its interrupt comes at once. Otherwise the scan's
    // target goes into the comparator as it is, also when it has passed meanwhile.
    if (virtual_timer_firing()) return g_cpu0_next;
    g_cpu0_next = g_cpu0_beat = deadline;
    write_cval(deadline);
    return g_cpu0_next;
}

uint64_t last_order_busy_deadline(uint64_t deadline) {
    if (!g_clock || arch::this_cpu_id() != 0) return 0;
    // Keep a programmed earlier wake even if its owner has since
    // disarmed it. Clearing it here would race an already pending IRQ.
    const uint64_t now = arch::counter();
    if (g_cpu0_next <= now) return g_cpu0_next; // never clear a pending tick
    // Leaving deep idle by an IPI can leave a long compare in the bank.
    const uint64_t limit = now + g_clock->interval;
    if (g_cpu0_beat > limit) g_cpu0_beat = limit;
    uint64_t next = g_cpu0_beat;
    if (deadline && deadline < next) next = deadline > now ? deadline : now + 1;
    if (next < g_cpu0_next) {
        g_cpu0_next = next;
        write_cval(next);
    }
    return g_cpu0_next;
}

bool last_order_is_heartbeat(uint32_t intid) {
    // on_beat and the after-EOI hook run on the same CPU with IRQs masked.
    return intid == kTimerIntId && (arch::this_cpu_id() != 0 || g_cpu0_charge);
}

} // namespace index
