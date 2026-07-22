BUILD_DIR := build
TARGET := Index

LLVM_PREFIX ?=
LLD_PREFIX ?= $(LLVM_PREFIX)
CLANG ?= $(LLVM_PREFIX)clang
CXX ?= $(LLVM_PREFIX)clang++
OBJCOPY ?= $(LLVM_PREFIX)llvm-objcopy
STRIP ?= $(LLVM_PREFIX)llvm-strip
QEMU ?= qemu-system-aarch64
# zig (if installed) bundles musl + clang and can cross-compile real Linux
# AArch64 binaries to test the Linux-ABI compatibility layer. Optional: the
# kernel and all Index/hand-written tests build without it.
ZIG ?= zig

# UTM's QEMU backend runs the ARM64 `virt` machine. These defaults mirror that
# environment so `build/Image` boots identically under the UTM app (QEMU
# backend) and under a plain QEMU invocation. Do NOT use UTM's Apple
# Virtualization backend: it has no PL011 serial. gic-version=2 pins the GICv2
# controller Aleister drives (current QEMU defaults to v2 here anyway).
QEMU_MACHINE ?= virt,gic-version=2
QEMU_MEMORY ?= 1024M
QEMU_SERIAL ?= mon:stdio
QEMU_EXTRA ?=
# Number of cores. virt exposes them in the DTB and PSCI brings them online;
# MisakaNetwork schedules Sisters across all of them. SMP=1 is the single-core
# path (no secondaries to wake), useful for the classic single-core demos.
SMP ?= 4

# run-utm path: QEMU backend with HVF acceleration (what UTM's QEMU backend
# does on Apple Silicon when "Use Apple Hypervisor" is on). run-qemu path: the
# same QEMU backend with portable TCG emulation.
UTM_ACCEL ?= hvf
UTM_CPU ?= host
TCG_CPU ?= cortex-a72

ifeq ($(origin CXX), default)
CXX := $(LLVM_PREFIX)clang++
endif

ifeq ($(origin LD), default)
ifneq ($(wildcard $(LLD_PREFIX)ld.lld),)
LD := $(LLD_PREFIX)ld.lld
else ifneq ($(wildcard /opt/homebrew/opt/lld/bin/ld.lld),)
LD := /opt/homebrew/opt/lld/bin/ld.lld
else
LD := $(LLD_PREFIX)ld.lld
endif
endif

ARCH_FLAGS := --target=aarch64-none-elf -march=armv8-a -mgeneral-regs-only -mstrict-align
COMMON_FLAGS := $(ARCH_FLAGS) -ffreestanding -fno-stack-protector -fno-pic -fno-jump-tables -Wall -Wextra
DEPFLAGS := -MMD -MP
CXXFLAGS := $(COMMON_FLAGS) $(DEPFLAGS) -std=c++20 -O2 -g -fno-exceptions -fno-rtti -fno-use-cxa-atexit -nostdinc++ -Isrc
ASFLAGS := $(COMMON_FLAGS) $(DEPFLAGS) -x assembler-with-cpp
LDFLAGS := -T linker.ld -nostdlib -static --gc-sections -z max-page-size=0x1000

BOOT_SRC := src/arch/aarch64/boot.S
CPP_SRCS := $(shell find src -name '*.cpp' | sort)
ASM_SRCS := $(filter-out $(BOOT_SRC),$(shell find src -name '*.S' | sort))

BOOT_OBJ := $(BUILD_DIR)/$(BOOT_SRC:.S=.o)
CPP_OBJS := $(CPP_SRCS:%.cpp=$(BUILD_DIR)/%.o)
ASM_OBJS := $(ASM_SRCS:%.S=$(BUILD_DIR)/%.o)
OBJS := $(BOOT_OBJ) $(ASM_OBJS) $(CPP_OBJS)
DEPS := $(OBJS:.o=.d)

.PHONY: all clean check-tools check-qemu run-utm run-qemu run-qemu-disk run-qemu-fat run-qemu-fat-pci run-qemu-net utm-args qemu-args dist utm-instructions

all: $(BUILD_DIR)/Image

check-tools:
	@command -v $(CLANG) >/dev/null || { echo "missing clang: set LLVM_PREFIX=/opt/homebrew/opt/llvm/bin/ or install LLVM"; exit 1; }
	@command -v $(CXX) >/dev/null || { echo "missing clang++: set LLVM_PREFIX=/opt/homebrew/opt/llvm/bin/ or install LLVM"; exit 1; }
	@command -v $(LD) >/dev/null || { echo "missing ld.lld: brew install llvm lld"; exit 1; }
	@command -v $(OBJCOPY) >/dev/null || { echo "missing llvm-objcopy: brew install llvm"; exit 1; }

check-qemu:
	@command -v $(QEMU) >/dev/null || { echo "missing qemu-system-aarch64: brew install qemu"; exit 1; }

$(BUILD_DIR):
	mkdir -p $@

$(BUILD_DIR)/%.o: %.S | $(BUILD_DIR)
	mkdir -p $(@D)
	$(CLANG) $(ASFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: %.cpp | $(BUILD_DIR)
	mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR)/$(TARGET).elf: linker.ld $(OBJS)
	$(LD) $(LDFLAGS) -o $@ $(OBJS)

$(BUILD_DIR)/Image: $(BUILD_DIR)/$(TARGET).elf
	$(OBJCOPY) -O binary $< $@

# QEMU backend with HVF acceleration, matching UTM's QEMU backend on Apple Silicon.
run-utm: check-qemu $(BUILD_DIR)/Image
	$(QEMU) -M $(QEMU_MACHINE) -accel $(UTM_ACCEL) -cpu $(UTM_CPU) -m $(QEMU_MEMORY) -smp $(SMP) -nographic -serial $(QEMU_SERIAL) -kernel $(BUILD_DIR)/Image $(QEMU_EXTRA)

# QEMU backend with portable TCG emulation (works off Apple Silicon too).
run-qemu: check-qemu $(BUILD_DIR)/Image
	$(QEMU) -M $(QEMU_MACHINE) -cpu $(TCG_CPU) -m $(QEMU_MEMORY) -smp $(SMP) -nographic -serial $(QEMU_SERIAL) -kernel $(BUILD_DIR)/Image $(QEMU_EXTRA)

# Like run-qemu but attaches a virtio-blk disk so the Underline driver and the
# `disk` command have something to read. DISK defaults to build/disk.img.
DISK ?= $(BUILD_DIR)/disk.img
$(DISK):
	@mkdir -p $(@D)
	printf 'INDEX-UNDERLINE-SECTOR0! virtio-blk works.' > $@
	dd if=/dev/zero bs=1024 count=1024 >> $@ 2>/dev/null
	@echo "created $@ (1 MiB test disk)"

run-qemu-disk: check-qemu $(BUILD_DIR)/Image $(DISK)
	$(QEMU) -M $(QEMU_MACHINE) -cpu $(TCG_CPU) -m $(QEMU_MEMORY) -smp $(SMP) -nographic -serial $(QEMU_SERIAL) \
		-drive file=$(DISK),if=none,id=hd0,format=raw -device virtio-blk-device,drive=hd0 \
		-kernel $(BUILD_DIR)/Image $(QEMU_EXTRA)

# Standalone EL0 user programs, built as position-independent ELFs and placed on
# the FAT disk so the kernel can load and run them (`exec INIT.ELF`, `coexec`).
# Every user ELF links AcademyCity (the shared mini-libc) so user code can use
# ac_printf etc. without each binary re-implementing them.
$(BUILD_DIR)/academy_city.uo: userprog/academy_city.cpp userprog/academy_city.h userprog/usys.h | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -fpie -c $< -o $@

$(BUILD_DIR)/%.elf: userprog/%.cpp $(BUILD_DIR)/academy_city.uo | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -fpie -c $< -o $(BUILD_DIR)/$*.uo
	$(LD) -pie -e _start --gc-sections -z max-page-size=0x1000 -o $@ $(BUILD_DIR)/$*.uo $(BUILD_DIR)/academy_city.uo

# Hand-written Linux-ABI test ELF: assembled from .S, linked as PIE without
# academy_city (so no .note.Index marker), then the ELF header's EI_OSABI byte
# (offset 7) is patched to 3 = ELFOSABI_LINUX. The kernel's sniff_abi() sees
# OSABI=3 and routes the loaded Esper to linux_abi.cpp's syscall table. The
# `printf | dd` is a portable way to overwrite one byte without rewriting
# the file.
$(BUILD_DIR)/hellolinux.elf: userprog/hellolinux.S | $(BUILD_DIR)
	$(CLANG) $(ASFLAGS) -c $< -o $(BUILD_DIR)/hellolinux.o
	$(LD) -pie -e _start --gc-sections -z max-page-size=0x1000 -o $@ $(BUILD_DIR)/hellolinux.o
	printf '\x03' | dd of=$@ bs=1 seek=7 count=1 conv=notrunc status=none

# The same Linux-ABI program but linked as a NON-PIE ET_EXEC at a fixed high
# VA (0x400000). This exercises the demand-pager's free-address-space path:
# sniff_abi catches it via e_entry >= 0x400000, the loader honours the
# absolute vaddrs (load_base = 0), and the page-fault handler installs L2/L3
# tables for a region the kernel never pre-mapped.
$(BUILD_DIR)/hellohi.elf: userprog/hellolinux.S | $(BUILD_DIR)
	$(CLANG) $(ASFLAGS) -c $< -o $(BUILD_DIR)/hellohi.o
	$(LD) -e _start --gc-sections -z max-page-size=0x1000 -Ttext=0x400000 -o $@ $(BUILD_DIR)/hellohi.o
	printf '\x03' | dd of=$@ bs=1 seek=7 count=1 conv=notrunc status=none

# auxvdump: walks the SysV startup stack the kernel builds (argc/argv/envp/auxv)
# and prints what it found. Validates Phase C. PIE, Linux-ABI (OSABI patched).
$(BUILD_DIR)/auxvdump.elf: userprog/auxvdump.S | $(BUILD_DIR)
	$(CLANG) $(ASFLAGS) -c $< -o $(BUILD_DIR)/auxvdump.o
	$(LD) -pie -e _start --gc-sections -z max-page-size=0x1000 -o $@ $(BUILD_DIR)/auxvdump.o
	printf '\x03' | dd of=$@ bs=1 seek=7 count=1 conv=notrunc status=none

# A real Linux binary built against musl with zig's bundled toolchain, static
# and stripped (so it fits the kernel's heap/loader budget). This is the
# end-to-end proof that an unmodified Linux/aarch64 executable runs. Requires
# `zig` on PATH; `make check-zig` reports if it's missing.
$(BUILD_DIR)/hellomusl.elf: userprog/hellomusl.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# AF_UNIX SOCK_DGRAM torn-frame regression (exercises inc_sendto/inc_recvfrom).
$(BUILD_DIR)/afunix_dgram.elf: userprog/afunix_dgram.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# Job-control regs[0] regression (exercises prep_interrupt_wait_locked JobStop skip).
$(BUILD_DIR)/jobctl_regs.elf: userprog/jobctl_regs.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# Fatal-kill reap-predicate regression (esper_notify_parent_of_exit_locked).
$(BUILD_DIR)/jobreap.elf: userprog/jobreap.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# SIGSTOP-vs-already-parked-sleep regression (job_control_park_fields_locked).
$(BUILD_DIR)/jobstop.elf: userprog/jobstop.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# 修修补补 batch: fsuid-reset-on-set*id (B2) + netlink RTM_GETADDR (B6).
$(BUILD_DIR)/fixups.elf: userprog/fixups.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# A1: anon MAP_SHARED reclaim + fork-share + munmap + SysV persistence.
$(BUILD_DIR)/shmleak.elf: userprog/shmleak.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# A2: SIGSTOP stops a pure-CPU-loop (timer-tick preempt).
$(BUILD_DIR)/cpustop.elf: userprog/cpustop.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# C-medium: file-backed MAP_SHARED page cache (coherence + writeback).
$(BUILD_DIR)/fmshare.elf: userprog/fmshare.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# tmpfs MAP_SHARED coherence via the page cache -> POSIX sem_open.
$(BUILD_DIR)/semtest.elf: userprog/semtest.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# Directory search-bit (x) enforcement for non-root traversal.
$(BUILD_DIR)/dirx.elf: userprog/dirx.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# Per-network-namespace loopback (fresh netns has its own isolated lo).
$(BUILD_DIR)/netnslo.elf: userprog/netnslo.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# cgroups v2 cpu.max throttling under contention.
$(BUILD_DIR)/cpucap.elf: userprog/cpucap.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# Per-network-namespace port space (same port bindable in different netns).
$(BUILD_DIR)/netnsport.elf: userprog/netnsport.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# cgroups v2 io.max throttling under contention.
$(BUILD_DIR)/iocap.elf: userprog/iocap.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# Synthetic /sys (cpu online, THP, class/net) + cgroup-mount regression.
$(BUILD_DIR)/sysfs.elf: userprog/sysfs.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@
# cgroups cpu.max HARD cap enforced against an idle core.
$(BUILD_DIR)/hardcap.elf: userprog/hardcap.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@
# net-namespace fd handle + setns(CLONE_NEWNET) (nsenter / veth netns move).
$(BUILD_DIR)/nssetns.elf: userprog/nssetns.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@
# veth pair: cross-network-namespace point-to-point forwarding.
$(BUILD_DIR)/vethpair.elf: userprog/vethpair.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/vethtcp.elf: userprog/vethtcp.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/vethnl.elf: userprog/vethnl.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/vethnlw.elf: userprog/vethnlw.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/v6nat.elf: userprog/v6nat.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/ping6.elf: userprog/ping6.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/ovl.elf: userprog/ovl.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/elfguard.elf: userprog/elfguard.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/killleak.elf: userprog/killleak.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# EINTR-semantics suite (item ②: prep_interrupt / blocking-loop rework).
$(BUILD_DIR)/eintrread.elf: userprog/eintrread.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/restartread.elf: userprog/restartread.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/eintrkill.elf: userprog/eintrkill.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/ppollintr.elf: userprog/ppollintr.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/waitintr.elf: userprog/waitintr.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/renamedir.elf: userprog/renamedir.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/ptracecow.elf: userprog/ptracecow.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/ovldir.elf: userprog/ovldir.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/ftrunc.elf: userprog/ftrunc.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/vethnsfd.elf: userprog/vethnsfd.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/v6tcp.elf: userprog/v6tcp.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/v6tcpw.elf: userprog/v6tcpw.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

$(BUILD_DIR)/v6pkt.elf: userprog/v6pkt.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# TLS loopback handshake -- links the same static libssl/libcrypto (OpenSSL
# 1.1.1w, linux-aarch64) that OpenSSH uses, proving TLS runs at EL0.
$(BUILD_DIR)/tlstest.elf: userprog/tlstest.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $< \
	    -Ithird_party/openssl-1.1.1w/include -Lthird_party/openssl-1.1.1w -lssl -lcrypto
	$(STRIP) $@

$(BUILD_DIR)/tlsverify.elf: userprog/tlsverify.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $< \
	    -Ithird_party/openssl-1.1.1w/include -Lthird_party/openssl-1.1.1w -lssl -lcrypto
	$(STRIP) $@

# RT signal value delivery (sigqueue).
$(BUILD_DIR)/rtsig.elf: userprog/rtsig.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# mprotect-vs-CoW fork-isolation regression (pr2_mprotect).
$(BUILD_DIR)/mpcow.elf: userprog/mpcow.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# virtio-rng concurrency regression (random_vector g_rv_lock). Needs -lpthread.
$(BUILD_DIR)/rngrace.elf: userprog/rngrace.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -O2 -o $@ $< -lpthread
	$(STRIP) $@

# Fatal-fault group-teardown leak regression (usermode.cpp SIGSEGV path).
$(BUILD_DIR)/segvloop.elf: userprog/segvloop.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# AF_UNIX channel shared-fd SPSC regression (imaginary_number_channel g_chan_lock).
$(BUILD_DIR)/chanspsc.elf: userprog/chanspsc.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# pty ring shared-fd SPSC regression (sister_relay ring_lock).
$(BUILD_DIR)/ptyspsc.elf: userprog/ptyspsc.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# Blocking UDP recv path regression (antenna_recvfrom CPU0-gated drain).
$(BUILD_DIR)/udploop.elf: userprog/udploop.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# External NIC UDP recv regression (host -> guest).
$(BUILD_DIR)/udpsrv.elf: userprog/udpsrv.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# SIGSEGV wait-status regression (WIFSIGNALED vs WIFEXITED).
$(BUILD_DIR)/sigstat.elf: userprog/sigstat.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# Same program, dynamically linked. Its PT_INTERP names /lib/ld-musl-aarch64.so.1,
# which the kernel maps to LD-MUSL.SO on the disk. The interpreter (the musl
# dynamic linker, a real aarch64 .so vendored under userprog/) self-relocates
# and runs the program. This is the end-to-end dynamic-linking proof.
$(BUILD_DIR)/hellodyn.elf: userprog/hellomusl.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -dynamic -Os -o $@ $<
	$(STRIP) $@

# Dynamic C++ smoke test -- exercises libstdc++.so.6 + libgcc_s.so.1 link
# (iostreams, STL, RTTI, cross-DSO exception unwind).
$(BUILD_DIR)/hellocxx.elf: userprog/hellocxx.cpp | $(BUILD_DIR)
	$(ZIG) c++ -target aarch64-linux-musl -dynamic -Os -o $@ $<
	$(STRIP) $@

# dlopen / dlsym / dlclose runtime probe across all three installed .so's.
$(BUILD_DIR)/dlopentest.elf: userprog/dlopentest.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -dynamic -Os -o $@ $<
	$(STRIP) $@

# Full C++17 / C++20 audit: static init, iostream, fstream, STL, RTTI,
# exceptions (including nested), atomic, std::thread, mutex+cv, futures,
# chrono, thread_local, regex, filesystem, variant/optional, lambda+function.
# Each test prints "PASS <tag>" or "FAIL <tag>" so the harness can grep.
$(BUILD_DIR)/cxx_audit.elf: userprog/cxx_audit.cpp | $(BUILD_DIR)
	$(ZIG) c++ -std=c++2c -target aarch64-linux-musl -dynamic -Os \
	    -fcoroutines -fexperimental-library -o $@ $<
	$(STRIP) $@

# Same audit but linked against the rootfs's libstdc++.so.6 (GNU/GCC) instead
# of zig's embedded libc++. Isolates whether the mutex+thread hang is a
# libc++ ↔ musl pthread teardown bug.
$(BUILD_DIR)/cxx_audit_gnu.elf: userprog/cxx_audit.cpp | $(BUILD_DIR)
	$(ZIG) c++ -std=c++23 -target aarch64-linux-musl -dynamic -Os \
	    -stdlib=libstdc++ -o $@ $<
	$(STRIP) $@

# Minimal C pthread mutex test (static-linked musl), bypasses libc++.
$(BUILD_DIR)/mutextest.elf: userprog/mutextest.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -O0 -g -o $@ $< -lpthread
	$(STRIP) $@

# Same test, dynamic-linked against the rootfs's /lib/ld-musl-aarch64.so.1
# (Alpine 3.18 musl 1.2.4). -Os to drop unused stat wrappers (zig 0.16's
# musl headers reference `statx` which Alpine 1.2.4 doesn't export).
$(BUILD_DIR)/mutextest_dyn.elf: userprog/mutextest.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -dynamic -Os -o $@ $< -lpthread
	$(STRIP) $@

# Mixed: std::thread (libc++) + pthread_mutex (musl raw). Isolates which
# wrapper is the bug.
$(BUILD_DIR)/mutextest_cxx.elf: userprog/mutextest_cxx.cpp | $(BUILD_DIR)
	$(ZIG) c++ -target aarch64-linux-musl -dynamic -Os -o $@ $< -lpthread
	$(STRIP) $@

# Single-threaded std::mutex lock/unlock: should never block.
$(BUILD_DIR)/stdmutex.elf: userprog/stdmutex.cpp | $(BUILD_DIR)
	$(ZIG) c++ -target aarch64-linux-musl -dynamic -Os -o $@ $< -lpthread
	$(STRIP) $@

# A musl program that opens + reads a file (exercises Linux openat/read/fstat).
$(BUILD_DIR)/catfile.elf: userprog/catfile.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -dynamic -Os -o $@ $<
	$(STRIP) $@

# A musl program that installs a signal handler and raises a signal
# (exercises rt_sigaction + signal-frame delivery + rt_sigreturn).
$(BUILD_DIR)/sigtest.elf: userprog/sigtest.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -dynamic -Os -o $@ $<
	$(STRIP) $@

# timerfd + signalfd + epoll functional test (static musl). Prints TIMERFD_OK /
# SIGFD_OK so a boot harness can grep for them.
$(BUILD_DIR)/epolltest.elf: userprog/epolltest.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# A musl program that watches /tmp via inotify and verifies CREATE/MODIFY/DELETE.
$(BUILD_DIR)/inotifytest.elf: userprog/inotifytest.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# A musl program that traces a child via ptrace (TRACEME/GETREGSET/PEEK/CONT).
$(BUILD_DIR)/ptracetest.elf: userprog/ptracetest.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# A musl program that exercises PTRACE_SYSCALL syscall-stops.
$(BUILD_DIR)/ptsyscalltest.elf: userprog/ptsyscalltest.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# A musl program that exercises tmpfs edge cases (rename cycle + huge truncate).
$(BUILD_DIR)/tmpfsedge.elf: userprog/tmpfsedge.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# A musl program that exercises the mmap length-overflow guard.
$(BUILD_DIR)/mmapedge.elf: userprog/mmapedge.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# A musl program that verifies ptrace PSTATE sanitization blocks EL1 escalation.
$(BUILD_DIR)/ptracesec.elf: userprog/ptracesec.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# A musl program that verifies a dying tracer's stopped tracee is resumed.
$(BUILD_DIR)/ptraceorphan.elf: userprog/ptraceorphan.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# A musl program that fork()s and waitpid()s (exercises clone + wait4).
$(BUILD_DIR)/forktest.elf: userprog/forktest.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -dynamic -Os -o $@ $<
	$(STRIP) $@

# A musl program that creates + joins a pthread (exercises clone(CLONE_VM) +
# futex + TLS). Static-linked to keep the thread path self-contained.
$(BUILD_DIR)/threadtest.elf: userprog/threadtest.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -dynamic -Os -o $@ $<
	$(STRIP) $@

# A musl program that mmaps a file MAP_PRIVATE and reads through the mapping.
$(BUILD_DIR)/mmaptest.elf: userprog/mmaptest.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -dynamic -Os -o $@ $<
	$(STRIP) $@

# A musl program that fork+CoW+exit's in a loop (exercises page reclamation).
$(BUILD_DIR)/forkloop.elf: userprog/forkloop.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -dynamic -Os -o $@ $<
	$(STRIP) $@

# A musl program that toggles raw/cooked mode via termios + handles Ctrl-C.
$(BUILD_DIR)/ttytest.elf: userprog/ttytest.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -dynamic -Os -o $@ $<
	$(STRIP) $@

# A musl program that creates + writes a file (exercises the FAT write path).
$(BUILD_DIR)/writefile.elf: userprog/writefile.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -dynamic -Os -o $@ $<
	$(STRIP) $@

# A musl program that mkdir's a subdir, writes a file in it, and readdir's it.
$(BUILD_DIR)/dirtest.elf: userprog/dirtest.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -dynamic -Os -o $@ $<
	$(STRIP) $@

# A musl program that prints its argc + argv. Sanity check for the new SysV
# initial-stack path that linuxrun + execve drive.
$(BUILD_DIR)/argvecho.elf: userprog/argvecho.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -dynamic -Os -o $@ $<
	$(STRIP) $@

# A musl UDP echo program. Validates the Antenna socket layer (Phase Net-1)
# end to end: socket/bind/recvfrom/sendto. Pair with run-qemu-ext2-net so
# host UDP 5556 reaches guest UDP 5556 through SLIRP's hostfwd.
$(BUILD_DIR)/udpecho.elf: userprog/udpecho.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -dynamic -Os -o $@ $<
	$(STRIP) $@

# A musl TCP client. Validates the Antenna TCP path (Phase Net-2): socket
# (SOCK_STREAM)+connect+write+read+close. Pair with a host listener (Python
# or nc) on 127.0.0.1 -- SLIRP's 10.0.2.2 gateway address routes to host
# loopback, so `tcpclient 10.0.2.2 PORT ...` opens a real TCP connection.
$(BUILD_DIR)/tcpclient.elf: userprog/tcpclient.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -dynamic -Os -o $@ $<
	$(STRIP) $@

# A musl TCP server. Validates the Antenna passive-TCP path (Phase Net-3):
# socket+bind+listen+accept+read+write+close. Pair with run-qemu-ext2-net so
# host TCP 5557 reaches the guest listener through SLIRP's hostfwd.
$(BUILD_DIR)/tcpserver.elf: userprog/tcpserver.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -dynamic -Os -o $@ $<
	$(STRIP) $@

# SCM_RIGHTS fd passing over an AF_UNIX socketpair (OpenSSH privsep
# prerequisite): parent forks, sends a pipe write-fd to the child via
# sendmsg(SCM_RIGHTS), child writes through it, parent reads it back.
# Static so it exercises sendmsg/recvmsg/fork without the dynamic loader.
$(BUILD_DIR)/scmtest.elf: userprog/scmtest.c | $(BUILD_DIR)
	$(ZIG) cc -target aarch64-linux-musl -static -Os -o $@ $<
	$(STRIP) $@

# The vendored musl dynamic linker, copied to the disk as LD-MUSL.SO (already
# stripped when vendored under userprog/).
$(BUILD_DIR)/ld-musl.so: userprog/ld-musl-aarch64.so.1 | $(BUILD_DIR)
	cp $< $@

check-zig:
	@command -v $(ZIG) >/dev/null || { echo "missing zig (needed only for the musl Linux-ABI test): brew install zig"; exit 1; }

# Like run-qemu but attaches a FAT16 disk (built by tools/mkfatfs.py) so the
# Lateran filesystem has real files to read, including the user ELFs.
FATDISK ?= $(BUILD_DIR)/fat.img
$(FATDISK): tools/mkfatfs.py $(BUILD_DIR)/init.elf $(BUILD_DIR)/spin.elf \
            $(BUILD_DIR)/komoe.elf $(BUILD_DIR)/forkdemo.elf $(BUILD_DIR)/wc.elf \
            $(BUILD_DIR)/looper.elf $(BUILD_DIR)/hellolinux.elf $(BUILD_DIR)/hellohi.elf \
            $(BUILD_DIR)/auxvdump.elf $(BUILD_DIR)/hellomusl.elf \
            $(BUILD_DIR)/hellodyn.elf $(BUILD_DIR)/ld-musl.so \
            $(BUILD_DIR)/catfile.elf $(BUILD_DIR)/sigtest.elf \
            $(BUILD_DIR)/forktest.elf $(BUILD_DIR)/threadtest.elf \
            $(BUILD_DIR)/mmaptest.elf $(BUILD_DIR)/forkloop.elf \
            $(BUILD_DIR)/ttytest.elf $(BUILD_DIR)/writefile.elf \
            $(BUILD_DIR)/dirtest.elf | $(BUILD_DIR)
	python3 tools/mkfatfs.py $@ INIT.ELF=$(BUILD_DIR)/init.elf SPIN.ELF=$(BUILD_DIR)/spin.elf \
		KOMOE.ELF=$(BUILD_DIR)/komoe.elf FORKDEMO.ELF=$(BUILD_DIR)/forkdemo.elf \
		WC.ELF=$(BUILD_DIR)/wc.elf LOOPER.ELF=$(BUILD_DIR)/looper.elf \
		HELLOLX.ELF=$(BUILD_DIR)/hellolinux.elf HELLOHI.ELF=$(BUILD_DIR)/hellohi.elf \
		AUXV.ELF=$(BUILD_DIR)/auxvdump.elf HMUSL.ELF=$(BUILD_DIR)/hellomusl.elf \
		HDYN.ELF=$(BUILD_DIR)/hellodyn.elf LD-MUSL.SO=$(BUILD_DIR)/ld-musl.so \
		CATFILE.ELF=$(BUILD_DIR)/catfile.elf SIGTEST.ELF=$(BUILD_DIR)/sigtest.elf \
		FORKTEST.ELF=$(BUILD_DIR)/forktest.elf THREAD.ELF=$(BUILD_DIR)/threadtest.elf \
		MMAP.ELF=$(BUILD_DIR)/mmaptest.elf FORKLOOP.ELF=$(BUILD_DIR)/forkloop.elf \
		TTY.ELF=$(BUILD_DIR)/ttytest.elf WRITEF.ELF=$(BUILD_DIR)/writefile.elf \
		DIRTEST.ELF=$(BUILD_DIR)/dirtest.elf

# cache=directsync makes guest disk writes go straight to the host image file
# (no QEMU writeback cache), so files the kernel writes via the FAT layer
# persist across reboots.
run-qemu-fat: check-qemu $(BUILD_DIR)/Image $(FATDISK)
	$(QEMU) -M $(QEMU_MACHINE) -cpu $(TCG_CPU) -m $(QEMU_MEMORY) -smp $(SMP) -nographic -serial $(QEMU_SERIAL) \
		-drive file=$(FATDISK),if=none,id=hd0,format=raw,cache=directsync -device virtio-blk-device,drive=hd0 \
		-kernel $(BUILD_DIR)/Image $(QEMU_EXTRA)

# A real ext2 root filesystem with a proper directory tree (/lib /bin /etc /tmp)
# built on the host with genext2fs. The kernel's Lateran layer detects ext2 and
# serves real Unix paths (/lib/ld-musl-aarch64.so.1, /bin/<prog>) with real
# inode metadata. Dynamic programs load their interpreter from its true path.
EXT2DISK ?= $(BUILD_DIR)/ext2.img
GENEXT2FS ?= genext2fs
ROOTFS := $(BUILD_DIR)/rootfs
$(EXT2DISK): $(BUILD_DIR)/ld-musl.so $(BUILD_DIR)/hellodyn.elf $(BUILD_DIR)/catfile.elf $(BUILD_DIR)/cxx_audit.elf $(BUILD_DIR)/mutextest.elf $(BUILD_DIR)/mutextest_dyn.elf $(BUILD_DIR)/mutextest_cxx.elf $(BUILD_DIR)/stdmutex.elf \
             $(BUILD_DIR)/dirtest.elf $(BUILD_DIR)/writefile.elf $(BUILD_DIR)/komoe.elf \
             $(BUILD_DIR)/argvecho.elf $(BUILD_DIR)/udpecho.elf $(BUILD_DIR)/tcpclient.elf \
             $(BUILD_DIR)/tcpserver.elf $(BUILD_DIR)/hellocxx.elf \
             $(BUILD_DIR)/dlopentest.elf \
             $(BUILD_DIR)/scmtest.elf $(BUILD_DIR)/afunix_dgram.elf $(BUILD_DIR)/jobctl_regs.elf $(BUILD_DIR)/jobreap.elf $(BUILD_DIR)/jobstop.elf $(BUILD_DIR)/fixups.elf $(BUILD_DIR)/shmleak.elf $(BUILD_DIR)/cpustop.elf $(BUILD_DIR)/fmshare.elf $(BUILD_DIR)/semtest.elf $(BUILD_DIR)/dirx.elf $(BUILD_DIR)/netnslo.elf $(BUILD_DIR)/cpucap.elf $(BUILD_DIR)/netnsport.elf $(BUILD_DIR)/iocap.elf $(BUILD_DIR)/sysfs.elf $(BUILD_DIR)/hardcap.elf $(BUILD_DIR)/nssetns.elf $(BUILD_DIR)/vethpair.elf $(BUILD_DIR)/vethtcp.elf $(BUILD_DIR)/vethnl.elf $(BUILD_DIR)/vethnlw.elf $(BUILD_DIR)/v6nat.elf $(BUILD_DIR)/ping6.elf $(BUILD_DIR)/v6tcp.elf $(BUILD_DIR)/v6tcpw.elf $(BUILD_DIR)/v6pkt.elf $(BUILD_DIR)/ovl.elf $(BUILD_DIR)/ovldir.elf $(BUILD_DIR)/ftrunc.elf $(BUILD_DIR)/vethnsfd.elf $(BUILD_DIR)/elfguard.elf $(BUILD_DIR)/killleak.elf $(BUILD_DIR)/renamedir.elf $(BUILD_DIR)/ptracecow.elf $(BUILD_DIR)/tlstest.elf $(BUILD_DIR)/tlsverify.elf $(BUILD_DIR)/rtsig.elf $(BUILD_DIR)/mpcow.elf $(BUILD_DIR)/rngrace.elf $(BUILD_DIR)/segvloop.elf $(BUILD_DIR)/chanspsc.elf $(BUILD_DIR)/ptyspsc.elf $(BUILD_DIR)/udploop.elf $(BUILD_DIR)/udpsrv.elf $(BUILD_DIR)/sigstat.elf \
             userprog/libstdc++.so.6 userprog/libgcc_s.so.1 | $(BUILD_DIR)
	@command -v $(GENEXT2FS) >/dev/null || { echo "missing genext2fs: brew install genext2fs"; exit 1; }
	rm -rf $(ROOTFS)
	mkdir -p $(ROOTFS)/lib $(ROOTFS)/bin $(ROOTFS)/etc $(ROOTFS)/tmp $(ROOTFS)/dev \
	         $(ROOTFS)/dev/pts $(ROOTFS)/dev/shm $(ROOTFS)/mnt $(ROOTFS)/proc
	# /dev placeholder files: genext2fs can't make device nodes, so empty files
	# act as stat() targets while linux_abi's openat early-intercept routes
	# read/write to the in-kernel FdKind::devnull/devtty/... handlers.
	touch $(ROOTFS)/dev/null $(ROOTFS)/dev/zero $(ROOTFS)/dev/random $(ROOTFS)/dev/urandom
	touch $(ROOTFS)/dev/tty $(ROOTFS)/dev/console $(ROOTFS)/dev/ptmx
	cp $(BUILD_DIR)/ld-musl.so   $(ROOTFS)/lib/ld-musl-aarch64.so.1
	# Dynamic C++ runtime: install the musl libc shared object alias
	# (libc.so == ld-musl.so on musl), libstdc++ for C++ stdlib, and
	# libgcc_s for unwind/throw across shared boundaries. Allows
	# dynamic-linked C++ programs (and dlopen) to actually resolve symbols
	# beyond a static link.
	mkdir -p $(ROOTFS)/usr/lib
	cp $(BUILD_DIR)/ld-musl.so   $(ROOTFS)/lib/libc.musl-aarch64.so.1
	cp userprog/libstdc++.so.6   $(ROOTFS)/usr/lib/libstdc++.so.6
	cp userprog/libgcc_s.so.1    $(ROOTFS)/usr/lib/libgcc_s.so.1
	# musl's per-arch ld-config: tells the dynamic linker which directories
	# to scan for shared libraries. /lib + /usr/lib match Alpine's layout.
	printf '/lib\n/usr/lib\n' > $(ROOTFS)/etc/ld-musl-aarch64.path
	cp $(BUILD_DIR)/hellodyn.elf $(ROOTFS)/bin/hello
	cp $(BUILD_DIR)/catfile.elf  $(ROOTFS)/bin/catfile
	cp $(BUILD_DIR)/dirtest.elf  $(ROOTFS)/bin/dirtest
	cp $(BUILD_DIR)/writefile.elf $(ROOTFS)/bin/writefile
	cp $(BUILD_DIR)/komoe.elf    $(ROOTFS)/bin/komoe
	cp $(BUILD_DIR)/argvecho.elf $(ROOTFS)/bin/argvecho
	cp $(BUILD_DIR)/udpecho.elf  $(ROOTFS)/bin/udpecho
	cp $(BUILD_DIR)/tcpclient.elf $(ROOTFS)/bin/tcpclient
	cp $(BUILD_DIR)/tcpserver.elf $(ROOTFS)/bin/tcpserver
	cp $(BUILD_DIR)/hellocxx.elf $(ROOTFS)/bin/hellocxx
	cp $(BUILD_DIR)/cxx_audit.elf $(ROOTFS)/bin/cxx_audit
	cp $(BUILD_DIR)/mutextest.elf $(ROOTFS)/bin/mutextest
	cp $(BUILD_DIR)/mutextest_dyn.elf $(ROOTFS)/bin/mutextest_dyn
	cp $(BUILD_DIR)/mutextest_cxx.elf $(ROOTFS)/bin/mt_cxx
	cp $(BUILD_DIR)/stdmutex.elf $(ROOTFS)/bin/stdmutex
	cp $(BUILD_DIR)/dlopentest.elf $(ROOTFS)/bin/dltest
	cp $(BUILD_DIR)/scmtest.elf $(ROOTFS)/bin/scmtest
	cp $(BUILD_DIR)/afunix_dgram.elf $(ROOTFS)/bin/afunixdg
	cp $(BUILD_DIR)/jobctl_regs.elf $(ROOTFS)/bin/jobregs
	cp $(BUILD_DIR)/jobreap.elf $(ROOTFS)/bin/jobreap
	cp $(BUILD_DIR)/jobstop.elf $(ROOTFS)/bin/jobstop
	cp $(BUILD_DIR)/fixups.elf $(ROOTFS)/bin/fixups
	cp $(BUILD_DIR)/shmleak.elf $(ROOTFS)/bin/shmleak
	cp $(BUILD_DIR)/cpustop.elf $(ROOTFS)/bin/cpustop
	cp $(BUILD_DIR)/fmshare.elf $(ROOTFS)/bin/fmshare
	cp $(BUILD_DIR)/semtest.elf $(ROOTFS)/bin/semtest
	cp $(BUILD_DIR)/dirx.elf $(ROOTFS)/bin/dirx
	cp $(BUILD_DIR)/netnslo.elf $(ROOTFS)/bin/netnslo
	cp $(BUILD_DIR)/cpucap.elf $(ROOTFS)/bin/cpucap
	cp $(BUILD_DIR)/netnsport.elf $(ROOTFS)/bin/netnsport
	cp $(BUILD_DIR)/iocap.elf $(ROOTFS)/bin/iocap
	cp $(BUILD_DIR)/sysfs.elf $(ROOTFS)/bin/sysfs
	cp $(BUILD_DIR)/hardcap.elf $(ROOTFS)/bin/hardcap
	cp $(BUILD_DIR)/nssetns.elf $(ROOTFS)/bin/nssetns
	cp $(BUILD_DIR)/vethpair.elf $(ROOTFS)/bin/vethpair
	cp $(BUILD_DIR)/vethtcp.elf $(ROOTFS)/bin/vethtcp
	cp $(BUILD_DIR)/vethnl.elf $(ROOTFS)/bin/vethnl
	cp $(BUILD_DIR)/vethnlw.elf $(ROOTFS)/bin/vethnlw
	cp $(BUILD_DIR)/v6nat.elf $(ROOTFS)/bin/v6nat
	cp $(BUILD_DIR)/ping6.elf $(ROOTFS)/bin/ping6
	cp $(BUILD_DIR)/ovl.elf $(ROOTFS)/bin/ovl
	cp $(BUILD_DIR)/ovldir.elf $(ROOTFS)/bin/ovldir
	cp $(BUILD_DIR)/ftrunc.elf $(ROOTFS)/bin/ftrunc
	cp $(BUILD_DIR)/vethnsfd.elf $(ROOTFS)/bin/vethnsfd
	cp $(BUILD_DIR)/elfguard.elf $(ROOTFS)/bin/elfguard
	cp $(BUILD_DIR)/killleak.elf $(ROOTFS)/bin/killleak
	cp $(BUILD_DIR)/renamedir.elf $(ROOTFS)/bin/renamedir
	cp $(BUILD_DIR)/ptracecow.elf $(ROOTFS)/bin/ptracecow
	cp $(BUILD_DIR)/v6tcp.elf $(ROOTFS)/bin/v6tcp
	cp $(BUILD_DIR)/v6tcpw.elf $(ROOTFS)/bin/v6tcpw
	cp $(BUILD_DIR)/v6pkt.elf $(ROOTFS)/bin/v6pkt
	cp $(BUILD_DIR)/tlstest.elf $(ROOTFS)/bin/tlstest
	cp $(BUILD_DIR)/tlsverify.elf $(ROOTFS)/bin/tlsverify
	cp $(BUILD_DIR)/rtsig.elf $(ROOTFS)/bin/rtsig
	cp $(BUILD_DIR)/mpcow.elf $(ROOTFS)/bin/mpcow
	cp $(BUILD_DIR)/rngrace.elf $(ROOTFS)/bin/rngrace
	cp $(BUILD_DIR)/segvloop.elf $(ROOTFS)/bin/segvloop
	cp $(BUILD_DIR)/chanspsc.elf $(ROOTFS)/bin/chanspsc
	cp $(BUILD_DIR)/ptyspsc.elf $(ROOTFS)/bin/ptyspsc
	cp $(BUILD_DIR)/udploop.elf $(ROOTFS)/bin/udploop
	cp $(BUILD_DIR)/udpsrv.elf $(ROOTFS)/bin/udpsrv
	cp $(BUILD_DIR)/sigstat.elf $(ROOTFS)/bin/sigstat
	# Optional static busybox (aarch64): drop a binary at userprog/busybox to
	# enable. busybox uses argv[0] basename to pick its applet, so we install
	# a symlink under each name (Lateran ext2 follows symlinks). Image is one
	# busybox binary (~1.1 MiB) + N tiny symlinks regardless of applet count.
	if [ -f userprog/busybox ]; then \
	  cp userprog/busybox $(ROOTFS)/bin/busybox; \
	  chmod +x $(ROOTFS)/bin/busybox; \
	  for a in \
	      sh ls cat echo pwd mkdir rmdir rm cp mv true false sleep env uname head tail wc \
	      init login getty passwd su id whoami \
	      find grep sed awk tr cut sort uniq tee less more cmp diff \
	      stat touch chmod chown chgrp ln basename dirname du df which xargs file \
	      ps top free dmesg date uptime nproc kill killall pidof \
	      clear tty stty yes seq hostname dd sync test type \
	      tar gzip gunzip mount umount \
	      printf expr od hexdump xxd md5sum sha256sum strings; do \
	    ln -sf busybox $(ROOTFS)/bin/$$a; \
	  done; \
	  mkdir -p $(ROOTFS)/sbin; \
	  ln -sf /bin/busybox $(ROOTFS)/sbin/init; \
	  ln -sf /bin/busybox $(ROOTFS)/sbin/getty; \
	fi
	printf 'Welcome to Index (ext2 rootfs).\n' > $(ROOTFS)/etc/motd
	# Phase H identity. uid 0 = crowley (Aleister Crowley as Academy City's
	# hidden supreme authority; the canonical name). `root` is kept as a
	# second entry at the same uid 0 so upstream Linux software that resolves
	# the literal string "root" via getpwnam keeps working (sudo, chown
	# root:root, cron, systemd unit User=root, sshd, ...). getpwuid(0) still
	# returns the FIRST match -- so whoami / id / `\u` in the shell show
	# `crowley`, not `root`. The alias is misdirection in-universe.
	# /etc/passwd with empty password field.  busybox login skips authentication
	# when field 2 is empty -- the demo mode for a tutorial OS where you just
	# type the username and get a shell.  Set a real password later with
	# `passwd` (also a busybox applet).
	printf 'crowley::0:0:Aleister Crowley:/:/bin/sh\nroot::0:0:root (alias of crowley):/:/bin/sh\nstudent::1000:1000:Academy student:/tmp:/bin/sh\n' > $(ROOTFS)/etc/passwd
	printf 'wheel:x:0:crowley\nroot:x:0:crowley\nstudent:x:1000:\n' > $(ROOTFS)/etc/group
	# Shadow with empty password (matches /etc/passwd above).
	printf 'crowley::19905:0:99999:7:::\nroot::19905:0:99999:7:::\nstudent::19905:0:99999:7:::\n' > $(ROOTFS)/etc/shadow
	# busybox init reads /etc/inittab.  `::sysinit:cmd` runs once; `::respawn:cmd` restarts on exit.
	printf '::sysinit:/bin/echo Index booting\n::respawn:/sbin/getty -L 9600 /dev/console linux\n' > $(ROOTFS)/etc/inittab
	printf 'index\n' > $(ROOTFS)/etc/hostname
	printf '127.0.0.1\tlocalhost\n10.0.2.15\tindex\n' > $(ROOTFS)/etc/hosts
	# 4 KiB world-writable data file for the file-backed MAP_SHARED test (fmshare).
	dd if=/dev/zero of=$(ROOTFS)/fmshare.dat bs=1024 count=4 2>/dev/null
	chmod 666 $(ROOTFS)/fmshare.dat
	# -N 4096: genext2fs defaults to a tiny inode count (~192 for 32768 blocks);
	# the growing test suite (~182 files) exhausted it, so create()/mkdir() on the
	# ext2 root failed ENOSPC for no-free-inode reasons. 4096 gives ample headroom
	# (blocks stay ~19 MiB free). Only affects the TEST image, not the deployed rootfs.
	$(GENEXT2FS) -d $(ROOTFS) -b 32768 -B 1024 -N 4096 $@
	@echo "built ext2 rootfs $@"

run-qemu-ext2: check-qemu $(BUILD_DIR)/Image $(EXT2DISK)
	$(QEMU) -M $(QEMU_MACHINE) -cpu $(TCG_CPU) -m $(QEMU_MEMORY) -smp $(SMP) -nographic -serial $(QEMU_SERIAL) \
		-drive file=$(EXT2DISK),if=none,id=hd0,format=raw,cache=directsync -device virtio-blk-device,drive=hd0 \
		-kernel $(BUILD_DIR)/Image $(QEMU_EXTRA)

# Like run-qemu-fat but attaches the FAT disk as virtio-blk over PCIe -- exactly
# what the UTM app's GUI "VirtIO" disk produces. Exercises the Underground (PCIe)
# discovery + virtio-modern-over-PCI path instead of virtio-mmio.
run-qemu-fat-pci: check-qemu $(BUILD_DIR)/Image $(FATDISK)
	$(QEMU) -M $(QEMU_MACHINE) -cpu $(TCG_CPU) -m $(QEMU_MEMORY) -smp $(SMP) -nographic -serial $(QEMU_SERIAL) \
		-drive file=$(FATDISK),if=none,id=hd0,format=raw -device virtio-blk-pci,drive=hd0 \
		-kernel $(BUILD_DIR)/Image $(QEMU_EXTRA)

# Disk (virtio-blk-pci) + a virtio-net-pci NIC on user-mode (SLIRP) networking,
# for the MisakaMail stack. filter-dump captures all NIC traffic to a pcap so the
# ARP/ICMP frames can be inspected. SLIRP answers ARP + ICMP echo for the gateway
# 10.0.2.2, so `net ping` works here. NET defaults to user networking.
run-qemu-net: check-qemu $(BUILD_DIR)/Image $(FATDISK)
	$(QEMU) -M $(QEMU_MACHINE) -cpu $(TCG_CPU) -m $(QEMU_MEMORY) -smp $(SMP) -nographic -serial $(QEMU_SERIAL) \
		-drive file=$(FATDISK),if=none,id=hd0,format=raw -device virtio-blk-pci,drive=hd0 \
		-netdev user,id=n0 -device virtio-net-pci,netdev=n0 \
		-object filter-dump,id=d0,netdev=n0,file=$(BUILD_DIR)/net.pcap \
		-kernel $(BUILD_DIR)/Image $(QEMU_EXTRA)

# Like run-qemu-ext2 but with a virtio-net NIC. SLIRP forwards host UDP 5556
# to guest 5556 (Phase Net-1 udpecho) and host TCP 5557 to guest 5557 (Phase
# Net-3 tcpserver), so `nc -u 127.0.0.1 5556` / `nc 127.0.0.1 5557` reach
# the guest listeners. Same pcap dump for inspection.
run-qemu-ext2-net: check-qemu $(BUILD_DIR)/Image $(EXT2DISK)
	$(QEMU) -M $(QEMU_MACHINE) -cpu $(TCG_CPU) -m $(QEMU_MEMORY) -smp $(SMP) -nographic -serial $(QEMU_SERIAL) \
		-drive file=$(EXT2DISK),if=none,id=hd0,format=raw,cache=directsync -device virtio-blk-device,drive=hd0 \
		-netdev user,id=n0,hostfwd=udp::5556-:5556,hostfwd=tcp::5557-:5557 -device virtio-net-pci,netdev=n0 \
		-object filter-dump,id=d0,netdev=n0,file=$(BUILD_DIR)/net.pcap \
		-kernel $(BUILD_DIR)/Image $(QEMU_EXTRA)

# Host share directory mounted into the guest at /host via virtio-9p
# (StiylMagnus driver, 9P2000.L). Override on the command line:
#   make run-qemu-ext2-share SHARE_DIR=/path/on/host
SHARE_DIR ?= $(BUILD_DIR)/host-share
$(SHARE_DIR):
	mkdir -p $(SHARE_DIR)
	@if [ -z "$$(ls -A $(SHARE_DIR) 2>/dev/null)" ]; then \
	  printf 'hello from host\n' > $(SHARE_DIR)/HELLO.txt; \
	  printf '#!/bin/sh\necho host script ran\n' > $(SHARE_DIR)/runme.sh; \
	  chmod +x $(SHARE_DIR)/runme.sh; \
	  mkdir -p $(SHARE_DIR)/subdir && printf 'nested\n' > $(SHARE_DIR)/subdir/inner.txt; \
	fi

run-qemu-ext2-share: check-qemu $(BUILD_DIR)/Image $(EXT2DISK) $(SHARE_DIR)
	$(QEMU) -M $(QEMU_MACHINE) -cpu $(TCG_CPU) -m $(QEMU_MEMORY) -smp $(SMP) -nographic -serial $(QEMU_SERIAL) \
		-drive file=$(EXT2DISK),if=none,id=hd0,format=raw,cache=directsync -device virtio-blk-device,drive=hd0 \
		-fsdev local,id=fs0,path=$(SHARE_DIR),security_model=mapped-xattr \
		-device virtio-9p-device,mount_tag=hostshare,fsdev=fs0 \
		-kernel $(BUILD_DIR)/Image $(QEMU_EXTRA)

utm-args: $(BUILD_DIR)/Image
	@echo "$(QEMU) -M $(QEMU_MACHINE) -accel $(UTM_ACCEL) -cpu $(UTM_CPU) -m $(QEMU_MEMORY) -smp $(SMP) -nographic -serial $(QEMU_SERIAL) -kernel $(BUILD_DIR)/Image $(QEMU_EXTRA)"

qemu-args: $(BUILD_DIR)/Image
	@echo "$(QEMU) -M $(QEMU_MACHINE) -cpu $(TCG_CPU) -m $(QEMU_MEMORY) -smp $(SMP) -nographic -serial $(QEMU_SERIAL) -kernel $(BUILD_DIR)/Image $(QEMU_EXTRA)"

# Bundle a ready-to-import kernel image plus quick UTM setup notes.
dist: $(BUILD_DIR)/Image utm-instructions
	@mkdir -p $(BUILD_DIR)/utm
	cp $(BUILD_DIR)/Image $(BUILD_DIR)/utm/Index-Image
	@echo "wrote $(BUILD_DIR)/utm/Index-Image and $(BUILD_DIR)/utm/BOOT-UTM.txt"

utm-instructions: | $(BUILD_DIR)
	@mkdir -p $(BUILD_DIR)/utm
	@printf '%s\n' \
	  "Index (arm-Index) on UTM" \
	  "=========================" \
	  "" \
	  "1. UTM -> Create a New Virtual Machine." \
	  "2. Pick Emulate (this uses the QEMU backend). Do NOT use Apple" \
	  "   Virtualization: it has no PL011 serial, so there is no output." \
	  "3. Operating System: Linux." \
	  "4. Enable 'Boot from kernel image directly'." \
	  "     Linux kernel    : Index-Image (this folder)" \
	  "     Initial ramdisk : (leave empty)" \
	  "     DTB             : (leave empty; the virt machine generates one)" \
	  "5. Architecture: ARM64 (aarch64). System: QEMU 'virt'." \
	  "6. CPU: Default/Host. Memory: 1024 MB or more." \
	  "7. Optional (Apple Silicon): enable 'Use Apple Hypervisor' for HVF" \
	  "   acceleration -- still the QEMU backend, just faster." \
	  "8. Save, then open Serial in UTM to reach the Necessarius shell." \
	  "" \
	  "Type 'help' at the Index> prompt. 'uptime' shows the LastOrder timer beats;" \
	  "'spawn'/'sleeper'/'prodcons' add MisakaNetwork threads, 'sisters' lists them;" \
	  "'ls'/'cat <name>' read GrimoireFS; 'poweroff' / 'reboot' exit via PSCI." \
	  > $(BUILD_DIR)/utm/BOOT-UTM.txt

clean:
	rm -rf $(BUILD_DIR)

-include $(DEPS)
