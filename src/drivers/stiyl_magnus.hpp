#pragma once

#include <stdint.h>

#include "index/lateran.hpp"

// StiylMagnus -- the Necessarius mage who specialises in carrying word and
// fire between the Church and the outside world. Here he plays the same role
// for files: a virtio-9p (9P2000.L) client that bridges a host directory into
// Index's filesystem, so the host can edit code that the guest sees live
// without rebuilding the ext2 image. Discovered on the same virtio-mmio bus
// as Underline / MisakaMail.
//
// 9P paths visible to the guest are prefixed with "/host" -- e.g. host file
// `share/foo.txt` opens as guest `/host/foo.txt`. This avoids needing a real
// mount table; Lateran routes any path starting with "/host" to here.

namespace index::drivers {

struct StiylMagnus {
    bool present = false;
    uint64_t base = 0;          // virtio-mmio register base if mmio transport
    uint64_t notify_addr = 0;   // where to write the queue-notify token
    uint32_t msize = 0;         // negotiated max 9P message size
    uint32_t root_fid = 0;      // fid for the mount root after TATTACH (0 = not attached)
};

// Scan virtio-mmio for a 9p device (device id 9), bring it up, then negotiate
// 9P2000.L and TATTACH the root. Returns the global instance.
StiylMagnus stiyl_magnus_probe();
const StiylMagnus &stiyl_magnus_status();

// What Lateran asks for when a path begins with "/host": here without that ("/foo/bar"; "" is the root). Everything is
// asked of the host anew, by its name: a file that somebody has open is the one that is called so now.
//
// [off, off + len) of a file; how many bytes of it there were, or have been written. -1: it cannot be done, -28: there is no
// room there.
int64_t stiyl_pread(const char *path, uint64_t off, char *buf, uint32_t len);
int64_t stiyl_pwrite(const char *path, uint64_t off, const char *buf, uint32_t len);
int64_t stiyl_write_file(const char *path, const char *buf, uint32_t len); // all of it; made, if it is not there
bool stiyl_stat(const char *path, LateranEntry *out);                      // (of a link: the link)
bool stiyl_is_dir(const char *path);
uint32_t stiyl_names(const char *path, uint64_t *at, LateranEntry *out, uint32_t max); // see lateran_names(); without "." and ".."
Outcome stiyl_unlink(const char *path); // or an empty directory
bool stiyl_truncate(const char *path, uint64_t new_size);
Outcome stiyl_chmod(const char *path, uint32_t mode);
Outcome stiyl_chown(const char *path, uint32_t uid, uint32_t gid); // ~0: as it is
Outcome stiyl_utime(const char *path, const LateranTime &atime, const LateranTime &mtime);
Outcome stiyl_mkdir(const char *path);
Outcome stiyl_symlink(const char *target, const char *path);
int32_t stiyl_readlink(const char *path, char *out, uint32_t cap);
int64_t stiyl_link(const char *path, const char *to);   // 0 or -errno, as the host says it
int64_t stiyl_rename(const char *path, const char *to); // the same

} // namespace index::drivers
