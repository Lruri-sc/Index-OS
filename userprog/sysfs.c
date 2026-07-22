// Synthetic /sys (sysfs): the files real software reads. glibc/libuv fall back
// to /sys/devices/system/cpu/online for the core count, HotSpot parses
// /sys/kernel/mm/transparent_hugepage/enabled, ip-style tools list
// /sys/class/net. Also regression-checks that /sys/fs/cgroup (a tmpfs mount,
// NOT synthetic) is still reachable -- the sysfs paths must not shadow it.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>

static int read_all(const char *path, char *buf, int cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    int n = (int)read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return -1;
    buf[n] = 0;
    return n;
}

int main(void) {
    char buf[256];

    // 1) cpu/online: "0" or "0-N", and N+1 == sysconf core count.
    if (read_all("/sys/devices/system/cpu/online", buf, sizeof buf) <= 0) {
        printf("SYSFS FAIL cpu/online unreadable\n"); return 1;
    }
    int lo = -1, hi = -1;
    if (sscanf(buf, "%d-%d", &lo, &hi) < 1 || lo != 0) {
        printf("SYSFS FAIL cpu/online format: %s", buf); return 1;
    }
    int cpus_sysfs = (hi >= 0 ? hi : 0) + 1;
    int cpus_sc = (int)sysconf(_SC_NPROCESSORS_ONLN);
    if (cpus_sc > 0 && cpus_sysfs != cpus_sc) {
        printf("SYSFS FAIL cpu count mismatch sysfs=%d sysconf=%d\n", cpus_sysfs, cpus_sc); return 1;
    }
    if (read_all("/sys/devices/system/cpu/possible", buf, sizeof buf) <= 0 ||
        read_all("/sys/devices/system/cpu/present", buf, sizeof buf) <= 0) {
        printf("SYSFS FAIL possible/present unreadable\n"); return 1;
    }

    // 2) THP enabled: bracketed active mode (the format HotSpot parses).
    if (read_all("/sys/kernel/mm/transparent_hugepage/enabled", buf, sizeof buf) <= 0 ||
        strchr(buf, '[') == NULL || strchr(buf, ']') == NULL) {
        printf("SYSFS FAIL thp/enabled\n"); return 1;
    }

    // 3) eth0 MAC: 17-char xx:xx:xx:xx:xx:xx.
    if (read_all("/sys/class/net/eth0/address", buf, sizeof buf) < 17 ||
        buf[2] != ':' || buf[5] != ':' || buf[14] != ':') {
        printf("SYSFS FAIL eth0/address: %s", buf); return 1;
    }
    if (read_all("/sys/class/net/lo/mtu", buf, sizeof buf) <= 0 || strncmp(buf, "65536", 5) != 0) {
        printf("SYSFS FAIL lo/mtu: %s", buf); return 1;
    }

    // 4) Directory listing: /sys/class/net must show eth0 and lo.
    DIR *d = opendir("/sys/class/net");
    if (d == NULL) { printf("SYSFS FAIL opendir /sys/class/net\n"); return 1; }
    int saw_eth0 = 0, saw_lo = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, "eth0") == 0) saw_eth0 = 1;
        if (strcmp(ent->d_name, "lo") == 0) saw_lo = 1;
    }
    closedir(d);
    if (!saw_eth0 || !saw_lo) { printf("SYSFS FAIL net listing eth0=%d lo=%d\n", saw_eth0, saw_lo); return 1; }

    // 5) Regression: /sys/fs/cgroup (tmpfs mount) still works -- not shadowed.
    struct stat st;
    if (stat("/sys/fs/cgroup", &st) != 0 || !S_ISDIR(st.st_mode)) {
        printf("SYSFS FAIL /sys/fs/cgroup shadowed\n"); return 1;
    }
    if (read_all("/sys/fs/cgroup/cgroup.controllers", buf, sizeof buf) <= 0 ||
        strstr(buf, "pids") == NULL) {
        printf("SYSFS FAIL cgroup.controllers unreadable\n"); return 1;
    }

    printf("SYSFS PASS (cpu online=%d, THP bracketed, eth0 MAC, net listing, cgroup intact)\n", cpus_sysfs);
    return 0;
}
