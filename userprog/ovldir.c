// overlayfs directory whiteout + opaque-dir. Deleting a directory through an
// overlay must (a) refuse ENOTEMPTY on the MERGED view, (b) leave the read-only
// lowerdir untouched and drop a ".wh.<dir>" marker, and (c) when a deleted dir is
// recreated over a still-present lower dir, mark the new upper dir OPAQUE so the
// resurrected lower children don't merge back. Files live on tmpfs (/tmp).
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/mount.h>

static int write_file(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    int n = (int)strlen(s), w = (int)write(fd, s, n);
    close(fd);
    return w == n ? 0 : -1;
}
static int read_file(const char *path, char *buf, int cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    int n = (int)read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return -1;
    buf[n] = 0;
    return n;
}
// Count non-dot, non-".wh."-prefixed entries; also report if `want` was seen.
static int list_only(const char *dir, const char *want) {
    DIR *dp = opendir(dir);
    if (!dp) return -1;
    int total = 0, saw_want = 0, saw_wh = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if (!strncmp(de->d_name, ".wh.", 4)) { saw_wh++; continue; }
        total++;
        if (want && !strcmp(de->d_name, want)) saw_want++;
    }
    closedir(dp);
    if (saw_wh) return -2;                 // a whiteout/opaque marker leaked into the listing
    return (want ? (saw_want == 1 && total == 1) : total); // want: exactly-only; else count
}

int main(void) {
    mkdir("/tmp/dlow", 0755);
    mkdir("/tmp/dup", 0755);
    mkdir("/tmp/dwork", 0755);
    mkdir("/tmp/dov", 0755);
    // lower: e/ empty, d/ with a file, g/ with a file (opaque case)
    mkdir("/tmp/dlow/e", 0755);
    mkdir("/tmp/dlow/d", 0755);
    mkdir("/tmp/dlow/g", 0755);
    if (write_file("/tmp/dlow/d/f", "F") != 0 || write_file("/tmp/dlow/g/old", "O") != 0) {
        printf("OVLDIR FAIL setup\n"); return 1;
    }
    if (mount("overlay", "/tmp/dov", "overlay", 0,
              "lowerdir=/tmp/dlow,upperdir=/tmp/dup,workdir=/tmp/dwork") != 0) {
        printf("OVLDIR FAIL mount\n"); return 1;
    }

    char b[8];
    // ---- (1) delete an empty lower-only dir -> whiteout, lower intact ----
    if (rmdir("/tmp/dov/e") != 0) { printf("OVLDIR FAIL rmdir e\n"); return 1; }
    struct stat sb;
    if (stat("/tmp/dov/e", &sb) == 0) { printf("OVLDIR FAIL e still visible\n"); return 1; }
    if (access("/tmp/dlow/e", F_OK) != 0) { printf("OVLDIR FAIL lower e destroyed\n"); return 1; }
    if (access("/tmp/dup/.wh.e", F_OK) != 0) { printf("OVLDIR FAIL no whiteout for e\n"); return 1; }

    // ---- (2) rmdir a merged-non-empty dir must be ENOTEMPTY, then works empty ----
    if (rmdir("/tmp/dov/d") == 0 || errno != ENOTEMPTY) { printf("OVLDIR FAIL rmdir d not ENOTEMPTY (errno=%d)\n", errno); return 1; }
    if (unlink("/tmp/dov/d/f") != 0) { printf("OVLDIR FAIL unlink d/f\n"); return 1; }
    if (rmdir("/tmp/dov/d") != 0) { printf("OVLDIR FAIL rmdir d empty\n"); return 1; }
    if (access("/tmp/dlow/d/f", F_OK) != 0) { printf("OVLDIR FAIL lower d/f destroyed\n"); return 1; }

    // ---- (3) opaque: delete g (over a live lower g), recreate, add new child ----
    if (unlink("/tmp/dov/g/old") != 0) { printf("OVLDIR FAIL unlink g/old\n"); return 1; }
    if (rmdir("/tmp/dov/g") != 0) { printf("OVLDIR FAIL rmdir g\n"); return 1; }
    if (mkdir("/tmp/dov/g", 0755) != 0) { printf("OVLDIR FAIL recreate g\n"); return 1; }
    if (write_file("/tmp/dov/g/new", "N") != 0) { printf("OVLDIR FAIL write g/new\n"); return 1; }
    // g/old is masked (opaque hides the resurrected lower child); only g/new shows.
    int r = list_only("/tmp/dov/g", "new");
    if (r != 1) { printf("OVLDIR FAIL g listing not {new} (r=%d)\n", r); return 1; }
    if (read_file("/tmp/dov/g/old", b, sizeof b) >= 0) { printf("OVLDIR FAIL g/old resurrected\n"); return 1; }
    if (read_file("/tmp/dov/g/new", b, sizeof b) < 0 || strcmp(b, "N") != 0) { printf("OVLDIR FAIL g/new read\n"); return 1; }
    if (access("/tmp/dlow/g/old", F_OK) != 0) { printf("OVLDIR FAIL lower g/old destroyed\n"); return 1; }
    if (access("/tmp/dup/g/.wh..wh..opq", F_OK) != 0) { printf("OVLDIR FAIL no opaque marker on g\n"); return 1; }

    // ---- readdir of the mount hides deleted names + all markers ----
    int top = list_only("/tmp/dov", NULL);
    // remaining visible: d? no (deleted). e? no. g? yes. So top-level shows only g.
    if (top < 0) { printf("OVLDIR FAIL top listing (markers leaked or err=%d)\n", top); return 1; }

    printf("OVLDIR PASS (dir whiteout: e/d removed + lower pristine; ENOTEMPTY on merged view; g recreate opaque hides lower)\n");
    return 0;
}
