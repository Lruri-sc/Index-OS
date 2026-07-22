// overlayfs milestones 1-3.
//  M1 (read merge): `mount -t overlay -o lowerdir=/lowA:/lowB /ov` makes files
//      from both layers visible under /ov, the FIRST layer winning on conflicts.
//  M2 (dir union):  readdir(/ov) shows the union of every layer, each name once.
//  M3 (copy-up):    with `upperdir=/up`, writing a lowerdir-only file copies it
//      up into /up first (the lowerdir stays pristine), and new files land in /up.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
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

int main(void) {
    mkdir("/tmp/lowA", 0755);
    mkdir("/tmp/lowB", 0755);
    mkdir("/tmp/ov", 0755);
    mkdir("/tmp/up", 0755);    // M3 writable upper layer
    mkdir("/tmp/work", 0755);  // real overlayfs wants a workdir (our impl ignores it)
    if (write_file("/tmp/lowA/onlyA", "AAA") != 0 ||
        write_file("/tmp/lowB/onlyB", "BBB") != 0 ||
        write_file("/tmp/lowA/common", "fromA") != 0 ||
        write_file("/tmp/lowB/common", "fromB") != 0) { printf("OVL FAIL setup\n"); return 1; }

    if (mount("overlay", "/tmp/ov", "overlay", 0,
              "lowerdir=/tmp/lowA:/tmp/lowB,upperdir=/tmp/up,workdir=/tmp/work") != 0) {
        printf("OVL FAIL mount errno path\n"); return 1;
    }

    char b[32];
    // ---- M1: read merge ----
    if (read_file("/tmp/ov/onlyA", b, sizeof b) < 0 || strcmp(b, "AAA") != 0) { printf("OVL FAIL onlyA='%s'\n", b); return 1; }
    if (read_file("/tmp/ov/onlyB", b, sizeof b) < 0 || strcmp(b, "BBB") != 0) { printf("OVL FAIL onlyB='%s'\n", b); return 1; }
    if (read_file("/tmp/ov/common", b, sizeof b) < 0 || strcmp(b, "fromA") != 0) { printf("OVL FAIL common='%s' (want fromA, upper wins)\n", b); return 1; }

    // ---- M2: directory union (before any write; upper is empty) ----
    DIR *dp = opendir("/tmp/ov");
    if (!dp) { printf("OVL FAIL opendir\n"); return 1; }
    int sawA = 0, sawB = 0, sawCommon = 0, other = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (strcmp(de->d_name, "onlyA") == 0) sawA++;
        else if (strcmp(de->d_name, "onlyB") == 0) sawB++;
        else if (strcmp(de->d_name, "common") == 0) sawCommon++;
        else other++;
    }
    closedir(dp);
    if (sawA != 1 || sawB != 1 || sawCommon != 1 || other != 0) {
        printf("OVL FAIL union: onlyA=%d onlyB=%d common=%d other=%d (want 1/1/1/0)\n",
               sawA, sawB, sawCommon, other);
        return 1;
    }

    // ---- M3a: copy-up on write ----
    // Overwriting onlyA (present only in lowA) must copy it up into /up and land
    // the change there; the lowerdir copy must stay pristine.
    if (write_file("/tmp/ov/onlyA", "ZZZ") != 0) { printf("OVL FAIL copyup write\n"); return 1; }
    if (read_file("/tmp/ov/onlyA", b, sizeof b) < 0 || strcmp(b, "ZZZ") != 0) { printf("OVL FAIL post-write read='%s' (want ZZZ)\n", b); return 1; }
    if (read_file("/tmp/lowA/onlyA", b, sizeof b) < 0 || strcmp(b, "AAA") != 0) { printf("OVL FAIL lowerdir mutated='%s' (want AAA pristine)\n", b); return 1; }
    if (read_file("/tmp/up/onlyA", b, sizeof b) < 0 || strcmp(b, "ZZZ") != 0) { printf("OVL FAIL upper copy='%s' (want ZZZ)\n", b); return 1; }

    // ---- M3b: new file lands in upper ----
    if (write_file("/tmp/ov/newC", "CCC") != 0) { printf("OVL FAIL create newC\n"); return 1; }
    if (read_file("/tmp/ov/newC", b, sizeof b) < 0 || strcmp(b, "CCC") != 0) { printf("OVL FAIL read newC='%s'\n", b); return 1; }
    if (read_file("/tmp/up/newC", b, sizeof b) < 0 || strcmp(b, "CCC") != 0) { printf("OVL FAIL newC not in upper\n"); return 1; }
    if (access("/tmp/lowA/newC", F_OK) == 0 || access("/tmp/lowB/newC", F_OK) == 0) { printf("OVL FAIL newC leaked into a lowerdir\n"); return 1; }

    // ---- M3c: union after writes includes upper's entries, still deduped ----
    dp = opendir("/tmp/ov");
    if (!dp) { printf("OVL FAIL opendir2\n"); return 1; }
    sawA = sawB = sawCommon = other = 0; int sawNewC = 0;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (strcmp(de->d_name, "onlyA") == 0) sawA++;
        else if (strcmp(de->d_name, "onlyB") == 0) sawB++;
        else if (strcmp(de->d_name, "common") == 0) sawCommon++;
        else if (strcmp(de->d_name, "newC") == 0) sawNewC++;
        else other++;
    }
    closedir(dp);
    if (sawA != 1 || sawB != 1 || sawCommon != 1 || sawNewC != 1 || other != 0) {
        printf("OVL FAIL union2: onlyA=%d onlyB=%d common=%d newC=%d other=%d (want 1/1/1/1/0)\n",
               sawA, sawB, sawCommon, sawNewC, other);
        return 1;
    }

    // ---- M4: whiteout on delete ----
    // Three delete cases: onlyB (lower-only), onlyA (copied-up + still in lower),
    // newC (upper-only). Each must vanish from the overlay while the lowerdirs
    // stay pristine.
    if (unlink("/tmp/ov/onlyB") != 0) { printf("OVL FAIL del onlyB\n"); return 1; }
    if (unlink("/tmp/ov/onlyA") != 0) { printf("OVL FAIL del onlyA\n"); return 1; }
    if (unlink("/tmp/ov/newC") != 0)  { printf("OVL FAIL del newC\n"); return 1; }
    // Deleted names read as gone through the overlay...
    if (read_file("/tmp/ov/onlyB", b, sizeof b) >= 0) { printf("OVL FAIL onlyB still readable\n"); return 1; }
    if (read_file("/tmp/ov/onlyA", b, sizeof b) >= 0) { printf("OVL FAIL onlyA still readable\n"); return 1; }
    if (read_file("/tmp/ov/newC", b, sizeof b) >= 0)  { printf("OVL FAIL newC still readable\n"); return 1; }
    // ...but the read-only lowerdirs are untouched.
    if (read_file("/tmp/lowB/onlyB", b, sizeof b) < 0 || strcmp(b, "BBB") != 0) { printf("OVL FAIL lowB/onlyB mutated='%s'\n", b); return 1; }
    if (read_file("/tmp/lowA/onlyA", b, sizeof b) < 0 || strcmp(b, "AAA") != 0) { printf("OVL FAIL lowA/onlyA mutated='%s'\n", b); return 1; }
    // The upper copies are gone.
    if (access("/tmp/up/onlyA", F_OK) == 0) { printf("OVL FAIL upper onlyA survived delete\n"); return 1; }
    if (access("/tmp/up/newC", F_OK) == 0)  { printf("OVL FAIL upper newC survived delete\n"); return 1; }
    // readdir now shows only `common`; deleted names and .wh.* markers are hidden.
    dp = opendir("/tmp/ov");
    if (!dp) { printf("OVL FAIL opendir3\n"); return 1; }
    sawA = sawB = sawCommon = other = 0; int sawWh = 0;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (strncmp(de->d_name, ".wh.", 4) == 0) sawWh++;
        else if (strcmp(de->d_name, "onlyA") == 0) sawA++;
        else if (strcmp(de->d_name, "onlyB") == 0) sawB++;
        else if (strcmp(de->d_name, "common") == 0) sawCommon++;
        else other++;
    }
    closedir(dp);
    if (sawCommon != 1 || sawA != 0 || sawB != 0 || sawWh != 0 || other != 0) {
        printf("OVL FAIL union3: common=%d onlyA=%d onlyB=%d wh=%d other=%d (want common only)\n",
               sawCommon, sawA, sawB, sawWh, other);
        return 1;
    }

    printf("OVL PASS (M1 read merge; M2/M3 union+copy-up; M4 whiteout: onlyA/onlyB/newC deleted, lowerdirs pristine, markers hidden)\n");
    return 0;
}
