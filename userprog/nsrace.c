// Socket namespace concurrency regression for Index.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

struct shared_barrier {
    volatile int ready;
    volatile int start;
    volatile int rc[2];
    volatile int err[2];
    volatile int port[2];
};

static int wait_ok(pid_t p) {
    int st = 0;
    return waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

static void rendezvous(struct shared_barrier *sh) {
    __atomic_add_fetch(&sh->ready, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&sh->start, __ATOMIC_ACQUIRE)) sched_yield();
}

static int unix_bind_fd(int fd, const char *path) {
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, path, sizeof(a.sun_path) - 1);
    return bind(fd, (struct sockaddr *)&a, sizeof a);
}

static int udp_bind_fd(int fd, int port) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    return bind(fd, (struct sockaddr *)&a, sizeof a);
}

static int unix_cross_kind(void) {
    const char *path = "/tmp/index-nsrace-kind";
    unlink(path);
    int stream = socket(AF_UNIX, SOCK_STREAM, 0);
    int dgram = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (stream < 0 || dgram < 0) {
        printf("NSRACE FAIL unix-kind socket stream=%d dgram=%d errno=%d\n",
               stream, dgram, errno);
        return 1;
    }
    int first = unix_bind_fd(stream, path);
    errno = 0;
    int second = unix_bind_fd(dgram, path);
    int second_errno = errno;
    close(dgram);
    close(stream);
    unlink(path);
    if (first != 0 || second == 0) {
        printf("NSRACE FAIL unix-kind first=%d second=%d errno=%d\n",
               first, second, second_errno);
        return 1;
    }
    return 0;
}

static int unix_same_kind_races(struct shared_barrier *sh) {
    for (int round = 0; round < 48; ++round) {
        char path[80];
        snprintf(path, sizeof path, "/tmp/index-nsrace-%d", round);
        unlink(path);
        int fd[2] = { socket(AF_UNIX, SOCK_STREAM, 0),
                      socket(AF_UNIX, SOCK_STREAM, 0) };
        if (fd[0] < 0 || fd[1] < 0) {
            printf("NSRACE FAIL unix socket round=%d fd=%d/%d errno=%d\n",
                   round, fd[0], fd[1], errno);
            return 1;
        }
        memset(sh, 0, sizeof *sh);
        pid_t child[2];
        for (int side = 0; side < 2; ++side) {
            child[side] = fork();
            if (child[side] == 0) {
                close(fd[1 - side]);
                rendezvous(sh);
                errno = 0;
                sh->rc[side] = unix_bind_fd(fd[side], path);
                sh->err[side] = errno;
                _exit(0);
            }
            if (child[side] < 0) return 1;
        }
        while (__atomic_load_n(&sh->ready, __ATOMIC_ACQUIRE) != 2) sched_yield();
        __atomic_store_n(&sh->start, 1, __ATOMIC_RELEASE);
        if (!wait_ok(child[0]) || !wait_ok(child[1])) {
            printf("NSRACE FAIL unix wait round=%d\n", round);
            return 1;
        }
        int wins = (sh->rc[0] == 0) + (sh->rc[1] == 0);
        close(fd[0]); close(fd[1]); unlink(path);
        if (wins != 1) {
            printf("NSRACE FAIL unix round=%d rc=%d/%d errno=%d/%d\n",
                   round, sh->rc[0], sh->rc[1], sh->err[0], sh->err[1]);
            return 1;
        }
    }
    return 0;
}

static int udp_races(struct shared_barrier *sh) {
    // Occupy much of the fixed socket table so both collision scans overlap.
    int filler[8];
    for (int i = 0; i < 8; ++i) {
        filler[i] = socket(AF_INET, SOCK_DGRAM, 0);
        if (filler[i] < 0 || udp_bind_fd(filler[i], 18000 + i) != 0) {
            printf("NSRACE FAIL filler i=%d fd=%d errno=%d\n", i, filler[i], errno);
            return 1;
        }
    }
    for (int round = 0; round < 32; ++round) {
        int fd[2] = { socket(AF_INET, SOCK_DGRAM, 0),
                      socket(AF_INET, SOCK_DGRAM, 0) };
        if (fd[0] < 0 || fd[1] < 0) return 1;
        memset(sh, 0, sizeof *sh);
        pid_t child[2];
        for (int side = 0; side < 2; ++side) {
            child[side] = fork();
            if (child[side] == 0) {
                close(fd[1 - side]);
                rendezvous(sh);
                errno = 0;
                sh->rc[side] = udp_bind_fd(fd[side], 19000 + round);
                sh->err[side] = errno;
                _exit(0);
            }
            if (child[side] < 0) return 1;
        }
        while (__atomic_load_n(&sh->ready, __ATOMIC_ACQUIRE) != 2) sched_yield();
        __atomic_store_n(&sh->start, 1, __ATOMIC_RELEASE);
        if (!wait_ok(child[0]) || !wait_ok(child[1])) return 1;
        int wins = (sh->rc[0] == 0) + (sh->rc[1] == 0);
        close(fd[0]); close(fd[1]);
        if (wins != 1) {
            printf("NSRACE FAIL udp-explicit round=%d rc=%d/%d errno=%d/%d\n",
                   round, sh->rc[0], sh->rc[1], sh->err[0], sh->err[1]);
            return 1;
        }
    }
    for (int round = 0; round < 32; ++round) {
        int fd[2] = { socket(AF_INET, SOCK_DGRAM, 0),
                      socket(AF_INET, SOCK_DGRAM, 0) };
        if (fd[0] < 0 || fd[1] < 0) return 1;
        memset(sh, 0, sizeof *sh);
        pid_t child[2];
        for (int side = 0; side < 2; ++side) {
            child[side] = fork();
            if (child[side] == 0) {
                close(fd[1 - side]);
                rendezvous(sh);
                sh->rc[side] = udp_bind_fd(fd[side], 0);
                if (sh->rc[side] == 0) {
                    struct sockaddr_in a;
                    socklen_t n = sizeof a;
                    memset(&a, 0, sizeof a);
                    if (getsockname(fd[side], (struct sockaddr *)&a, &n) == 0)
                        sh->port[side] = ntohs(a.sin_port);
                }
                _exit(0);
            }
            if (child[side] < 0) return 1;
        }
        while (__atomic_load_n(&sh->ready, __ATOMIC_ACQUIRE) != 2) sched_yield();
        __atomic_store_n(&sh->start, 1, __ATOMIC_RELEASE);
        if (!wait_ok(child[0]) || !wait_ok(child[1])) return 1;
        close(fd[0]); close(fd[1]);
        if (sh->rc[0] != 0 || sh->rc[1] != 0 || sh->port[0] == 0 ||
            sh->port[1] == 0 || sh->port[0] == sh->port[1]) {
            printf("NSRACE FAIL udp-ephemeral round=%d rc=%d/%d port=%d/%d\n",
                   round, sh->rc[0], sh->rc[1], sh->port[0], sh->port[1]);
            return 1;
        }
    }
    for (int i = 0; i < 8; ++i) close(filler[i]);
    return 0;
}

int main(void) {
    setbuf(stdout, 0);
    struct shared_barrier *sh = mmap(0, sizeof *sh, PROT_READ | PROT_WRITE,
                                     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED) { printf("NSRACE FAIL mmap errno=%d\n", errno); return 1; }
    if (unix_cross_kind() || unix_same_kind_races(sh) || udp_races(sh)) return 1;
    printf("NSRACE PASS\n");
    return 0;
}
