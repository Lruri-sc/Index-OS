/* System V shared memory, semaphores and message queues ([Exterior]), by the rules of Linux
 * 6.12: numbers and keys, rights, what xxxctl() tells, who goes on when, what ends a sleep,
 * and what is left when a process ends. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SHM_STAT_ANY
#define SHM_STAT_ANY 15
#endif
#ifndef SEM_STAT_ANY
#define SEM_STAT_ANY 20
#endif
#ifndef SHM_DEST
#define SHM_DEST 01000
#endif
#ifndef SHM_LOCKED
#define SHM_LOCKED 02000
#endif

union semun { int val; struct semid_ds *buf; unsigned short *array; void *any; };

static int bad;
static void wrong(int line, const char *what, long got, long want, int e) {
    printf("    WRONG line %d: %s: got %ld want %ld errno %d\n", line, what, got, want, e);
    ++bad;
}
#define IS(x, want) do { errno = 0; const long g_ = (long)(x); if (g_ != (long)(want)) wrong(__LINE__, #x, g_, (long)(want), errno); } while (0)
#define FAILS(x, no) do { errno = 0; const long g_ = (long)(x); const int e_ = errno; if (g_ != -1 || e_ != (no)) wrong(__LINE__, #x, g_, -(no), e_); } while (0)
#define CHECK(x) do { errno = 0; if (!(x)) wrong(__LINE__, #x, 0, 1, errno); } while (0)

static long long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000ll + t.tv_nsec / 1000000;
}
/* Is this process (or thread) asleep? A fixed time would be too short on a busy machine. */
static void until_asleep(pid_t pid) {
    char name[40], text[200];
    snprintf(name, sizeof name, "/proc/%d/stat", pid);
    for (;;) {
        const int fd = open(name, O_RDONLY);
        const ssize_t n = fd < 0 ? 0 : read(fd, text, sizeof text - 1);
        if (fd >= 0) close(fd);
        text[n > 0 ? n : 0] = 0;
        const char *p = strrchr(text, ')');
        if (p != NULL && p[2] == 'S') return;
        sched_yield();
    }
}
/* A child that runs f(); its status when it ended by itself, or -signal. */
static pid_t start(int (*f)(long), long arg) {
    fflush(stdout);
    const pid_t c = fork();
    if (c == 0) {
        bad = 0;
        const int r = f(arg);
        fflush(stdout);
        _exit(bad != 0 ? 99 : r);
    }
    return c;
}
static int ended(pid_t c) {
    int st = 0;
    while (waitpid(c, &st, 0) < 0 && errno == EINTR) { }
    return WIFSIGNALED(st) ? -WTERMSIG(st) : WEXITSTATUS(st);
}
static int run(int (*f)(long), long arg) { return ended(start(f, arg)); }
static void user(void) {
    if (setgid(1000) != 0 || setuid(1000) != 0) _exit(98);
}
static int handled;
static void on_signal(int s) { (void)s; ++handled; }
static void handle(int sig, int flags) {
    struct sigaction sa = {0};
    sa.sa_handler = on_signal;
    sa.sa_flags = flags;
    sigaction(sig, &sa, NULL);
}

/* ---- shared memory ---- */
static struct shmid_ds shm(int id) {
    struct shmid_ds d;
    memset(&d, 0xee, sizeof d);
    if (shmctl(id, IPC_STAT, &d) != 0) memset(&d, 0xdd, sizeof d);
    return d;
}

static void shm_numbers(void) {
    const key_t key = 0x4d010001;
    const int a = shmget(IPC_PRIVATE, 100, 0600), b = shmget(IPC_PRIVATE, 100, IPC_CREAT | IPC_EXCL | 0600);
    CHECK(a >= 0 && b >= 0 && a != b);
    FAILS(shmget(key, 100, 0600), ENOENT);
    const int c = shmget(key, 5000, IPC_CREAT | 0640);
    CHECK(c >= 0);
    IS(shmget(key, 5000, 0600), c);
    IS(shmget(key, 0, 0), c);
    IS(shmget(key, 10, IPC_CREAT | 0600), c);
    FAILS(shmget(key, 5000, IPC_CREAT | IPC_EXCL | 0600), EEXIST);
    FAILS(shmget(key, 5001, 0600), EINVAL);
    FAILS(shmget(key + 1, 0, IPC_CREAT | 0600), EINVAL);
    FAILS(shmget(IPC_PRIVATE, 1ull << 45, 0600), ENOMEM);
    FAILS(shmget(IPC_PRIVATE, ~0ull, 0600), EINVAL);
    /* a number is not given to somebody else at once */
    IS(shmctl(a, IPC_RMID, 0), 0);
    const int d = shmget(IPC_PRIVATE, 100, 0600);
    CHECK(d >= 0 && d != a);
    FAILS(shmctl(a, IPC_RMID, 0), EINVAL);
    FAILS(shmat(a, 0, 0), EINVAL);
    FAILS(shmctl(-1, IPC_RMID, 0), EINVAL);
    FAILS(shmctl(b, 77, 0), EINVAL);
    IS(shmctl(b, IPC_RMID, 0), 0); IS(shmctl(c, IPC_RMID, 0), 0); IS(shmctl(d, IPC_RMID, 0), 0);
    FAILS(shmget(key, 5000, 0600), ENOENT);
}

static int attach_and_end(long id) {
    char *p = shmat((int)id, 0, 0);
    if (p == (void *)-1) return 1;
    p[1] = 'c';
    return shm((int)id).shm_nattch == 3 ? 0 : 2; /* (the parent's, the one inherited, and this) */
}
static void shm_told(void) {
    const time_t t = time(0);
    const int id = shmget(0x4d010002, 5000, IPC_CREAT | 0641);
    struct shmid_ds d = shm(id);
    IS(d.shm_segsz, 5000); IS(d.shm_perm.mode, 0641); IS(d.shm_perm.uid, getuid()); IS(d.shm_perm.cuid, getuid());
    IS(d.shm_perm.gid, getgid()); IS(d.shm_perm.cgid, getgid()); IS(d.shm_perm.__key, 0x4d010002);
    IS(d.shm_cpid, getpid()); IS(d.shm_lpid, 0); IS(d.shm_nattch, 0); IS(d.shm_atime, 0); IS(d.shm_dtime, 0);
    CHECK(d.shm_ctime >= t && d.shm_ctime <= t + 30);
    char *p = shmat(id, 0, 0);
    CHECK(p != (void *)-1);
    CHECK(p[0] == 0 && p[8191] == 0);
    p[0] = 'p';
    d = shm(id);
    IS(d.shm_nattch, 1); IS(d.shm_lpid, getpid()); CHECK(d.shm_atime >= t); IS(d.shm_dtime, 0);
    /* a child has it as well, and has let go of it when waitpid() returns */
    const pid_t c = start(attach_and_end, id);
    IS(ended(c), 0);
    CHECK(p[1] == 'c');
    d = shm(id);
    IS(d.shm_nattch, 1); IS(d.shm_lpid, c); CHECK(d.shm_dtime >= t);
    /* counted by mappings */
    char *q = shmat(id, 0, SHM_RDONLY);
    CHECK(q != (void *)-1 && q != p); CHECK(q[0] == 'p');
    IS(shm(id).shm_nattch, 2);
    IS(mprotect(p + 4096, 4096, PROT_READ), 0);
    IS(shm(id).shm_nattch, 3);
    IS(shmdt(p), 0);
    IS(shm(id).shm_nattch, 1); IS(shm(id).shm_lpid, getpid());
    FAILS(shmdt(p), EINVAL);
    IS(munmap(q, 4096), 0); IS(shm(id).shm_nattch, 1);
    IS(shmdt(q), 0);
    IS(shm(id).shm_nattch, 0);
    p = shmat(id, 0, 0);
    CHECK(p != (void *)-1 && p[0] == 'p' && p[1] == 'c');
    IS(shmdt(p), 0);
    FAILS(shmctl(id, IPC_STAT, (void *)8), EFAULT);
    IS(shmctl(id, IPC_RMID, 0), 0);
}

static void shm_removed(void) {
    const key_t key = 0x4d010003;
    const int id = shmget(key, 8192, IPC_CREAT | 0600);
    char *p = shmat(id, 0, 0), *q;
    CHECK(p != (void *)-1);
    strcpy(p, "still here");
    IS(shmctl(id, IPC_RMID, 0), 0);
    FAILS(shmget(key, 8192, 0600), ENOENT);
    IS(shm(id).shm_perm.mode, SHM_DEST | 0600); IS(shm(id).shm_perm.__key, 0); IS(shm(id).shm_nattch, 1);
    q = shmat(id, 0, 0);
    CHECK(q != (void *)-1); CHECK(!strcmp(q, "still here"));
    const int other = shmget(key, 100, IPC_CREAT | IPC_EXCL | 0600);
    CHECK(other >= 0 && other != id);
    IS(shmdt(p), 0); IS(shm(id).shm_nattch, 1);
    IS(shmdt(q), 0);
    FAILS(shmat(id, 0, 0), EINVAL); FAILS(shmctl(id, IPC_STAT, &(struct shmid_ds){0}), EINVAL);
    IS(shmctl(other, IPC_RMID, 0), 0);
}

static void shm_places(void) {
    const int id = shmget(IPC_PRIVATE, 8192, 0600);
    char *room = mmap(0, 65536, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), *p;
    int pipes[2];
    IS(pipe(pipes), 0); IS(write(pipes[1], "x", 1), 1);
    FAILS(shmat(id, room, 0), EINVAL);                       /* something is there */
    IS(munmap(room, 32768), 0);
    FAILS(shmat(id, room + 1, 0), EINVAL);
    p = shmat(id, room + 4097, SHM_RND); CHECK(p == room + 4096);
    FAILS(shmdt(p + 1), EINVAL); FAILS(shmdt(p + 4096), EINVAL);
    FAILS(shmat(id, 0, SHM_REMAP), EINVAL); FAILS(shmat(id, (void *)100, SHM_RND | SHM_REMAP), EINVAL);
    p[0] = 'a';
    CHECK(shmat(id, room + 32768, SHM_REMAP) == room + 32768); CHECK(room[32768] == 'a');
    CHECK(shmat(id, room + 32768, SHM_REMAP | SHM_RDONLY) == room + 32768); CHECK(room[32768] == 'a');
    FAILS(read(pipes[0], room + 32768, 1), EFAULT);
    FAILS(mprotect(room + 32768, 4096, PROT_READ | PROT_WRITE), EACCES);
    IS(shm(id).shm_nattch, 2);
    IS(shmdt(room + 32768), 0); IS(shmdt(p), 0); IS(shm(id).shm_nattch, 0);
    FAILS(shmat(id + 1, 0, 0), EINVAL); FAILS(shmat(-1, 0, 0), EINVAL);
    IS(shmctl(id, IPC_RMID, 0), 0);
}

static int others_shm(long id) {
    struct shmid_ds d;
    user();
    FAILS(shmat(id, 0, SHM_RDONLY), EACCES); FAILS(shmat(id, 0, 0), EACCES);
    FAILS(shmctl(id, IPC_STAT, &d), EACCES); IS(shmctl(id & 0x7fff, SHM_STAT_ANY, &d), id); IS(d.shm_segsz, 8192);
    FAILS(shmctl(id & 0x7fff, SHM_STAT, &d), EACCES);
    FAILS(shmctl(id, IPC_RMID, 0), EPERM); FAILS(shmctl(id, IPC_SET, &d), EPERM);
    FAILS(shmctl(id, SHM_LOCK, 0), EPERM); FAILS(shmctl(id, SHM_UNLOCK, 0), EPERM);
    FAILS(shmget(0x4d010004, 100, 0400), EACCES); IS(shmget(0x4d010004, 100, 0), id);
    return 0;
}
static int others_read(long id) {
    user();
    char *p = shmat(id, 0, SHM_RDONLY);
    CHECK(p != (void *)-1); CHECK(p[0] == 'r'); FAILS(shmat(id, 0, 0), EACCES);
    IS(shmget(0x4d010004, 100, 0444), id); FAILS(shmget(0x4d010004, 100, 0666), EACCES);
    return 0;
}
static int owner_now(long id) {
    struct shmid_ds d;
    user();
    CHECK(shmat(id, 0, 0) != (void *)-1);
    IS(shmctl(id, IPC_STAT, &d), 0); IS(d.shm_perm.uid, 1000); IS(d.shm_perm.gid, 77); IS(d.shm_perm.cuid, 0); IS(d.shm_perm.mode, 0600);
    IS(shmctl(id, SHM_LOCK, 0), 0); IS(shm(id).shm_perm.mode, 0600 | SHM_LOCKED); IS(shmctl(id, SHM_UNLOCK, 0), 0); IS(shm(id).shm_perm.mode, 0600);
    struct rlimit none = {0, 0};
    IS(setrlimit(RLIMIT_MEMLOCK, &none), 0); FAILS(shmctl(id, SHM_LOCK, 0), EPERM);
    IS(shmctl(id, IPC_RMID, 0), 0);
    return 0;
}
static void shm_rights(void) {
    struct shmid_ds d;
    const int id = shmget(0x4d010004, 8192, IPC_CREAT | 0600);
    char *p = shmat(id, 0, 0);
    p[0] = 'r';
    IS(run(others_shm, id), 0);
    d = shm(id); d.shm_perm.mode = 0170644; d.shm_segsz = 5; IS(shmctl(id, IPC_SET, &d), 0); IS(shm(id).shm_perm.mode, 0644); IS(shm(id).shm_segsz, 8192);
    IS(run(others_read, id), 0);
    d.shm_perm.mode = 0600; d.shm_perm.uid = 1000; d.shm_perm.gid = 77; IS(shmctl(id, IPC_SET, &d), 0);
    FAILS(shmctl(id, IPC_SET, (void *)8), EFAULT);
    d.shm_perm.uid = -1; FAILS(shmctl(id, IPC_SET, &d), EINVAL);
    IS(run(owner_now, id), 0);
    IS(shmdt(p), 0);
    FAILS(shmctl(id, IPC_RMID, 0), EINVAL);
}

static char *self;
static int exec_away(long id) {
    char n[16];
    if (shmat((int)id, 0, 0) == (void *)-1) return 1;
    snprintf(n, sizeof n, "%ld", id);
    execl(self, self, "attached", n, (char *)0);
    return 2;
}
static void shm_exec(void) {
    const int id = shmget(IPC_PRIVATE, 4096, 0600);
    IS(run(exec_away, id), 10); /* 10 + how many mappings it has behind exec() */
    IS(shmctl(id, IPC_RMID, 0), 0);
}

/* ---- semaphores ---- */
static int op(int id, int of, int by, int flags) {
    struct sembuf b = {(unsigned short)of, (short)by, (short)flags};
    return semop(id, &b, 1);
}
static int get(int id, int of) { return semctl(id, of, GETVAL); }
static int set(int id, int of, int v) { return semctl(id, of, SETVAL, (union semun){.val = v}); }
static struct semid_ds sem(int id) {
    struct semid_ds d;
    memset(&d, 0xee, sizeof d);
    if (semctl(id, 0, IPC_STAT, (union semun){.buf = &d}) != 0) memset(&d, 0xdd, sizeof d);
    return d;
}
static void waits_for(int id, int of, int how, int many) { /* until so many do */
    while (semctl(id, of, how) != many) sched_yield();
}

static void sem_values(void) {
    const key_t key = 0x4d020001;
    const time_t t = time(0);
    unsigned short v[3] = {7, 8, 9};
    struct sembuf many[501] = {{0}};
    FAILS(semget(key, 3, 0600), ENOENT); FAILS(semget(key, 0, IPC_CREAT | 0600), EINVAL); FAILS(semget(key, -1, IPC_CREAT | 0600), EINVAL); FAILS(semget(key, 32001, IPC_CREAT | 0600), EINVAL);
    const int id = semget(key, 3, IPC_CREAT | 0604);
    CHECK(id >= 0);
    IS(semget(key, 0, 0), id); IS(semget(key, 3, IPC_CREAT | 0600), id); FAILS(semget(key, 4, 0600), EINVAL); FAILS(semget(key, 3, IPC_CREAT | IPC_EXCL | 0600), EEXIST);
    struct semid_ds d = sem(id);
    IS(d.sem_nsems, 3); IS(d.sem_perm.mode, 0604); IS(d.sem_perm.__key, key); IS(d.sem_otime, 0); CHECK(d.sem_ctime >= t && d.sem_ctime <= t + 30);
    IS(get(id, 0), 0); IS(get(id, 2), 0); IS(semctl(id, 1, GETPID), 0);
    IS(set(id, 1, 5), 0); IS(get(id, 1), 5); IS(semctl(id, 1, GETPID), getpid()); IS(semctl(id, 0, GETPID), 0);
    FAILS(set(id, 1, 32768), ERANGE); FAILS(set(id, 1, -1), ERANGE); FAILS(set(id, 3, 1), EINVAL); FAILS(set(id, -1, 1), EINVAL); FAILS(get(id, 3), EINVAL);
    IS(semctl(id, 0, SETALL, (union semun){.array = v}), 0); IS(get(id, 0), 7); IS(get(id, 2), 9);
    memset(v, 0, sizeof v); IS(semctl(id, 0, GETALL, (union semun){.array = v}), 0); CHECK(v[0] == 7 && v[1] == 8 && v[2] == 9);
    v[1] = 40000; FAILS(semctl(id, 0, SETALL, (union semun){.array = v}), ERANGE); IS(get(id, 0), 7);
    FAILS(semctl(id, 0, GETALL, (union semun){.any = (void *)8}), EFAULT); FAILS(semctl(id, 0, SETALL, (union semun){.any = (void *)8}), EFAULT);
    IS(op(id, 0, -7, 0), 0); IS(op(id, 0, 0, 0), 0); FAILS(op(id, 0, -1, IPC_NOWAIT), EAGAIN); FAILS(op(id, 2, 0, IPC_NOWAIT), EAGAIN);
    d = sem(id); CHECK(d.sem_otime >= t);
    /* all or nothing, one behind the other */
    struct sembuf two[2] = {{0, 5, 0}, {1, -9, IPC_NOWAIT}};
    FAILS(semop(id, two, 2), EAGAIN); IS(get(id, 0), 0); IS(get(id, 1), 8);
    two[1].sem_op = -8; IS(semop(id, two, 2), 0); IS(get(id, 0), 5); IS(get(id, 1), 0);
    struct sembuf same[3] = {{0, -5, 0}, {0, 0, 0}, {0, 1, 0}};
    IS(semop(id, same, 3), 0); IS(get(id, 0), 1);
    FAILS(op(id, 0, 32767, 0), ERANGE); IS(get(id, 0), 1);
    FAILS(semop(id, many, 501), E2BIG); FAILS(semop(id, many, 0), EINVAL); FAILS(op(id, 3, 1, 0), EFBIG); FAILS(semop(id, (void *)8, 1), EFAULT); FAILS(op(-1, 0, 1, 0), EINVAL); FAILS(op(id + 1, 0, 1, 0), EINVAL);
    for (int i = 0; i < 500; ++i) many[i] = (struct sembuf){2, i % 2 ? -1 : 1, 0};
    IS(semop(id, many, 500), 0); IS(get(id, 2), 9);
    FAILS(semctl(id, 0, 99), EINVAL);
    IS(semctl(id, 0, IPC_RMID), 0); FAILS(get(id, 0), EINVAL); FAILS(op(id, 0, 1, 0), EINVAL); FAILS(semctl(id, 0, IPC_RMID), EINVAL);
}

static int S; /* the set of this case */
static int take_one(long n) { return op(S, 0, -(int)n, 0) == 0 ? 0 : errno; }
static int wait_zero(long of) { return op(S, (int)of, 0, 0) == 0 ? 0 : errno; }
static int both(long x) { (void)x; struct sembuf b[2] = {{0, -1, 0}, {1, -1, 0}}; return semop(S, b, 2) == 0 ? 0 : errno; }
static int note(long n) { return op(S, 0, -1, 0) == 0 && op(S, 1, (int)n, 0) == 0 ? 0 : errno; }
static void sem_waiting(void) {
    S = semget(IPC_PRIVATE, 2, 0600);
    pid_t c = start(take_one, 2);
    waits_for(S, 0, GETNCNT, 1); IS(semctl(S, 0, GETZCNT), 0); IS(semctl(S, 1, GETNCNT), 0);
    IS(op(S, 0, 1, 0), 0); until_asleep(c); IS(get(S, 0), 1);
    IS(op(S, 0, 1, 0), 0);
    /* it is done when the call that made it possible returns, not when it runs */
    IS(get(S, 0), 0); IS(semctl(S, 0, GETPID), c); IS(semctl(S, 0, GETNCNT), 0);
    IS(ended(c), 0);
    IS(set(S, 1, 2), 0); c = start(wait_zero, 1); waits_for(S, 1, GETZCNT, 1);
    IS(op(S, 1, -1, 0), 0); IS(semctl(S, 1, GETZCNT), 1); IS(op(S, 1, -1, 0), 0); IS(semctl(S, 1, GETZCNT), 0); IS(ended(c), 0);
    /* two at once: neither is taken before there are both */
    c = start(both, 0); waits_for(S, 0, GETNCNT, 1); IS(op(S, 0, 1, 0), 0); waits_for(S, 1, GETNCNT, 1); IS(get(S, 0), 1); IS(semctl(S, 0, GETNCNT), 0);
    IS(op(S, 0, -1, 0), 0); IS(op(S, 1, 1, 0), 0); IS(get(S, 1), 1); IS(op(S, 0, 1, 0), 0); IS(get(S, 0), 0); IS(get(S, 1), 0); IS(ended(c), 0);
    /* who came first goes first */
    pid_t w[3];
    for (int i = 0; i < 3; ++i) { w[i] = start(take_one, 1); waits_for(S, 0, GETNCNT, i + 1); }
    for (int i = 0; i < 3; ++i) { IS(op(S, 0, 1, 0), 0); IS(semctl(S, 0, GETPID), w[i]); IS(ended(w[i]), 0); }
    /* but nobody is held up by one who wants more than there is */
    w[0] = start(take_one, 5); waits_for(S, 0, GETNCNT, 1); w[1] = start(take_one, 1); waits_for(S, 0, GETNCNT, 2);
    IS(op(S, 0, 1, 0), 0); IS(ended(w[1]), 0); IS(set(S, 0, 5), 0); IS(get(S, 0), 0); IS(ended(w[0]), 0);
    /* SETALL lets them go on as well; one who goes on makes the next one possible */
    w[0] = start(note, 3); waits_for(S, 0, GETNCNT, 1);
    IS(semctl(S, 0, SETALL, (union semun){.array = (unsigned short[]){1, 0}}), 0); IS(ended(w[0]), 0); IS(get(S, 1), 3);
    /* removed under them */
    w[0] = start(take_one, 5); waits_for(S, 0, GETNCNT, 1); w[1] = start(wait_zero, 1); waits_for(S, 1, GETZCNT, 1);
    IS(semctl(S, 0, IPC_RMID), 0); IS(ended(w[0]), EIDRM); IS(ended(w[1]), EIDRM);
}

static int timed(int id, int of, int by, long sec, long nsec) {
    struct sembuf b = {(unsigned short)of, (short)by, 0};
    struct timespec t = {sec, nsec};
    return semtimedop(id, &b, 1, &t);
}
static void sem_time(void) {
    S = semget(IPC_PRIVATE, 1, 0600);
    long long t = now_ms();
    FAILS(timed(S, 0, -1, 0, 60000000), EAGAIN);
    t = now_ms() - t;
    if (t < 60 || t > 5000) wrong(__LINE__, "ms", t, 60, 0);
    t = now_ms(); FAILS(timed(S, 0, -1, 0, 0), EAGAIN); CHECK(now_ms() - t < 1000);
    FAILS(timed(S, 0, -1, -1, 0), EINVAL); FAILS(timed(S, 0, -1, 0, 1000000000), EINVAL);
    FAILS(semtimedop(S, &(struct sembuf){0, -1, 0}, 1, (void *)8), EFAULT);
    IS(semctl(S, 0, GETNCNT), 0);
    IS(op(S, 0, 1, 0), 0); IS(timed(S, 0, -1, 0, 0), 0); IS(get(S, 0), 0);
    const pid_t c = start(take_one, 1);
    waits_for(S, 0, GETNCNT, 1); IS(timed(S, 0, 1, LONG_MAX, 0), 0); IS(ended(c), 0);
    IS(semctl(S, 0, IPC_RMID), 0);
}

static int interrupted(long x) { (void)x; handle(SIGUSR1, SA_RESTART); const int r = op(S, 0, -1, 0); return r == 0 ? 50 : errno == EINTR && handled == 1 ? 0 : 51; }
static int goes_on(long x) { (void)x; handle(SIGUSR2, 0); signal(SIGUSR1, SIG_IGN); return op(S, 0, -1, 0) == 0 && handled == 0 ? 0 : 52; }
static void sem_signals(void) {
    int st;
    S = semget(IPC_PRIVATE, 1, 0600);
    pid_t c = start(interrupted, 0);
    waits_for(S, 0, GETNCNT, 1); until_asleep(c); IS(kill(c, SIGUSR1), 0); IS(ended(c), 0); IS(semctl(S, 0, GETNCNT), 0);
    /* one that is ignored, or stops it for a while, ends nothing (on Linux a stop does, against
     * POSIX) */
    c = start(goes_on, 0);
    waits_for(S, 0, GETNCNT, 1); until_asleep(c); IS(kill(c, SIGUSR1), 0); IS(kill(c, SIGWINCH), 0);
    IS(kill(c, SIGSTOP), 0); IS(waitpid(c, &st, WUNTRACED), c); CHECK(WIFSTOPPED(st)); IS(semctl(S, 0, GETNCNT), 1);
    IS(op(S, 0, 1, 0), 0); IS(get(S, 0), 0); /* (it is given to the one that is stopped) */
    IS(waitpid(c, &st, WNOHANG), 0); IS(kill(c, SIGCONT), 0); IS(ended(c), 0);
    c = start(take_one, 1); waits_for(S, 0, GETNCNT, 1); IS(kill(c, SIGKILL), 0); IS(ended(c), -SIGKILL); IS(semctl(S, 0, GETNCNT), 0);
    IS(op(S, 0, 1, 0), 0); IS(get(S, 0), 1);
    IS(semctl(S, 0, IPC_RMID), 0);
}

static int undone(long how) {
    IS(op(S, 0, -2, SEM_UNDO), 0); IS(op(S, 1, 3, SEM_UNDO), 0); IS(op(S, 0, 1, 0), 0);
    if (how == 1) kill(getpid(), SIGKILL);
    if (how == 2) { execl(self, self, "undo", (char *)0); return 97; }
    return 0;
}
static void *thread_op(void *x) { (void)x; op(S, 0, -1, SEM_UNDO); return 0; }
static int threads(long x) {
    pthread_t t;
    (void)x;
    IS(pthread_create(&t, 0, thread_op, 0), 0); IS(pthread_join(t, 0), 0);
    usleep(30000); IS(get(S, 0), 4); /* it belongs to the process */
    if (fork() == 0) _exit(0);       /* and not to a child */
    wait(0); IS(get(S, 0), 4);
    return 0;
}
static int two_ways(long x) {
    (void)x;
    IS(op(S, 0, -3, SEM_UNDO), 0); IS(set(S, 0, 10), 0); /* what was to be undone is forgotten */
    IS(op(S, 1, 5, SEM_UNDO), 0); IS(op(S, 1, -4, 0), 0); /* below zero it does not go */
    return 0;
}
static int unshared(long x) {
    (void)x;
    IS(op(S, 0, -1, SEM_UNDO), 0); IS(get(S, 0), 4); IS(unshare(CLONE_SYSVSEM), 0); IS(get(S, 0), 5);
    return 0;
}
static int holds(long pipe_end) { IS(op(S, 0, -5, SEM_UNDO), 0); char b; return read((int)pipe_end, &b, 1) == 0 ? 0 : 1; }
static int too_much(long x) {
    (void)x;
    IS(set(S, 1, 0), 0); IS(op(S, 1, 20000, SEM_UNDO), 0); IS(op(S, 1, -20000, 0), 0); FAILS(op(S, 1, 20000, SEM_UNDO), ERANGE); IS(get(S, 1), 0);
    return 0;
}
static void sem_undo(void) {
    int p[2];
    S = semget(IPC_PRIVATE, 2, 0600);
    for (int how = 0; how < 3; ++how) {
        IS(set(S, 0, 5), 0); IS(set(S, 1, 0), 0);
        const pid_t c = start(undone, how);
        IS(ended(c), how == 0 ? 0 : how == 1 ? -SIGKILL : 20); /* (20: exec() kept it) */
        IS(get(S, 0), 6); IS(get(S, 1), 0); IS(semctl(S, 1, GETPID), c);
    }
    IS(set(S, 0, 5), 0); IS(run(threads, 0), 0); IS(get(S, 0), 5);
    IS(run(two_ways, 0), 0); IS(get(S, 0), 10); IS(get(S, 1), 0);
    IS(set(S, 0, 5), 0); IS(run(unshared, 0), 0); IS(get(S, 0), 5);
    IS(run(too_much, 0), 0);
    /* who waits goes on when the other one ends */
    IS(pipe(p), 0);
    fflush(stdout);
    pid_t c = fork();
    if (c == 0) { close(p[1]); _exit(holds(p[0])); }
    while (get(S, 0) != 0) sched_yield();
    const pid_t w = start(take_one, 5);
    /* (it has the end of the pipe as well) */
    waits_for(S, 0, GETNCNT, 1); IS(kill(c, SIGKILL), 0); IS(ended(w), 0); IS(ended(c), -SIGKILL); IS(get(S, 0), 0);
    close(p[0]); close(p[1]);
    IS(semctl(S, 0, IPC_RMID), 0);
}

static int others_sem(long id) {
    struct semid_ds d;
    unsigned short v[2];
    user();
    FAILS(op(id, 0, 0, IPC_NOWAIT), EACCES); FAILS(op(id, 0, 1, 0), EACCES); FAILS(get(id, 0), EACCES); FAILS(set(id, 0, 1), EACCES);
    FAILS(semctl(id, 0, GETALL, (union semun){.array = v}), EACCES); FAILS(semctl(id, 0, IPC_STAT, (union semun){.buf = &d}), EACCES);
    IS(semctl(id & 0x7fff, 0, SEM_STAT_ANY, (union semun){.buf = &d}), id); IS(d.sem_nsems, 2);
    FAILS(semctl(id, 0, IPC_RMID), EPERM); FAILS(semctl(id, 0, IPC_SET, (union semun){.buf = &d}), EPERM);
    return 0;
}
static int others_sem_read(long id) {
    user();
    IS(op(id, 0, 0, 0), 0); IS(get(id, 1), 3); FAILS(op(id, 0, 1, 0), EACCES); FAILS(set(id, 0, 1), EACCES);
    return 0;
}
static void sem_rights(void) {
    const int id = semget(IPC_PRIVATE, 2, 0600);
    IS(set(id, 1, 3), 0); IS(run(others_sem, id), 0);
    struct semid_ds d = sem(id);
    d.sem_perm.mode = 0604; IS(semctl(id, 0, IPC_SET, (union semun){.buf = &d}), 0); IS(sem(id).sem_perm.mode, 0604); IS(run(others_sem_read, id), 0);
    IS(semctl(id, 0, IPC_RMID), 0);
}

/* ---- messages ---- */
struct msg { long type; char text[8200]; };
static int Q;
static int send(long type, const char *text, int flags) {
    struct msg m = {type, {0}};
    strcpy(m.text, text);
    return msgsnd(Q, &m, strlen(text), flags);
}
/* The text that comes, "E<errno>" if none does. */
static char *take(size_t room, long type, int flags) {
    static struct msg m;
    static char no[16];
    memset(&m, 0, sizeof m);
    const ssize_t n = msgrcv(Q, &m, room, type, flags);
    if (n < 0) { snprintf(no, sizeof no, "E%d", errno); return no; }
    if ((size_t)n != strlen(m.text)) return "length";
    return m.text;
}
#define GETS(room, type, flags, want) do { char *t_ = take(room, type, flags); if (strcmp(t_, want) != 0) { printf("    WRONG line %d: got \"%.20s\" want \"%.20s\"\n", __LINE__, t_, want); ++bad; } } while (0)
static char no_msg[8], too_big[8], refused[8];
static struct msqid_ds msq(int id) {
    struct msqid_ds d;
    memset(&d, 0xee, sizeof d);
    if (msgctl(id, IPC_STAT, &d) != 0) memset(&d, 0xdd, sizeof d);
    return d;
}

static void msg_kinds(void) {
    const key_t key = 0x4d030001;
    const time_t t = time(0);
    static struct msg m;
    FAILS(msgget(key, 0600), ENOENT);
    Q = msgget(key, IPC_CREAT | 0620);
    CHECK(Q >= 0); IS(msgget(key, 0600), Q); FAILS(msgget(key, IPC_CREAT | IPC_EXCL | 0600), EEXIST);
    struct msqid_ds d = msq(Q);
    IS(d.msg_qnum, 0); IS(d.msg_cbytes, 0); IS(d.msg_qbytes, 16384); IS(d.msg_perm.mode, 0620); IS(d.msg_lspid, 0); IS(d.msg_lrpid, 0); IS(d.msg_stime, 0); IS(d.msg_rtime, 0); CHECK(d.msg_ctime >= t);
    GETS(100, 0, IPC_NOWAIT, no_msg);
    IS(send(3, "three", 0), 0); IS(send(1, "one", 0), 0); IS(send(2, "two", 0), 0); IS(send(1, "uno", 0), 0); IS(send(5, "five", 0), 0);
    d = msq(Q); IS(d.msg_qnum, 5); IS(d.msg_cbytes, 18); IS(d.msg_lspid, getpid()); IS(d.msg_lrpid, 0); CHECK(d.msg_stime >= t);
    GETS(100, 2, 0, "two"); GETS(100, 4, IPC_NOWAIT, no_msg); GETS(100, -4, 0, "one"); GETS(100, 3, MSG_EXCEPT, "uno"); GETS(100, 0, 0, "three");
    d = msq(Q); IS(d.msg_qnum, 1); IS(d.msg_cbytes, 4); IS(d.msg_lrpid, getpid()); CHECK(d.msg_rtime >= t);
    GETS(100, -4, IPC_NOWAIT, no_msg);
    GETS(3, 0, 0, too_big); IS(msq(Q).msg_qnum, 1); GETS(3, 5, MSG_NOERROR, "fiv"); IS(msq(Q).msg_qnum, 0); IS(msq(Q).msg_cbytes, 0);
    IS(send(9, "", 0), 0); m.type = 0; IS(msgrcv(Q, &m, 0, LONG_MIN, 0), 0); IS(m.type, 9);
    FAILS(send(0, "x", 0), EINVAL); FAILS(send(-1, "x", 0), EINVAL); m.type = 1; FAILS(msgsnd(Q, &m, 8193, 0), EINVAL); FAILS(msgsnd(Q, &m, -1, 0), EINVAL); FAILS(msgrcv(Q, &m, -1, 0, 0), EINVAL);
    memset(m.text, 'b', 8192); IS(msgsnd(Q, &m, 8192, 0), 0); memset(m.text, 0, sizeof m.text); IS(msgrcv(Q, &m, 8200, 1, 0), 8192); CHECK(m.text[0] == 'b' && m.text[8191] == 'b' && m.text[8192] == 0);
    FAILS(msgsnd(Q, (void *)8, 1, 0), EFAULT); IS(send(1, "lost", 0), 0); FAILS(msgrcv(Q, (void *)8, 100, 0, 0), EFAULT); IS(msq(Q).msg_qnum, 0);
    FAILS(msgsnd(-1, &m, 1, 0), EINVAL); FAILS(msgsnd(Q + 1, &m, 1, 0), EINVAL); FAILS(msgctl(Q, 99, 0), EINVAL);
    IS(msgctl(Q, IPC_RMID, 0), 0); GETS(1, 0, 0, "E22");
}

static int sends(long n) { char t[8193]; memset(t, 'a' + (int)n % 26, sizeof t - 1); t[n] = 0; struct msg m = {n, {0}}; strcpy(m.text, t); return msgsnd(Q, &m, n, 0) == 0 ? 0 : errno; }
static int receives(long type) { struct msg m; const ssize_t n = msgrcv(Q, &m, 10, type, 0); return n < 0 ? errno : (int)m.type + 100; }
static void msg_waiting(void) {
    struct msqid_ds d;
    Q = msgget(IPC_PRIVATE, 0600);
    /* full: 16384 bytes */
    IS(run(sends, 8192), 0); IS(run(sends, 8000), 0);
    FAILS(msgsnd(Q, &(struct msg){1, "x"}, 193, IPC_NOWAIT), EAGAIN);
    const pid_t a = start(sends, 500); until_asleep(a); IS(msq(Q).msg_qnum, 2);
    const pid_t b = start(sends, 192); IS(ended(b), 0); IS(msq(Q).msg_cbytes, 16384); /* a smaller one fits */
    const pid_t c = start(sends, 300); until_asleep(c);
    struct msg m;
    IS(msgrcv(Q, &m, 8192, 192, 0), 192); until_asleep(a); until_asleep(c); IS(msq(Q).msg_qnum, 2); /* 192 are free: too little for either */
    IS(msgrcv(Q, &m, 8192, 8000, 0), 8000); IS(ended(a), 0); IS(ended(c), 0);
    d = msq(Q); IS(d.msg_qnum, 3); IS(d.msg_cbytes, 8992);
    IS(run(sends, 7392), 0); const pid_t e = start(sends, 1); until_asleep(e); IS(msgctl(Q, IPC_RMID, 0), 0); IS(ended(e), EIDRM);
    /* whoever waits first for such a one gets it, and it never is in the queue */
    Q = msgget(IPC_PRIVATE, 0600);
    pid_t w[3] = {start(receives, 2), 0, 0}; until_asleep(w[0]); w[1] = start(receives, 0); until_asleep(w[1]); w[2] = start(receives, -3); until_asleep(w[2]);
    IS(send(3, "x", 0), 0); d = msq(Q); IS(d.msg_qnum, 0); IS(d.msg_lrpid, w[1]); IS(ended(w[1]), 103);
    IS(send(3, "x", 0), 0); IS(msq(Q).msg_lrpid, w[2]); IS(ended(w[2]), 103);
    IS(send(3, "x", 0), 0); IS(msq(Q).msg_qnum, 1); IS(send(2, "x", 0), 0); IS(ended(w[0]), 102); IS(msq(Q).msg_qnum, 1); GETS(9, 0, 0, "x");
    /* one that has no room for it is told so, and the next one asked */
    w[0] = start(receives, 0); until_asleep(w[0]); w[1] = start(receives, 7); until_asleep(w[1]);
    IS(send(5, "more than ten", 0), 0); IS(ended(w[0]), E2BIG); IS(msq(Q).msg_qnum, 1); GETS(100, 5, 0, "more than ten");
    IS(msgctl(Q, IPC_RMID, 0), 0); IS(ended(w[1]), EIDRM);
}

static int rcv_interrupted(long x) { (void)x; handle(SIGUSR1, SA_RESTART); struct msg m; const ssize_t n = msgrcv(Q, &m, 10, 0, 0); return n >= 0 ? 50 : errno == EINTR && handled == 1 ? 0 : 51; }
static int snd_interrupted(long x) { (void)x; handle(SIGUSR1, SA_RESTART); struct msg m = {1, "x"}; return msgsnd(Q, &m, 8192, 0) == 0 ? 50 : errno == EINTR && handled == 1 ? 0 : 51; }
static int rcv_ignores(long x) { (void)x; signal(SIGUSR1, SIG_IGN); struct msg m; return msgrcv(Q, &m, 10, 0, 0) == 1 ? 0 : 52; }
static int as_user_waits(long x) { (void)x; user(); prctl(PR_SET_DUMPABLE, 1); struct msg m; return msgrcv(Q, &m, 10, 9, 0) < 0 ? errno : 0; }
static int as_user_sets(long x) {
    (void)x;
    user();
    struct msqid_ds d;
    const int q = msgget(IPC_PRIVATE, 0600);
    IS(msgctl(q, IPC_STAT, &d), 0); d.msg_qbytes = 16385; FAILS(msgctl(q, IPC_SET, &d), EPERM); d.msg_qbytes = 100; IS(msgctl(q, IPC_SET, &d), 0); IS(msq(q).msg_qbytes, 100);
    FAILS(msgsnd(q, &(struct msg){1, "x"}, 101, IPC_NOWAIT), EAGAIN); IS(msgctl(q, IPC_RMID, 0), 0);
    FAILS(msgsnd(Q, &(struct msg){1, "x"}, 1, 0), EACCES); FAILS(msgctl(Q, IPC_STAT, &d), EACCES); FAILS(msgctl(Q, IPC_RMID, 0), EPERM);
    return 0;
}
static void msg_changes(void) {
    int st;
    struct msqid_ds d;
    Q = msgget(IPC_PRIVATE, 0600);
    pid_t c = start(rcv_interrupted, 0); until_asleep(c); IS(kill(c, SIGUSR1), 0); IS(ended(c), 0);
    c = start(rcv_ignores, 0); until_asleep(c); IS(kill(c, SIGUSR1), 0); IS(kill(c, SIGSTOP), 0); IS(waitpid(c, &st, WUNTRACED), c); IS(kill(c, SIGCONT), 0); IS(send(1, "x", 0), 0); IS(ended(c), 0);
    IS(run(sends, 8192), 0); IS(run(sends, 8191), 0);
    c = start(snd_interrupted, 0); until_asleep(c); IS(kill(c, SIGUSR1), 0); IS(ended(c), 0); IS(msq(Q).msg_qnum, 2);
    /* more room: whoever waited gets rid of it; more than 16384 is root's to say */
    c = start(sends, 100); until_asleep(c); d = msq(Q); d.msg_qbytes = 20000; IS(msgctl(Q, IPC_SET, &d), 0); IS(ended(c), 0); IS(msq(Q).msg_qnum, 3); IS(msq(Q).msg_qbytes, 20000);
    IS(run(as_user_sets, 0), 0);
    /* and who waits may no longer be allowed to */
    d.msg_perm.mode = 0604; IS(msgctl(Q, IPC_SET, &d), 0); c = start(as_user_waits, 0); until_asleep(c); d.msg_perm.mode = 0600; IS(msgctl(Q, IPC_SET, &d), 0); IS(ended(c), EACCES);
    IS(msgctl(Q, IPC_RMID, 0), 0);
}

/* ---- all three ---- */
/* How many of all kinds there are in the whole machine (/proc/index_resources). */
static long objects(void) {
    char l[200];
    long n = -1;
    FILE *f = fopen("/proc/index_resources", "r");
    while (f != NULL && fgets(l, sizeof l, f) != NULL) if (sscanf(l, "sysv_objects: %ld", &n) == 1) break;
    if (f != NULL) fclose(f);
    return n;
}
static int in_another(long round) {
    const key_t key = 0x4d040001;
    if (unshare(CLONE_NEWIPC) != 0) return 60;
    FAILS(shmget(key, 1, 0600), ENOENT); FAILS(semget(key, 1, 0600), ENOENT); FAILS(msgget(key, 0600), ENOENT);
    FAILS(op(S, 0, 1, 0), EINVAL); FAILS(msgctl(Q, IPC_RMID, 0), EINVAL);
    /* many of each: they go with the namespace, round after round */
    for (int i = 0; i < 300; ++i) {
        const int set = semget(IPC_PRIVATE, 1, 0600), queue = msgget(IPC_PRIVATE, 0600), piece = shmget(IPC_PRIVATE, 4096, 0600);
        if (set < 0 || queue < 0 || piece < 0) { wrong(__LINE__, "one more of each", set < 0 ? set : queue < 0 ? queue : piece, i, errno); break; }
    }
    CHECK(objects() >= 900);
    (void)round;
    return 0;
}
static int both_flags(long x) { (void)x; return syscall(SYS_clone, CLONE_NEWIPC | CLONE_SYSVSEM | SIGCHLD, 0, 0, 0, 0) == -1 && errno == EINVAL ? 0 : 1; }
static void namespaces(void) {
    const key_t key = 0x4d040001;
    const int m = shmget(key, 1, IPC_CREAT | 0600);
    S = semget(key, 1, IPC_CREAT | 0600); Q = msgget(key, IPC_CREAT | 0600);
    IS(op(S, 0, 1, 0), 0);
    const long before = objects();
    CHECK(before >= 3);
    for (int i = 0; i < 4; ++i) IS(run(in_another, i), 0);
    IS(objects(), before);
    IS(run(both_flags, 0), 0);
    IS(get(S, 0), 1); IS(shmget(key, 1, 0600), m); IS(semget(key, 1, 0600), S); IS(msgget(key, 0600), Q);
    IS(shmctl(m, IPC_RMID, 0), 0); IS(semctl(S, 0, IPC_RMID), 0); IS(msgctl(Q, IPC_RMID, 0), 0);
}

/* The line of /proc/sysvipc/<name> that begins with this key, behind the key. */
static int line_of(const char *name, key_t key, char *to) {
    char path[40], text[300];
    snprintf(path, sizeof path, "/proc/sysvipc/%s", name);
    FILE *f = fopen(path, "r");
    int n = 0, found = 0;
    while (f != NULL && fgets(text, sizeof text, f)) {
        long k = 0;
        int at = 0;
        if (n++ == 0) { CHECK(strstr(text, "key") != NULL && strstr(text, "cuid") != NULL); continue; }
        if (sscanf(text, "%ld%n", &k, &at) == 1 && k == key) { strcpy(to, text + at); found = 1; }
    }
    if (f != NULL) fclose(f);
    return found;
}
static void told(void) {
    const key_t key = 0x4d050001;
    char l[300];
    long a, b, c, d, e, f;
    unsigned mode;
    const int m = shmget(key, 5000, IPC_CREAT | 0640);
    S = semget(key, 4, IPC_CREAT | 0600); Q = msgget(key, IPC_CREAT | 0666);
    char *p = shmat(m, 0, 0); p[4096] = 1; IS(send(1, "hello", 0), 0);
    CHECK(line_of("shm", key, l) && sscanf(l, "%ld %o %ld %ld %ld %ld", &a, &mode, &b, &c, &d, &e) == 6 && a == m && mode == 0640 && b == 5000 && c == getpid() && d == getpid() && e == 1);
    CHECK(sscanf(l, "%*d %*o %*d %*d %*d %*d %*d %*d %*d %*d %*d %*d %*d %ld %ld", &a, &b) == 2 && a == 4096 && b == 0);
    CHECK(line_of("sem", key, l) && sscanf(l, "%ld %o %ld", &a, &mode, &b) == 3 && a == S && mode == 0600 && b == 4);
    CHECK(line_of("msg", key, l) && sscanf(l, "%ld %o %ld %ld %ld %ld", &a, &mode, &b, &c, &d, &f) == 6 && a == Q && mode == 0666 && b == 5 && c == 1 && d == getpid() && f == 0);
    /* through them all, as ipcs(1) did it */
    struct shminfo si; struct shm_info su; struct shmid_ds sd; struct seminfo zi; struct semid_ds zd; struct msginfo mi; struct msqid_ds md;
    int last, found = 0;
    IS(shmctl(m, IPC_INFO, (void *)&si) >= 0, 1); IS(si.shmmni, 4096); IS(si.shmmin, 1); CHECK(si.shmmax > 1ul << 40);
    last = shmctl(0, SHM_INFO, (void *)&su); CHECK(last >= 0 && su.used_ids >= 1 && su.shm_tot >= 2 && su.shm_rss >= 1);
    for (int i = 0; i <= last; ++i) found += shmctl(i, SHM_STAT, &sd) == m && sd.shm_perm.__key == key;
    IS(found, 1);
    last = semctl(0, 0, SEM_INFO, (union semun){.any = &zi}); CHECK(last >= 0 && zi.semusz >= 1 && zi.semaem >= 4 && zi.semopm == 500 && zi.semmni == 32000 && zi.semvmx == 32767);
    for (int i = found = 0; i <= last; ++i) found += semctl(i, 0, SEM_STAT, (union semun){.buf = &zd}) == S && zd.sem_nsems == 4;
    IS(found, 1);
    last = msgctl(0, MSG_INFO, (void *)&mi); CHECK(last >= 0 && mi.msgpool >= 1 && mi.msgmap >= 1 && mi.msgtql >= 5 && mi.msgmax == 8192 && mi.msgmnb == 16384);
    for (int i = found = 0; i <= last; ++i) found += msgctl(i, MSG_STAT, &md) == Q && md.msg_qnum == 1;
    IS(found, 1);
    IS(shmdt(p), 0); IS(shmctl(m, IPC_RMID, 0), 0); IS(semctl(S, 0, IPC_RMID), 0); IS(msgctl(Q, IPC_RMID, 0), 0);
    CHECK(!line_of("shm", key, l) && !line_of("sem", key, l) && !line_of("msg", key, l));
}

/* ---- many at once ---- */
static long *shared;
static int adds(long n) {
    for (long i = 0; i < n; ++i) {
        if (op(S, 0, -1, SEM_UNDO) != 0) return 1;
        const long v = shared[0];
        if (i % 16 == 0) sched_yield();
        shared[0] = v + 1;
        if (op(S, 0, 1, SEM_UNDO) != 0) return 2;
    }
    return 0;
}
static int feeds(long who) {
    struct { long type; long n; } m = {who, 0};
    for (m.n = 1; m.n <= 300; ++m.n)
        if (msgsnd(Q, &m, sizeof m.n, 0) != 0) return 1;
    return 0;
}
static int eats(long who) { /* each message once, those of one sender in their order */
    struct { long type; long n; } m;
    long had[5] = {0}, many = 0;
    while (msgrcv(Q, &m, sizeof m.n, 0, 0) == sizeof m.n) {
        if (m.type == 5) { shared[who] = many; return 0; }
        if (m.type < 1 || m.type > 4 || m.n <= had[m.type]) return 1;
        had[m.type] = m.n;
        ++many;
        __atomic_fetch_add(&shared[8], m.n, __ATOMIC_RELAXED);
    }
    return 2;
}
static void crowd(void) {
    pid_t c[6];
    const int m = shmget(IPC_PRIVATE, 4096, 0600);
    shared = shmat(m, 0, 0); IS(shmctl(m, IPC_RMID, 0), 0);
    S = semget(IPC_PRIVATE, 1, 0600); IS(set(S, 0, 1), 0);
    for (int i = 0; i < 4; ++i) c[i] = start(adds, 400);
    for (int i = 0; i < 4; ++i) IS(ended(c[i]), 0);
    IS(shared[0], 1600); IS(get(S, 0), 1); IS(semctl(S, 0, GETNCNT), 0);
    IS(semctl(S, 0, IPC_RMID), 0);
    /* a queue that is full with ten: everybody has to wait again and again */
    Q = msgget(IPC_PRIVATE, 0600);
    struct msqid_ds d = msq(Q);
    d.msg_qbytes = 80; IS(msgctl(Q, IPC_SET, &d), 0);
    for (int i = 0; i < 4; ++i) c[i] = start(feeds, i + 1);
    for (int i = 4; i < 6; ++i) c[i] = start(eats, i);
    for (int i = 0; i < 4; ++i) IS(ended(c[i]), 0);
    for (int i = 0; i < 2; ++i) { struct { long type; long n; } end = {5, 0}; IS(msgsnd(Q, &end, sizeof end.n, 0), 0); }
    for (int i = 4; i < 6; ++i) IS(ended(c[i]), 0);
    IS(shared[4] + shared[5], 1200); IS(shared[8], 4 * 300 * 301 / 2); IS(msq(Q).msg_qnum, 0);
    IS(msgctl(Q, IPC_RMID, 0), 0);
}

int main(int argc, char **argv) {
    static const struct { const char *name; void (*f)(void); } all[] = {
        {"memory: numbers and keys", shm_numbers}, {"memory: what is told, and who has it", shm_told}, {"memory: removed while it is mapped", shm_removed},
        {"memory: where it goes", shm_places}, {"memory: rights", shm_rights}, {"memory: exec", shm_exec},
        {"semaphores: values", sem_values}, {"semaphores: waiting", sem_waiting}, {"semaphores: not for longer than that", sem_time},
        {"semaphores: signals", sem_signals}, {"semaphores: undone", sem_undo}, {"semaphores: rights", sem_rights},
        {"messages: kinds", msg_kinds}, {"messages: waiting", msg_waiting}, {"messages: signals and changes", msg_changes},
        {"namespaces", namespaces}, {"/proc/sysvipc, and through them all", told}, {"many at once", crowd}};
    const int cases = sizeof all / sizeof *all;
    int red = 0;
    self = argv[0][0] == '/' ? argv[0] : "/bin/sysvipc";
    if (argc > 2 && !strcmp(argv[1], "attached")) return 10 + (int)shm(atoi(argv[2])).shm_nattch;
    if (argc > 1 && !strcmp(argv[1], "undo")) return 20;
    snprintf(no_msg, sizeof no_msg, "E%d", ENOMSG); snprintf(too_big, sizeof too_big, "E%d", E2BIG); snprintf(refused, sizeof refused, "E%d", EACCES);
    for (int i = 0; i < cases; ++i) {
        if (argc > 1 && atoi(argv[1]) != i + 1) continue;
        fflush(stdout);
        const pid_t c = fork();
        if (c == 0) { setpgid(0, 0); alarm(90); all[i].f(); fflush(stdout); _exit(bad != 0); }
        const int r = ended(c);
        printf("  %s: %s\n", all[i].name, r == 0 ? "ok" : "WRONG");
        if (r < 0) printf("    (ended by signal %d)\n", -r);
        red += r != 0;
    }
    if (red == 0) printf("SYSVIPC PASS cases=%d wrong=0\n", cases);
    else printf("SYSVIPC FAIL cases=%d wrong=%d\n", cases, red);
    return red != 0;
}
