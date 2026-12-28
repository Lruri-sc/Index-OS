/* Processes and threads: as many as Linux lets there be, by which numbers, and who knows whom by which.
 *
 * There used to be 64 tasks in the whole machine, found by looking through all of them. Now there are as many as the memory is
 * good for (/proc/sys/kernel/threads-max, 7676 with 1 GiB). Here: thousands of children and of threads at a time, and what a call
 * costs among them; the limits of the machine, of a user and of a cgroup; numbers that begin again after the last, and what keeps one
 * taken; the numbers inside a pid namespace, and inside one in one in one: what fork(), wait(), kill(), getpgid(), a terminal, a file
 * lock, a semaphore and a signal say there; what belongs to the process and not to its threads; what is done about one that is ended
 * in the middle of a call, awake or asleep; and that all of it is given back.
 * Linux 6.12: kernel/fork.c, kernel/pid.c, kernel/pid_namespace.c, kernel/exit.c, kernel/sys.c, kernel/ucount.c.
 * Every group runs in a process of its own.   thousands [group]
 * Success marker: THOUSANDS PASS. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <limits.h>
#include <linux/futex.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define PG 4096L
#define MOST "/proc/sys/kernel/threads-max"
#define LAST "/proc/sys/kernel/pid_max"
#define KEEP 8192

static struct {
    atomic_int cases, wrong, told, go, there, heard, bad;
    int number[KEEP];
    char first[200];
} *S;
static void result(int is, int line, const char *form, ...) {
    atomic_fetch_add(&S->cases, 1);
    if (is) return;
    atomic_fetch_add(&S->wrong, 1);
    if (atomic_fetch_add(&S->told, 1) >= 8) return; /* (of one group) */
    char what[400];
    va_list l;
    va_start(l, form);
    vsnprintf(what, sizeof what, form, l);
    va_end(l);
    printf("    wrong (line %d): %s\n", line, what);
    fflush(stdout);
}
#define OK(is, ...) result(!!(is), __LINE__, __VA_ARGS__)
/* A call that has to fail, and how; one that has to answer this. */
#define NO(call, error) do { errno = 0; const long r_ = (long)(call); const int e_ = errno; result(r_ == -1 && e_ == (error), __LINE__, "%s: %ld (%s), not %s", #call, r_, strerror(e_), #error); } while (0)
#define IS(call, value) do { errno = 0; const long r_ = (long)(call); const int e_ = errno; const long v_ = (long)(value); result(r_ == v_, __LINE__, "%s: %ld (%s), not %ld", #call, r_, strerror(e_), v_); } while (0)
/* What the rest of the group needs. */
#define NEED(is) do { const int i_ = !!(is); const int e_ = errno; result(i_, __LINE__, "%s: %s", #is, strerror(e_)); if (!i_) return; } while (0)
static void bad(const char *form, ...) { /* (in a thread or a child: told once) */
    va_list l;
    va_start(l, form);
    if (atomic_fetch_add(&S->bad, 1) == 0) vsnprintf(S->first, sizeof S->first, form, l);
    va_end(l);
}
static long us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000 + t.tv_nsec / 1000; }
static void nap(long n) { struct timespec t = {n / 1000000, n % 1000000 * 1000}; nanosleep(&t, 0); }
/* Within so many seconds it has to be so. */
#define SOON(is) do { const long end_ = us() + 20000000; int i_; while (!(i_ = !!(is)) && us() < end_) nap(1000); result(i_, __LINE__, "%s: not even after 20 s", #is); } while (0)
static int until(atomic_int *what, int n) {
    for (const long end = us() + 60000000; atomic_load(what) < n && us() < end;) nap(1000);
    return atomic_load(what) >= n;
}
static void begin(void) { atomic_store(&S->go, 0); atomic_store(&S->there, 0); atomic_store(&S->heard, 0); atomic_store(&S->bad, 0); S->first[0] = 0; }
static pid_t child(void) { fflush(stdout); const pid_t p = fork(); if (p == 0) alarm(100); return p; }
/* The kernel's own fork(), with something more. */
/* The C library knows nothing of a bare clone(): in the child it takes the thread for the one that has made it. If a thread that the child
 * creates gets just that number (in a pid namespace of its own they are all small), it takes the lock of the list of threads for its own,
 * does not wait until it is in that list, and dies when it wants to leave it. So the child says who it is. */
static int g_who_at; /* where the C library keeps the number of a thread: so many ints into what pthread_self() gives */
static void knows_who(void) {
    const int *const self = (const int *)pthread_self(), me = (int)syscall(SYS_gettid);
    for (int i = 1; i < 64 && !g_who_at; i++) if (self[i] == me) g_who_at = i;
}
static pid_t child_with(unsigned long flags) {
    fflush(stdout);
    const pid_t p = (pid_t)syscall(SYS_clone, flags | SIGCHLD, 0, 0, 0, 0);
    if (p == 0) {
        alarm(100);
        if (g_who_at) ((int *)pthread_self())[g_who_at] = (int)syscall(SYS_gettid);
    }
    return p;
}
/* fork() or clone() that is to be refused: -1 and errno; whoever is there all the same goes at once. */
static int refused(unsigned long flags) {
    const pid_t p = child_with(flags);
    if (p == 0) _exit(0);
    const int e = errno;
    if (p > 0) waitpid(p, 0, 0);
    errno = e;
    return p;
}
/* The same for a thread: the C library makes EAGAIN of every error. */
static char g_stack[4096] __attribute__((aligned(16)));
static int no_thread(void) { return (int)syscall(SYS_clone, CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM, g_stack + sizeof g_stack, 0, 0, 0); }
static int ended(pid_t p) { int status = -1; return waitpid(p, &status, 0) == p ? status : -1; }
static void end(pid_t p) { kill(p, SIGKILL); ended(p); }

static uint64_t g_dice;
static void seed(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    g_dice = ((uint64_t)t.tv_nsec << 20 ^ (uint64_t)t.tv_sec ^ (uint64_t)syscall(SYS_gettid) * 0x9e3779b97f4a7c15ull) | 1;
}
static int dice(int n) {
    g_dice ^= g_dice << 13;
    g_dice ^= g_dice >> 7;
    g_dice ^= g_dice << 17;
    return (int)((g_dice >> 20) % (unsigned)n);
}
static long number_at(const char *path) {
    char b[64];
    const int f = open(path, O_RDONLY | O_CLOEXEC);
    const long n = f >= 0 ? read(f, b, sizeof b - 1) : -1;
    if (f >= 0) close(f);
    b[n > 0 ? n : 0] = 0;
    return n > 0 ? atol(b) : -1;
}
static int put(const char *path, const char *form, ...) {
    char b[200];
    va_list l;
    va_start(l, form);
    const int n = vsnprintf(b, sizeof b, form, l);
    va_end(l);
    const int f = open(path, O_WRONLY | O_CLOEXEC);
    if (f < 0) return -1;
    const long r = write(f, b, (size_t)n);
    const int e = errno;
    close(f);
    errno = e;
    return r == n ? 0 : -1;
}
/* What stands behind `name` in a file of /proc, up to the end of the line. */
static const char *said(const char *path, const char *name) {
    static char b[16384];
    const int f = open(path, O_RDONLY | O_CLOEXEC);
    long n = 0, r;
    while (f >= 0 && n < (long)sizeof b - 1 && (r = read(f, b + n, sizeof b - 1 - (size_t)n)) > 0) n += r;
    if (f >= 0) close(f);
    b[n] = 0;
    char *const p = strstr(b, name);
    if (!p) return "";
    p[strcspn(p, "\n")] = 0;
    return p + strlen(name) + strspn(p + strlen(name), " \t");
}
static const char *status_of(pid_t p, const char *name) { char path[64]; snprintf(path, sizeof path, "/proc/%d/status", p); return said(path, name); }
/* All tasks there are, zombies and threads too: the second number of 1/57 in /proc/loadavg. */
static int tasks(void) { const char *const p = strchr(said("/proc/loadavg", ""), '/'); return p ? atoi(p + 1) : -1; }
static int in_proc(int *are, int most) { /* the numbers in /proc */
    DIR *const d = opendir("/proc");
    int n = 0;
    for (struct dirent *e; d && (e = readdir(d)) != 0;)
        if (e->d_name[0] >= '1' && e->d_name[0] <= '9' && n < most) are[n++] = atoi(e->d_name);
    if (d) closedir(d);
    return n;
}
static int by_size(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
static int twice(int *n, int count) { /* (sorts them) */
    qsort(n, (size_t)count, sizeof *n, by_size);
    for (int i = 1; i < count; i++) if (n[i] == n[i - 1]) return n[i];
    return 0;
}
static void on_heard(int s) { (void)s; atomic_fetch_add(&S->heard, 1); }
static void hears(int sig, void (*what)(int)) { struct sigaction a = {.sa_handler = what, .sa_flags = SA_RESTART}; sigaction(sig, &a, 0); }

/* So many children that wait for the end of the pipe, and then end with (their place & 127). */
static int g_gate[2];
static int waiting(int n, pid_t *p) {
    if (pipe(g_gate) != 0) return 0;
    for (int i = 0; i < n; i++) {
        p[i] = fork();
        if (p[i] < 0) return i;
        if (p[i] > 0) continue;
        char c;
        alarm(150);
        close(g_gate[1]);
        atomic_fetch_add(&S->there, 1);
        while (read(g_gate[0], &c, 1) < 0) {}
        _exit(i & 127);
    }
    return n;
}
static void let_go(void) { close(g_gate[1]); close(g_gate[0]); }

/* ---- so many at a time ---- */
static int g_many; /* as many as there is room for, up to 5000 */
static pid_t g_pids[KEEP];
static int g_seen[KEEP * 2];
static void children(void) {
    begin();
    hears(SIGUSR1, on_heard);
    const int before = tasks(), n = g_many;
    const long from = us();
    const int made = waiting(n, g_pids);
    const int e = errno;
    OK(made == n, "%d of %d: %s", made, n, strerror(e));
    OK(until(&S->there, made), "%d of %d have begun", S->there, made);
    const long all = us();
    OK(tasks() == before + made, "%d tasks, %d before", tasks(), before);
    static int sorted[KEEP];
    memcpy(sorted, g_pids, sizeof(int) * (size_t)made);
    OK(twice(sorted, made) == 0, "number %d twice", twice(sorted, made));
    /* in /proc, each of them once */
    const int there = in_proc(g_seen, KEEP * 2), again = twice(g_seen, there);
    int missing = 0;
    for (int i = 0, k = 0; i < made; i++) {
        while (k < there && g_seen[k] < sorted[i]) k++;
        missing += k == there || g_seen[k] != sorted[i];
    }
    OK(missing == 0 && again == 0, "/proc: %d missing, %d twice", missing, again);
    int off = 0;
    for (int i = 0; i < made; i++) off += getpgid(g_pids[i]) != getpid() || getsid(g_pids[i]) != getsid(0) || kill(g_pids[i], 0) != 0;
    OK(off == 0, "%d of them are not where they should be", off);
    /* a signal for all of them */
    hears(SIGUSR1, SIG_IGN);
    IS(kill(-getpid(), SIGUSR1), 0);
    OK(until(&S->heard, made), "%d of %d have heard of it", S->heard, made);
    /* they end, all at once, and each is waited for once */
    const long told = us();
    let_go();
    static char gone[KEEP];
    int wrong = 0;
    for (int k = 0; k < made; k++) {
        int status = 0;
        const pid_t p = waitpid(-1, &status, 0);
        int i = -1;
        for (int j = k; j < k + made && i < 0; j++) if (g_pids[j % made] == p) i = j % made; /* (they come nearly in order) */
        if (i < 0 || gone[i] || status != (i & 127) << 8) wrong++;
        else gone[i] = 1;
    }
    OK(wrong == 0, "%d of them ended otherwise", wrong);
    NO(waitpid(-1, 0, 0), ECHILD);
    IS(tasks(), before);
    printf("    %d children: made in %ld ms, ended in %ld ms\n", made, (all - from) / 1000, (us() - told) / 1000);
}

static int futex(atomic_int *at, int op, int n) { return (int)syscall(SYS_futex, at, op, n, 0, 0, 0); }
static void *stands(void *a) {
    const int i = (int)(long)a;
    if (i < KEEP) S->number[i] = (int)syscall(SYS_gettid);
    atomic_fetch_add(&S->there, 1);
    while (!atomic_load(&S->go)) futex(&S->go, FUTEX_WAIT, 0);
    return a;
}
static int start(int n, pthread_t *t, void *(*what)(void *)) {
    pthread_attr_t how;
    pthread_attr_init(&how);
    pthread_attr_setstacksize(&how, 16384);
    pthread_attr_setguardsize(&how, 0);
    for (int i = 0; i < n; i++)
        if ((errno = pthread_create(&t[i], &how, what, (void *)(long)i)) != 0) return i;
    return n;
}
static void opens(void) { atomic_store(&S->go, 1); futex(&S->go, FUTEX_WAKE, INT_MAX); }
static int in_task(void) {
    DIR *const d = opendir("/proc/self/task");
    int n = 0;
    for (struct dirent *e; d && (e = readdir(d)) != 0;) n += e->d_name[0] != '.';
    if (d) closedir(d);
    return n;
}
static void *runs(void *a) { /* (one of many threads becomes another program) */
    until(&S->there, (int)(long)a);
    execl("/proc/self/exe", "thousands", "-ends", "7", (char *)0);
    _exit(1);
}
static void threads(void) {
    static pthread_t t[KEEP];
    const int n = g_many * 4 / 5, before = tasks();
    begin();
    const long from = us();
    const int made = start(n, t, stands);
    const int e = errno;
    OK(made == n, "%d of %d: %s", made, n, strerror(e));
    OK(until(&S->there, made), "%d of %d have begun", S->there, made);
    IS(atoi(said("/proc/self/status", "Threads:")), made + 1);
    IS(in_task(), made + 1);
    IS(tasks(), before + made);
    static int sorted[KEEP];
    memcpy(sorted, S->number, sizeof(int) * (size_t)made);
    OK(twice(sorted, made) == 0, "number %d twice", twice(sorted, made));
    IS(getpgid(S->number[made / 2]), getpgid(0)); /* (a thread's number is good for that) */
    const long all = us();
    opens();
    int wrong = 0;
    for (int i = 0; i < made; i++) { void *r = 0; wrong += pthread_join(t[i], &r) != 0 || r != (void *)(long)i; }
    OK(wrong == 0, "%d of them ended otherwise", wrong);
    SOON(atoi(said("/proc/self/status", "Threads:")) == 1);
    printf("    %d threads: made in %ld ms, ended in %ld ms\n", made, (all - from) / 1000, (us() - all) / 1000);
    /* a process with thousands of them is killed, ends, or becomes another program */
    const int some = n / 2;
    for (int how = 0; how < 3; how++) {
        begin();
        const pid_t p = child();
        if (p == 0) {
            if (start(some, t, stands) != some) _exit(99);
            if (how == 2) {
                pthread_t one;
                if (pthread_create(&one, 0, runs, (void *)(long)some) != 0) _exit(98);
                pause();
            }
            if (how == 1) { until(&S->there, some); _exit(5); }
            pause();
        }
        OK(until(&S->there, some), "%d of %d have begun", S->there, some);
        if (how == 0) kill(p, SIGKILL);
        IS(ended(p), how == 0 ? SIGKILL : how == 1 ? 5 << 8 : 7 << 8);
        SOON(tasks() == before);
    }
}

/* ---- what a call costs among them ---- */
static void *nothing(void *a) { return a; }
#define COSTS 8
static const char *const kCosts[COSTS] = {"fork, exit, wait", "thread, join", "kill(p, 0)", "getpgid(p)", "kill(-group, 0)", "a byte there and back", "sched_yield()", "setpgid(p)"};
static void look_at(long *ns) {
    for (int k = 0; k < COSTS; k++) ns[k] = LONG_MAX;
    const pid_t p = child();
    int there[2], back[2];
    if (pipe(there) != 0 || pipe(back) != 0) return;
    if (p == 0) for (;;) pause();
    setpgid(p, p);
    const pid_t q = child();
    if (q == 0) { char c; close(there[1]); while (read(there[0], &c, 1) == 1) if (write(back[1], &c, 1) != 1) break; _exit(0); }
    close(there[0]);
    for (int round = 0; round < 7; round++) {
        for (int k = 0; k < COSTS; k++) {
            const int times = k < 2 ? 20 : k == 5 ? 100 : 500;
            const long from = us();
            for (int i = 0; i < times; i++) {
                char c = 1;
                pthread_t t;
                switch (k) {
                case 0: { const pid_t x = fork(); if (x == 0) _exit(0); if (x < 0 || ended(x) != 0) bad("fork(): %s", strerror(errno)); break; }
                case 1: if (pthread_create(&t, 0, nothing, 0) != 0 || pthread_join(t, 0) != 0) bad("a thread: %s", strerror(errno)); break;
                case 2: if (kill(p, 0) != 0) bad("kill()"); break;
                case 3: if (getpgid(p) != p) bad("getpgid()"); break;
                case 4: if (kill(-p, 0) != 0) bad("kill(-p)"); break;
                case 5: if (write(there[1], &c, 1) != 1 || read(back[0], &c, 1) != 1) bad("the pipes"); break;
                case 6: sched_yield(); break;
                case 7: if (setpgid(p, i % 2 ? p : getpid()) != 0) bad("setpgid(): %s", strerror(errno)); break;
                }
            }
            const long n = (us() - from) * 1000 / times;
            if (n < ns[k]) ns[k] = n;
        }
    }
    close(there[1]);
    ended(q);
    close(back[0]);
    close(back[1]);
    end(p);
}
static void costs(void) {
    long few[COSTS], many[COSTS];
    begin();
    look_at(few);
    const int made = waiting(g_many, g_pids);
    OK(until(&S->there, made) && made == g_many, "%d of %d", made, g_many);
    look_at(many);
    OK(S->bad == 0, "%s", S->first);
    for (int k = 0; k < COSTS; k++) {
        printf("    %-24s %8ld ns, among %d more %8ld ns\n", kCosts[k], few[k], made, many[k]);
        OK(many[k] <= few[k] * 5 / 2 + 2000, "%s costs %ld ns, and %ld ns with %d more there", kCosts[k], few[k], many[k], made);
    }
    let_go();
    while (waitpid(-1, 0, 0) > 0) {}
}

/* ---- the limits ---- */
/* Makes children until there is an error: how many, and which. */
static int as_many_as_go(int most, int *error) {
    const int n = waiting(most, g_pids);
    *error = n < most ? errno : 0;
    return n;
}
static void as(uid_t uid) { if (setgid(uid) != 0 || setuid(uid) != 0) _exit(90); }
static void limits(void) {
    const long most = number_at(MOST);
    int e = 0;
    begin();
    OK(most >= 20 && most < 1 << 30, "threads-max %ld", most);
    struct rlimit l = {0, 0};
    IS(getrlimit(RLIMIT_NPROC, &l), 0);
    OK(l.rlim_cur == (rlim_t)most / 2 && l.rlim_max == (rlim_t)most / 2, "RLIMIT_NPROC %ld %ld, threads-max %ld", (long)l.rlim_cur, (long)l.rlim_max, most);
    IS(getrlimit(RLIMIT_SIGPENDING, &l), 0);
    OK(l.rlim_cur == (rlim_t)most / 2, "RLIMIT_SIGPENDING %ld", (long)l.rlim_cur);
    /* of the machine */
    NO(put(MOST, "0"), EINVAL);
    NO(put(MOST, "none"), EINVAL);
    NO(put(MOST, "%ld", 0x40000000L), EINVAL);
    const int are = tasks();
    IS(put(MOST, "%d", are + 6), 0);
    IS(number_at(MOST), are + 6);
    const int n = as_many_as_go(20, &e);
    pthread_t t;
    OK(n == 6 && e == EAGAIN, "%d more, then %s", n, strerror(e));
    IS(pthread_create(&t, 0, nothing, 0), EAGAIN);
    kill(g_pids[0], SIGKILL); /* a zombie counts */
    SOON(status_of(g_pids[0], "State:")[0] == 'Z');
    NO(refused(0), EAGAIN);
    IS(ended(g_pids[0]), SIGKILL);
    IS(pthread_create(&t, 0, nothing, 0), 0);
    pthread_join(t, 0);
    let_go();
    while (waitpid(-1, 0, 0) > 0) {}
    IS(put(MOST, "%ld", most), 0);
    /* of a user: by the real id, threads and zombies count, and itself */
    pid_t p = child();
    if (p == 0) {
        as(1000);
        const struct rlimit eight = {8, 8};
        IS(setrlimit(RLIMIT_NPROC, &eight), 0);
        NO(open(MOST, O_WRONLY), EACCES);
        const int k = as_many_as_go(20, &e);
        OK(k == 7 && e == EAGAIN, "%d more, then %s", k, strerror(e));
        IS(pthread_create(&t, 0, nothing, 0), EAGAIN);
        kill(g_pids[0], SIGKILL);
        SOON(status_of(g_pids[0], "State:")[0] == 'Z');
        NO(refused(0), EAGAIN);
        IS(ended(g_pids[0]), SIGKILL);
        IS(pthread_create(&t, 0, nothing, 0), 0);
        pthread_join(t, 0);
        let_go();
        while (waitpid(-1, 0, 0) > 0) {}
        _exit(0);
    }
    IS(ended(p), 0);
    p = child(); /* it does not hold for root */
    if (p == 0) {
        const struct rlimit none = {0, 0};
        IS(setrlimit(RLIMIT_NPROC, &none), 0);
        const pid_t q = fork();
        if (q == 0) _exit(3);
        IS(q > 0 ? ended(q) : -1, 3 << 8);
        _exit(0);
    }
    IS(ended(p), 0);
    /* setuid() to somebody who has too many already, not counting itself, succeeds; the next execve() does not, as long as they
     * are too many, itself counted. fork() does not either. */
    begin();
    pid_t others[2];
    for (int i = 0; i < 2; i++) {
        others[i] = child();
        if (others[i] == 0) { as(1000); atomic_fetch_add(&S->there, 1); for (;;) pause(); }
    }
    OK(until(&S->there, 2), "nobody there");
    for (int may = 0; may < 3; may++) {
        p = child();
        if (p == 0) {
            const struct rlimit l_ = {(rlim_t)may, (rlim_t)may};
            setrlimit(RLIMIT_NPROC, &l_);
            as(1000);
            NO(refused(0), EAGAIN);
            NO(setuid(0), EPERM);
            execl("/proc/self/exe", "thousands", "-ends", "4", (char *)0);
            _exit(errno == EAGAIN ? 5 : 1);
        }
        const int status = ended(p);
        OK(status == (may < 2 ? 5 : 4) << 8, "with two there and %d allowed: %x", may, status);
    }
    p = child();
    if (p == 0) {
        const struct rlimit l_ = {1, 1};
        setrlimit(RLIMIT_NPROC, &l_);
        as(1000);
        NO(execl("/proc/self/exe", "thousands", "-ends", "4", (char *)0), EAGAIN);
        atomic_store(&S->there, 3);
        until(&S->go, 1);
        NO(execl("/proc/self/exe", "thousands", "-ends", "4", (char *)0), EAGAIN);
        atomic_store(&S->there, 4);
        until(&S->go, 2);
        execl("/proc/self/exe", "thousands", "-ends", "4", (char *)0);
        _exit(1);
    }
    for (int i = 0; i < 2; i++) {
        OK(until(&S->there, 3 + i), "it has not come so far");
        end(others[i]);
        atomic_store(&S->go, 1 + i);
    }
    IS(ended(p), 4 << 8);
}

/* ---- what is the process's and not the thread's ---- */
static void *sets_a_limit(void *a) {
    struct rlimit l = {77, 0};
    getrlimit(RLIMIT_NOFILE, &l);
    l.rlim_cur = 77;
    return setrlimit(RLIMIT_NOFILE, &l) == 0 ? a : 0;
}
static void *makes_a_session(void *a) { return setsid() == getpid() ? a : 0; }
static void *sets_a_timer(void *a) {
    const struct itimerval soon = {{0, 0}, {0, 30000}};
    return setitimer(ITIMER_REAL, &soon, 0) == 0 ? a : 0;
}
static void *has_a_child(void *a) {
    const pid_t p = fork();
    if (p == 0) { alarm(100); until(&S->go, 1); _exit(getppid() == S->number[4] ? 0 : 1); }
    S->number[5] = p;
    return a;
}
static void *of_a_thread(void *(*what)(void *)) {
    pthread_t t;
    void *r = 0;
    if (pthread_create(&t, 0, what, &g_gate) != 0 || pthread_join(t, &r) != 0) return 0;
    return r;
}
static void process(void) {
    begin();
    const pid_t p = child();
    if (p == 0) {
        struct rlimit l = {0, 0};
        OK(of_a_thread(sets_a_limit) != 0, "setrlimit() in a thread");
        IS(getrlimit(RLIMIT_NOFILE, &l), 0);
        IS(l.rlim_cur, 77);
        OK(of_a_thread(makes_a_session) != 0, "setsid() in a thread");
        IS(getsid(0), getpid());
        IS(getpgid(0), getpid());
        sigset_t alrm, was;
        sigemptyset(&alrm);
        sigaddset(&alrm, SIGALRM);
        hears(SIGALRM, on_heard);
        sigprocmask(SIG_BLOCK, &alrm, &was);
        OK(of_a_thread(sets_a_timer) != 0, "setitimer() in a thread");
        sigsuspend(&was);
        IS(S->heard, 1);
        alarm(100);
        S->number[4] = getpid();
        OK(of_a_thread(has_a_child) != 0, "fork() in a thread");
        atomic_store(&S->go, 1);
        IS(ended(S->number[5]), 0);
        _exit(0);
    }
    IS(ended(p), 0);
}

/* ---- the numbers ---- */
static pid_t one_more(void) { const pid_t p = fork(); if (p == 0) _exit(0); if (p > 0) waitpid(p, 0, 0); return p; }
static void numbers(void) {
    const long last = number_at(LAST);
    begin();
    OK(last >= 301 && last <= 4194304, "pid_max %ld", last);
    NO(put(LAST, "300"), EINVAL);
    NO(put(LAST, "4194305"), EINVAL);
    NO(put(LAST, "many"), EINVAL);
    IS(put(LAST, "4194304"), 0);
    IS(put(LAST, "%ld", last), 0);
    pid_t now = one_more();
    while (now > 0 && now < 301) now = one_more(); /* (a machine that has just been started) */
    const char *const told = strrchr(said("/proc/loadavg", ""), ' '); /* the last one that has been given */
    IS(told ? atoi(told) : -1, now);
    /* From the beginning again, and only a few of them. */
    const int first = 300, limit = first + 400, round = limit - first;
    IS(put(LAST, "%d", limit), 0);
    now = one_more();
    OK(now >= first && now < limit, "%d", now);
    /* One that has ended, whose group goes on, and one whose session does. */
    pid_t of_group = child();
    if (of_group == 0) { until(&S->go, 1); _exit(0); }
    setpgid(of_group, of_group);
    const pid_t member = child();
    if (member == 0) { for (;;) pause(); }
    IS(setpgid(member, of_group), 0);
    const pid_t of_session = child();
    if (of_session == 0) { setsid(); if (fork() != 0) _exit(0); atomic_store(&S->there, getpid()); for (;;) pause(); }
    atomic_store(&S->go, 1);
    IS(ended(of_group), 0);
    IS(ended(of_session), 0);
    OK(until(&S->there, 1), "nobody there");
    const pid_t in_session = S->there;
    IS(getsid(in_session), of_session);
    NO(kill(of_group, 0), ESRCH);
    IS(kill(-of_group, 0), 0);
    now = one_more();
    int wraps = 0, high = 0, low = INT_MAX, taken = 0, before = now, odd = 0;
    static char seen[1 << 16];
    for (int i = 0; i < 3 * round && wraps < 4; i++) {
        const pid_t p = one_more();
        if (p <= 0) { bad("no number: %s", strerror(errno)); break; }
        if (p >= limit) high++;
        if (p < low) low = p;
        if (p == of_group || p == of_session || p == member || p == in_session || p == getpid()) taken++;
        if (p <= before) wraps++;
        else if (wraps > 0 && p > before + 40) odd++; /* (the next one that is free) */
        before = p;
    }
    OK(S->bad == 0, "%s", S->first);
    OK(high == 0 && low >= first, "%d not below %d; the lowest %d", high, limit, low);
    OK(wraps >= 2 && odd <= 6, "began again %d times, left out %d", wraps, odd);
    OK(taken == 0, "a number that was taken came up %d times", taken);
    /* With them gone, their numbers are free. */
    end(member);
    kill(in_session, SIGKILL);
    SOON(kill(-of_session, 0) != 0 && kill(-of_group, 0) != 0);
    for (int i = 0; i < 2 * round; i++) { const pid_t p = one_more(); if (p > 0 && p < 1 << 16) seen[p] = 1; }
    OK(of_group >= 1 << 16 || (seen[of_group] && seen[of_session] && seen[member]), "%d %d %d are not given again: %d %d %d", of_group, of_session, member, seen[of_group], seen[of_session], seen[member]);
    /* None is left. */
    int free = 0, e = 0;
    IS(put(LAST, "340"), 0);
    for (int n = 300; n < 340; n++) free += kill(n, 0) != 0 && kill(-n, 0) != 0;
    begin();
    const int made = as_many_as_go(60, &e);
    OK(e == EAGAIN && made <= free && made >= free - 3, "%d of %d free ones, then %s", made, free, strerror(e));
    let_go();
    while (waitpid(-1, 0, 0) > 0) {}
    IS(put(LAST, "%ld", last), 0);
}

/* ---- in a pid namespace ---- */
static int g_tid_there, g_tid_back;
static void *says_who(void *a) { S->number[1] = (int)syscall(SYS_gettid); S->number[2] = getpid(); return a; }
static void first_one(pid_t outer) { /* number 1 */
    IS(getpid(), 1);
    IS(getppid(), 0);
    IS(syscall(SYS_gettid), 1);
    IS(getpgid(0), 0); /* its group and session are outside: they have no number here */
    IS(getsid(0), 0);
    IS(setsid(), 1);
    IS(getpgid(0), 1);
    IS(getsid(0), 1);
    NO(kill(outer, 0), ESRCH);
    NO(getpgid(outer), ESRCH);
    NO(setsid(), EPERM);
    sigset_t chld;
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    sigprocmask(SIG_BLOCK, &chld, 0);
    /* children: what fork(), getpid(), getppid(), SIGCHLD and wait() say */
    pid_t p = child();
    if (p == 0) _exit(getpid() == 2 && getppid() == 1 && getpgid(0) == 1 ? 9 : 1);
    IS(p, 2);
    siginfo_t si;
    memset(&si, 0, sizeof si);
    IS(sigwaitinfo(&chld, &si), SIGCHLD);
    IS(si.si_pid, 2);
    IS(si.si_status, 9);
    memset(&si, 0, sizeof si);
    IS(waitid(P_ALL, 0, &si, WEXITED | WNOWAIT), 0);
    IS(si.si_pid, 2);
    int status = 0;
    IS(waitpid(-1, &status, 0), 2);
    IS(status, 9 << 8);
    /* groups */
    p = child();
    if (p == 0) for (;;) pause();
    IS(p, 3);
    IS(setpgid(3, 3), 0);
    IS(getpgid(3), 3);
    IS(getsid(3), 1);
    IS(kill(-3, 0), 0);
    IS(getpriority(PRIO_PGRP, 3), 0);
    NO(setpgid(3, 4), EPERM);
    /* a terminal */
    const int m = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    int zero = 0, pts = -1;
    char name[32];
    OK(m >= 0 && ioctl(m, TIOCSPTLCK, &zero) == 0 && ioctl(m, TIOCGPTN, &pts) == 0, "a pty: %s", strerror(errno));
    snprintf(name, sizeof name, "/dev/pts/%d", pts);
    const int s = open(name, O_RDWR | O_CLOEXEC);
    IS(tcgetpgrp(s), 1);
    IS(tcgetsid(s), 1);
    NO(tcsetpgrp(s, outer), ESRCH);
    IS(tcsetpgrp(s, 3), 0);
    IS(tcgetpgrp(s), 3);
    IS(tcgetpgrp(m), 3);
    NO(tcsetpgrp(s, 1), ENOTTY); /* (in the background now, and nobody is there who could bring it forward) */
    /* who has a lock, who has changed a semaphore, who has made some memory, who is at the other end */
    const int f = open("/tmp/thousands.lock", O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    begin();
    const int sem = semget(IPC_PRIVATE, 1, 0600), shm = shmget(IPC_PRIVATE, PG, 0600);
    int pair[2];
    OK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "socketpair()");
    pid_t q = child();
    if (q == 0) {
        struct flock mine = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 10};
        struct sembuf up = {0, 1, 0};
        struct ucred who = {0, 0, 0};
        socklen_t len = sizeof who;
        if (fcntl(f, F_SETLK, &mine) != 0 || semop(sem, &up, 1) != 0 || shmat(shm, 0, 0) == (void *)-1) bad("%s", strerror(errno));
        if (getsockopt(pair[1], SOL_SOCKET, SO_PEERCRED, &who, &len) != 0 || who.pid != 1) bad("SO_PEERCRED says %d", who.pid);
        atomic_store(&S->there, 1);
        for (;;) pause();
    }
    IS(q, 4);
    OK(until(&S->there, 1) && S->bad == 0, "%s", S->first);
    struct flock other = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 10};
    IS(fcntl(f, F_GETLK, &other), 0);
    IS(other.l_pid, 4);
    IS(semctl(sem, 0, GETPID), 4);
    struct shmid_ds ds;
    memset(&ds, 0, sizeof ds);
    IS(shmctl(shm, IPC_STAT, &ds), 0);
    IS(ds.shm_cpid, 1);
    IS(ds.shm_lpid, 4);
    /* a thread */
    pthread_t t;
    IS(pthread_create(&t, 0, says_who, 0), 0);
    pthread_join(t, 0);
    IS(S->number[1], 5);
    IS(S->number[2], 1);
    /* what clone() writes down */
    p = (pid_t)syscall(SYS_clone, CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | SIGCHLD, 0, &g_tid_there, 0, &g_tid_back);
    if (p == 0) _exit(g_tid_back == 6 && getpid() == 6 ? 0 : 1);
    IS(p, 6);
    IS(g_tid_there, 6);
    IS(ended(6), 0);
    const char *const told = strrchr(said("/proc/loadavg", ""), ' ');
    IS(told ? atoi(told) : -1, 6);
    /* whose parent has ended comes here */
    begin();
    p = child();
    if (p == 0) {
        const pid_t x = fork();
        if (x == 0) { while (getppid() != 1 && us() > 0) nap(1000); atomic_store(&S->heard, getppid()); _exit(33); }
        S->number[3] = x;
        _exit(0);
    }
    IS(p, 7);
    IS(ended(7), 0);
    IS(S->number[3], 8);
    IS(waitpid(8, &status, 0), 8);
    IS(status, 33 << 8);
    IS(S->heard, 1);
    /* it does not die of what anybody in here sends */
    p = child();
    if (p == 0) { kill(1, SIGTERM); kill(1, SIGKILL); kill(1, SIGSEGV); kill(-1, SIGWINCH); _exit(getpid()); }
    IS(p, 9);
    IS(ended(9), 9 << 8);
    /* /proc has the numbers of whoever reads it (without another mount, unlike Linux) */
    char link[16] = "";
    IS(readlink("/proc/self", link, sizeof link - 1), 1);
    IS(atoi(link), 1);
    IS(atoi(status_of(3, "NSpid:")), 3);
    IS(atoi(status_of(3, "PPid:")), 1);
    IS(in_proc(g_seen, KEEP), 3);
    semctl(sem, 0, IPC_RMID);
    shmctl(shm, IPC_RMID, 0);
    unlink("/tmp/thousands.lock");
    atomic_store(&S->there, 100);
    for (;;) pause();
}
static void inside(void) {
    begin();
    const pid_t p = child_with(CLONE_NEWPID);
    NEED(p >= 0);
    if (p == 0) first_one(getppid() ? getppid() : S->number[0]);
    SOON(S->there == 100 || waitpid(p, 0, WNOHANG | WNOWAIT) == p);
    char want[40];
    snprintf(want, sizeof want, "%d\t1", p);
    OK(strcmp(status_of(p, "NSpid:"), want) == 0, "NSpid: %s, not %s", status_of(p, "NSpid:"), want);
    IS(getpgid(p), p); /* (it has made a session) */
    IS(atoi(status_of(p, "PPid:")), getpid());
    /* From outside: SIGTERM does nothing to it either, SIGKILL ends it and all in there. */
    const int before = tasks();
    IS(kill(p, SIGTERM), 0);
    nap(20000);
    IS(waitpid(p, 0, WNOHANG), 0);
    IS(kill(p, SIGKILL), 0);
    IS(ended(p), SIGKILL);
    SOON(tasks() == before - 3); /* it, and the two that it had left */
    /* and there is no way in any more */
    const pid_t q = child();
    if (q == 0) {
        IS(unshare(CLONE_NEWPID), 0);
        NO(unshare(CLONE_NEWPID), EINVAL);
        NO(no_thread(), EINVAL);
        NO(refused(CLONE_NEWPID), EINVAL);
        IS(getpid() > 1, 1);
        const pid_t one = child();
        if (one == 0) _exit(getpid());
        IS(ended(one), 1 << 8);
        NO(refused(0), ENOMEM);
        _exit(0);
    }
    IS(ended(q), 0);
}

/* ---- one in another ---- */
static void on_from(int s, siginfo_t *i, void *u) { (void)s; (void)u; S->number[9] = i->si_pid; atomic_fetch_add(&S->heard, 1); }
static void deep(void) {
    begin();
    int two[2];
    NEED(pipe(two) == 0);
    const pid_t a = child_with(CLONE_NEWPID);
    if (a == 0) {
        if (one_more() != 2) bad("not 2");
        const pid_t b = child_with(CLONE_NEWPID); /* 3 in here */
        if (b == 0) {
            if (one_more() != 2 || one_more() != 3) bad("not 2 and 3");
            const pid_t c = child_with(CLONE_NEWPID); /* 4 in here */
            if (c == 0) {
                struct sigaction s = {.sa_sigaction = on_from, .sa_flags = SA_SIGINFO};
                sigaction(SIGUSR1, &s, 0);
                S->number[2] = getpid();
                close(two[0]);
                atomic_fetch_add(&S->there, 1);
                for (;;) pause();
            }
            S->number[1] = c;
            for (;;) pause();
        }
        S->number[0] = b;
        for (;;) pause();
    }
    close(two[1]);
    NEED(a > 0);
    SOON(S->there == 1 && S->number[0] && S->number[1]);
    OK(S->bad == 0, "%s", S->first);
    IS(S->number[0], 3);
    IS(S->number[1], 4);
    IS(S->number[2], 1);
    /* who is who from here: the children of a */
    int n = in_proc(g_seen, KEEP), found = 0;
    pid_t last = 0;
    for (int i = 0; i < n; i++) {
        int w[4];
        if (sscanf(status_of(g_seen[i], "NSpid:"), "%d %d %d %d", &w[0], &w[1], &w[2], &w[3]) != 4) continue;
        found++;
        last = g_seen[i];
        /* (a: 1, one more, b: 3, two more there, c: 6. b: 1, two more, c: 4.) */
        OK(w[0] == last && w[1] == 6 && w[2] == 4 && w[3] == 1, "NSpid: %d %d %d %d of %d", w[0], w[1], w[2], w[3], last);
    }
    IS(found, 1);
    NEED(last > 0);
    IS(kill(last, SIGUSR1), 0);
    SOON(S->heard == 1);
    IS(S->number[9], 0); /* from somebody that cannot be seen from there */
    /* The outermost ends: all of them do. */
    IS(kill(a, SIGKILL), 0);
    IS(ended(a), SIGKILL);
    char c;
    IS(read(two[0], &c, 1), 0);
    SOON(kill(last, 0) == -1 && errno == ESRCH);
    /* 32 of them, and no more */
    begin();
    const pid_t p = child();
    if (p == 0) {
        for (int level = 0;; level++) {
            if (unshare(CLONE_NEWPID) != 0) { S->number[0] = level; S->number[1] = errno; _exit(0); }
            const pid_t q = fork();
            if (q < 0) { S->number[0] = -level; S->number[1] = errno; _exit(1); }
            if (q > 0) _exit(ended(q) >> 8);
            if (getpid() != 1) bad("level %d: %d", level, getpid());
        }
    }
    IS(ended(p), 0);
    OK(S->bad == 0, "%s", S->first);
    IS(S->number[0], 32);
    IS(S->number[1], ENOSPC);
    /* and what does not go together */
    NO(refused(CLONE_NEWPID | CLONE_THREAD | CLONE_SIGHAND | CLONE_VM), EINVAL);
    NO(refused(CLONE_THREAD), EINVAL);
    NO(refused(CLONE_SIGHAND), EINVAL);
}

/* ---- a cgroup ---- (its files are made here by whoever writes to them; pids.current is not there) */
#define CG "/sys/fs/cgroup/thousands"
static int cg(const char *name, const char *form, ...) {
    char path[80], b[80];
    snprintf(path, sizeof path, CG "/%s", name);
    va_list l;
    va_start(l, form);
    const int n = vsnprintf(b, sizeof b, form, l);
    va_end(l);
    const int f = open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    const int is = f >= 0 && write(f, b, (size_t)n) == n;
    if (f >= 0) close(f);
    return is ? 0 : -1;
}
static void cgroup(void) {
    static pthread_t t[8];
    begin();
    NEED(mkdir(CG, 0755) == 0 || errno == EEXIST);
    IS(cg("pids.max", "6"), 0);
    const pid_t p = child();
    if (p == 0) {
        if (start(3, t, stands) != 3) _exit(1);
        until(&S->there, 3);
        /* by the number of one of its threads: all of it goes there */
        IS(cg("cgroup.procs", "%d", S->number[1]), 0);
        IS(strcmp(said("/proc/self/cgroup", "0::"), "/thousands"), 0);
        char path[64];
        snprintf(path, sizeof path, "/proc/self/task/%d/cgroup", S->number[2]);
        IS(strcmp(said(path, "0::"), "/thousands"), 0);
        int e = 0;
        const int n = as_many_as_go(9, &e);
        OK(n == 2 && e == EAGAIN, "%d more, then %s", n, strerror(e));
        pthread_t one;
        IS(pthread_create(&one, 0, nothing, 0), EAGAIN);
        let_go();
        while (waitpid(-1, 0, 0) > 0) {}
        opens();
        for (int i = 0; i < 3; i++) pthread_join(t[i], 0);
        SOON(in_task() == 1);
        const int more = as_many_as_go(9, &e); /* the threads have made room */
        OK(more == 5 && e == EAGAIN, "%d more, then %s", more, strerror(e));
        let_go();
        while (waitpid(-1, 0, 0) > 0) {}
        _exit(0);
    }
    IS(ended(p), 0);
    /* A fifth of a CPU, for all in there together, and what is too much in one period is missing in the next. */
    IS(cg("pids.max", "max"), 0);
    IS(cg("cpu.max", "20000 100000"), 0);
    struct rusage before, after;
    getrusage(RUSAGE_CHILDREN, &before);
    const long from = us();
    pid_t two[2];
    for (int i = 0; i < 2; i++) {
        two[i] = child();
        if (two[i] == 0) { cg("cgroup.procs", "0"); for (volatile long n = 0;; n++) {} }
    }
    nap(2500000);
    for (int i = 0; i < 2; i++) end(two[i]);
    const long time = us() - from;
    getrusage(RUSAGE_CHILDREN, &after);
    const long used = (after.ru_utime.tv_sec - before.ru_utime.tv_sec + after.ru_stime.tv_sec - before.ru_stime.tv_sec) * 1000000L +
                      after.ru_utime.tv_usec - before.ru_utime.tv_usec + after.ru_stime.tv_usec - before.ru_stime.tv_usec;
    printf("    20 ms in 100 for two that compute: %ld ms in %ld\n", used / 1000, time / 1000);
    OK(used * 100 >= time * 14 && used * 100 <= time * 26, "%ld ms in %ld", used / 1000, time / 1000);
    IS(cg("cpu.max", "max"), 0);
    rmdir(CG);
}

/* ---- whoever is ended by another CPU in the middle of a call finishes it, and takes on nothing more ---- */
/* ---- a signal that ends the process is taken by a thread asleep in a call: whatever the kernel does at the end of a call, there is nobody left to do it for ---- */
#define SLEEPS 21
static int g_pipe[2], g_full[2], g_pair[2], g_ears[2], g_poll, g_ino, g_count, g_locked, g_sem, g_queue;
static atomic_int g_word;
static void *sleeps(void *a) {
    const int what = (int)(long)a;
    char b[4096];
    const struct timespec long_ = {90, 0};
    struct pollfd f = {g_pipe[0], POLLIN, 0};
    struct epoll_event e;
    struct sembuf down = {0, -1, 0};
    struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    fd_set in;
    sigset_t none, usr, quit;
    sigemptyset(&none);
    sigemptyset(&usr);
    sigaddset(&usr, SIGUSR2);
    sigemptyset(&quit);
    sigaddset(&quit, SIGQUIT);
    pthread_sigmask(SIG_UNBLOCK, &quit, 0);
    S->number[1] = (int)syscall(SYS_gettid);
    atomic_fetch_add(&S->there, 1);
    switch (what) {
    case 0: syscall(SYS_futex, &g_word, FUTEX_WAIT, 0, 0, 0, 0); break;
    case 1: syscall(SYS_futex, &g_word, FUTEX_WAIT, 0, &long_, 0, 0); break;
    case 2: read(g_pipe[0], b, 1); break;
    case 3: write(g_full[1], b, sizeof b); break;
    case 4: recv(g_pair[0], b, 1, 0); break;
    case 5: accept(g_ears[0], 0, 0); break;
    case 6: poll(&f, 1, 90000); break;
    case 7: FD_ZERO(&in); FD_SET(g_pipe[0], &in); select(g_pipe[0] + 1, &in, 0, 0, 0); break;
    case 8: epoll_wait(g_poll, &e, 1, -1); break;
    case 9: nanosleep(&long_, 0); break;
    case 10: sigsuspend(&none); break;
    case 11: syscall(SYS_rt_sigtimedwait, &usr, 0, &long_, 8L); break;
    case 12: { siginfo_t i; waitid(P_ALL, 0, &i, WEXITED); break; }
    case 13: semop(g_sem, &down, 1); break;
    case 14: { struct { long type; char x[8]; } m; msgrcv(g_queue, &m, 8, 0, 0); break; }
    case 15: fcntl(g_locked, F_SETLKW, &l); break;
    case 16: { const int again = open("/tmp/thousands.lock", O_RDWR); flock(again, LOCK_EX); break; }
    case 17: read(g_ino, b, sizeof b); break;
    case 18: read(g_count, b, 8); break;
    case 19: (void)open("/tmp/thousands.fifo", O_RDONLY); break;
    case 20: pause(); break;
    }
    S->number[2] = errno;
    atomic_fetch_add(&S->heard, 1); /* (no call has an end) */
    return a;
}
static void asleep(void) {
    static const char *const kHow[3] = {"another thread", "the first thread", "stopped, another thread"};
    unlink("/tmp/thousands.fifo");
    NEED(mkfifo("/tmp/thousands.fifo", 0600) == 0);
    NEED((g_locked = open("/tmp/thousands.lock", O_RDWR | O_CREAT | O_TRUNC, 0600)) >= 0 && flock(g_locked, LOCK_EX) == 0);
    struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    NEED(fcntl(g_locked, F_SETLK, &l) == 0);
    NEED(pipe(g_pipe) == 0 && pipe(g_full) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, g_pair) == 0);
    NEED((g_ears[0] = socket(AF_UNIX, SOCK_STREAM, 0)) >= 0);
    struct sockaddr_un at = {.sun_family = AF_UNIX, .sun_path = "\0thousands"};
    NEED(bind(g_ears[0], (struct sockaddr *)&at, sizeof at) == 0 && listen(g_ears[0], 1) == 0);
    fcntl(g_full[1], F_SETFL, O_NONBLOCK);
    static char b[65536];
    while (write(g_full[1], b, sizeof b) > 0) {}
    fcntl(g_full[1], F_SETFL, 0);
    struct epoll_event e = {.events = EPOLLIN};
    NEED((g_poll = epoll_create1(0)) >= 0 && epoll_ctl(g_poll, EPOLL_CTL_ADD, g_pipe[0], &e) == 0);
    NEED((g_ino = inotify_init()) >= 0 && inotify_add_watch(g_ino, "/tmp/thousands.fifo", IN_ATTRIB) >= 0);
    NEED((g_count = eventfd(0, 0)) >= 0);
    NEED((g_sem = semget(IPC_PRIVATE, 1, 0600)) >= 0 && (g_queue = msgget(IPC_PRIVATE, 0600)) >= 0);
    int well = 0;
    begin();
    for (int how = 0; how < 3; how++)
        for (int what = 0; what < SLEEPS; what++) {
            atomic_store(&S->there, 0);
            atomic_store(&S->heard, 0);
            const pid_t p = child();
            NEED(p >= 0);
            if (p == 0) {
                const struct rlimit no = {0, 0};
                setrlimit(RLIMIT_CORE, &no);
                if (what == 12 && fork() == 0) for (;;) pause(); /* (somebody to wait for) */
                sigset_t quit;
                sigemptyset(&quit);
                sigaddset(&quit, SIGQUIT);
                pthread_t t;
                if (how == 1) sleeps((void *)(long)what); /* (the first one takes it) */
                pthread_sigmask(SIG_BLOCK, &quit, 0);
                if (pthread_create(&t, 0, sleeps, (void *)(long)what) != 0) _exit(3);
                for (;;) pause();
            }
            char path[64];
            const long till = us() + 10000000;
            while (!atomic_load(&S->there) && us() < till) sched_yield();
            snprintf(path, sizeof path, "/proc/%d/task/%d/status", p, S->number[1]);
            while (*said(path, "State:") != 'S' && us() < till) sched_yield();
            if (how == 2) {
                int is = 0;
                kill(p, SIGSTOP);
                waitpid(p, &is, WUNTRACED);
                kill(p, SIGQUIT);
                kill(p, SIGCONT);
            } else {
                kill(p, SIGQUIT);
            }
            const int status = ended(p), done = atomic_load(&S->heard);
            if (status == SIGQUIT && !done) well++;
            else bad("%s, call %d: it ends with %#x, calls that came back: %d (%s)", kHow[how], what, status, done, strerror(S->number[2]));
        }
    printf("    %d of %d have ended in the middle of a call\n", well, 3 * SLEEPS);
    OK(well == 3 * SLEEPS, "%s", S->first);
    semctl(g_sem, 0, IPC_RMID);
    msgctl(g_queue, IPC_RMID, 0);
    unlink("/tmp/thousands.fifo");
    unlink("/tmp/thousands.lock");
}

#define PT(what, pid, sig) syscall(SYS_ptrace, (long)(what), (long)(pid), 0L, (long)(sig))
#define WIDE (32L << 20)
static int g_wide, g_zero;
static char *g_shared;
static void *clears(void *a) { /* one call that takes long: it writes all of that */
    for (;;) {
        atomic_fetch_add(&S->there, 1);
        if (read(g_zero, g_shared, WIDE) != WIDE) bad("read(/dev/zero): %s", strerror(errno));
    }
    return a;
}
static int late(int f) { /* the new program: nobody of the old one writes there any more */
    char *const m = mmap(0, WIDE, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0);
    if (m == MAP_FAILED) return 2;
    ((volatile char *)m)[WIDE - 1] = 1;
    nap(80000);
    return ((volatile char *)m)[WIDE - 1] == 1 ? 0 : 1;
}
static void midcall(void) {
    /* A tracer dies while it attaches, or while the one that it traces is about to stop for it. That one goes on. (It may have
     * been stopped by the SIGSTOP of the attaching: SIGCONT ends that. It used to stand still for good, or have a tracer that was not there.) */
    begin();
    const pid_t one = child();
    NEED(one >= 0);
    if (one == 0) for (;;) { atomic_fetch_add(&S->heard, 1); syscall(SYS_getppid); }
    int still = 0, rounds = 0;
    long tracer = 0;
    seed();
    for (const long end_ = us() + 6000000; rounds < 600 && us() < end_ && !still && !tracer; rounds++) {
        atomic_store(&S->go, 0);
        const pid_t t = child();
        NEED(t >= 0);
        if (t == 0) for (;;) {
            atomic_store(&S->go, 1);
            if (PT(16 /*ATTACH*/, one, 0) != 0) continue;
            waitpid(one, 0, __WALL);
            for (int k = rounds % 3 * 4; k > 0; k--) if (PT(24 /*SYSCALL*/, one, 0) == 0) waitpid(one, 0, __WALL);
            PT(17 /*DETACH*/, one, 0);
        }
        for (const long till = us() + 2000000; !atomic_load(&S->go) && us() < till;) sched_yield();
        for (const long till = us() + dice(500); us() < till;) {}
        end(t);
        tracer = atol(status_of(one, "TracerPid:"));
        kill(one, SIGCONT);
        const int was = atomic_load(&S->heard);
        for (const long till = us() + 3000000; (still = atomic_load(&S->heard) == was) && us() < till;) sched_yield();
    }
    OK(!still, "it stands still after round %d: %s", rounds, status_of(one, "State:"));
    OK(!tracer, "traced by %ld after round %d", tracer, rounds);
    OK(rounds >= 20, "only %d rounds", rounds);
    end(one);
    /* Told to stop and ended right behind that, by another CPU, on the way into a call that looks at such things again and again: it
     * must not go on looking. (It never came out of clone(), and had that CPU for good.) */
    int gone = 0, asks[2], tells[2];
    NEED(pipe(asks) == 0 && pipe(tells) == 0);
    const pid_t echo = child();
    if (echo == 0) { char c; while (read(asks[0], &c, 1) == 1 && write(tells[1], &c, 1) == 1) {} _exit(0); }
    for (int i = 0; i < 600; i++) {
        atomic_store(&S->there, 0);
        const pid_t p = child();
        NEED(p >= 0);
        if (p == 0) for (char c = 0;;) {
            atomic_store(&S->there, 1);
            if (i & 1) {
                if (write(asks[1], &c, 1) != 1 || read(tells[0], &c, 1) != 1) _exit(1);
            } else {
                const pid_t q = (pid_t)syscall(SYS_clone, SIGCHLD | CLONE_VM | CLONE_VFORK, 0, 0, 0, 0);
                if (q == 0) syscall(SYS_exit, 0);
                if (q > 0) waitpid(q, 0, 0);
            }
        }
        for (const long till = us() + 2000000; !atomic_load(&S->there) && us() < till;) sched_yield();
        for (const long till = us() + dice(200); us() < till;) {}
        kill(p, SIGSTOP);
        kill(p, SIGKILL);
        pid_t r = 0;
        int status = 0;
        for (const long till = us() + 10000000; (r = waitpid(p, &status, WNOHANG)) == 0 && us() < till;) sched_yield();
        gone += r == p && status == SIGKILL;
        if (r != p) break;
        char left; /* (what has come back for nobody) */
        fcntl(tells[0], F_SETFL, O_NONBLOCK);
        while (read(tells[0], &left, 1) == 1) {}
        fcntl(tells[0], F_SETFL, 0);
    }
    OK(gone == 600, "only %d of 600 came to their end", gone);
    end(echo);
    for (int i = 0; i < 2; i++) { close(asks[i]); close(tells[i]); }
    /* A thread of the old program is in a call when another one calls execve(): the new program begins when that is over. */
    begin();
    NEED((g_wide = (int)syscall(SYS_memfd_create, "wide", 0)) >= 0 && ftruncate(g_wide, WIDE) == 0);
    NEED((g_zero = open("/dev/zero", O_RDONLY)) >= 0);
    NEED((g_shared = mmap(0, WIDE, PROT_READ | PROT_WRITE, MAP_SHARED, g_wide, 0)) != MAP_FAILED);
    long time = us();
    IS(read(g_zero, g_shared, WIDE), WIDE);
    time = us();
    IS(read(g_zero, g_shared, WIDE), WIDE);
    time = us() - time;
    int over = 0, begun = 0;
    for (int i = 0; i < 12; i++) {
        atomic_store(&S->there, 0);
        const pid_t p = child();
        if (p == 0) {
            pthread_t t;
            char f[12];
            snprintf(f, sizeof f, "%d", g_wide);
            if (pthread_create(&t, 0, clears, 0) != 0) _exit(3);
            until(&S->there, 2);
            nap(dice((int)time / 2 + 1));
            execl("/proc/self/exe", "thousands", "-late", f, (char *)0);
            _exit(4);
        }
        const int status = ended(p);
        over += status == 0;
        begun += status == 0x100;
    }
    printf("    %d tracers ended; %d of 12 programs began too early (the call: %ld us)\n", rounds, begun, time);
    OK(over == 12, "%d of 12 as they should be, %d too early", over, begun);
    OK(S->bad == 0, "%s", S->first);
}

/* ---- all at once: whatever processes do to each other, by chance, in a pid namespace of their own; then nothing is left ---- */
static int some_signal(void) {
    static const int kThem[] = {0, SIGHUP, SIGUSR1, SIGUSR1, SIGTERM, SIGKILL, SIGCHLD, SIGCONT, SIGCONT, SIGCONT, SIGCONT, SIGSTOP, SIGTSTP, SIGWINCH, SIGALRM, 34};
    return kThem[dice(sizeof kThem / sizeof *kThem)];
}
static void on_any(int sig) { (void)sig; }
static void another_program(int depth) {
    char d[8];
    snprintf(d, sizeof d, "%d", depth);
    execl("/proc/self/exe", "thousands", "-storm", d, (char *)0);
}
static void *lives(void *a) {
    const int depth = (int)(long)a;
    nap(dice(500));
    switch (dice(6)) {
    case 0: another_program(depth + 1); break;
    case 1: _exit(dice(128));
    case 2: kill(getpid(), some_signal()); break;
    case 3: pause(); break;
    case 4: { const pid_t p = fork(); if (p == 0) _exit(0); break; } /* (nobody asks for that one) */
    }
    return a;
}
static void live(int depth) {
    pid_t last = getppid();
    pthread_t t;
    for (int n = 4 + dice(16); n > 0; n--) {
        const pid_t some = dice(3) ? last : 2 + dice((int)getpid() + 8);
        switch (dice(20)) {
        case 0: case 1: case 2: case 3: {
            if (depth >= 5) break;
            const int how = dice(8);
            const pid_t p = child_with(how == 0 ? CLONE_NEWPID : how == 1 ? CLONE_PARENT : 0);
            if (p == 0) { seed(); live(depth + 1); _exit(dice(128)); }
            if (p > 0) last = p;
            break;
        }
        case 4: waitpid(-1, 0, WNOHANG | WUNTRACED | WCONTINUED); break;
        case 5: waitpid(dice(2) ? -1 : 0, 0, dice(2) ? 0 : __WNOTHREAD); break;
        case 6: case 7: kill(dice(4) ? some : -some, some_signal()); break;
        case 8: setpgid(dice(2) ? 0 : last, dice(2) ? 0 : last); break;
        case 9: setsid(); break;
        case 10: for (int k = 1 + dice(4); k > 0; k--) (void)start(1, &t, lives); break;
        case 11: another_program(depth + 1); break;
        case 12: unshare(dice(2) ? CLONE_NEWPID : CLONE_FILES); break;
        case 13:
            if (some == 1 || syscall(SYS_ptrace, 16 /*ATTACH*/, some, 0, 0) != 0) break; /* (number 1 would stand still) */
            waitpid(some, 0, __WALL | (dice(3) ? 0 : WNOHANG));
            if (dice(3)) syscall(SYS_ptrace, dice(2) ? 7 /*CONT*/ : 17 /*DETACH*/, some, 0, dice(2) ? some_signal() : 0);
            break;
        case 14: { const pid_t p = vfork(); if (p == 0) { if (g_dice & 1) execl("/proc/self/exe", "thousands", "-ends", "0", (char *)0); _exit(0); } break; }
        case 15: { const struct itimerval soon = {{0, dice(2) * 700}, {0, 1 + dice(3000)}}; setitimer(ITIMER_REAL, &soon, 0); break; }
        case 16: { const int sig = some_signal(); if (sig && sig != SIGKILL && sig != SIGSTOP) hears(sig, dice(3) == 0 ? SIG_IGN : dice(2) ? SIG_DFL : on_any); break; }
        case 17: nap(dice(2000)); break;
        case 18: prctl(dice(2) ? PR_SET_CHILD_SUBREAPER : PR_SET_PDEATHSIG, dice(2) ? 1 : 0); break;
        case 19: setpriority(PRIO_PROCESS, 0, dice(20)); sched_yield(); break;
        }
    }
}
#define KINDS 7
static void left_there(long *n) { /* what the kernel says that it has of each */
    static const char *const kKinds[KINDS] = {"esper_live:", "numbers:", "as_refs_active:", "open_files:", "timers:", "pipes:", "accounts:"};
    for (int k = 0; k < KINDS; k++) n[k] = atol(said("/proc/index_resources", kKinds[k]));
}
static void storm(void) {
    long before[KINDS], after[KINDS];
    begin();
    left_there(before);
    const pid_t p = child_with(CLONE_NEWPID);
    NEED(p >= 0);
    if (p == 0) {
        setsid(); /* (kill(0) goes to the whole group, also to those of it that are outside) */
        const int are = tasks();
        seed();
        for (const long end_ = us() + 4000000; us() < end_; nap(dice(1500))) {
            while (waitpid(-1, 0, WNOHANG | __WALL) > 0) atomic_fetch_add(&S->heard, 1);
            if (dice(6) == 0) kill(-1, SIGCONT);
            if (dice(60) == 0) kill(-1, SIGKILL);
            if (tasks() > are + 250) continue;
            const pid_t q = fork();
            if (q == 0) { seed(); live(0); _exit(dice(128)); }
            if (q > 0) atomic_fetch_add(&S->there, 1);
        }
        for (;;) pause();
    }
    nap(4000000);
    IS(kill(p, SIGKILL), 0);
    IS(ended(p), SIGKILL);
    int k = 0;
    for (const long till = us() + 20000000; us() < till; nap(10000)) {
        left_there(after);
        for (k = 0; k < KINDS && after[k] <= before[k]; k++) {}
        if (k == KINDS) break;
    }
    OK(k == KINDS, "kind %d: %ld before, %ld after", k, before[k % KINDS], after[k % KINDS]);
    printf("    %d begun by the first one, %d waited for\n", S->there, S->heard);
    OK(S->there > 20 && S->heard > 20, "hardly anybody was there");
}

static const struct { const char *name; void (*what)(void); } kGroups[] = {
    {"children", children}, {"threads", threads}, {"costs", costs}, {"limits", limits}, {"process", process}, {"numbers", numbers}, {"inside", inside}, {"deep", deep}, {"cgroup", cgroup},
    {"asleep", asleep}, {"midcall", midcall}, {"storm", storm},
};
int main(int argc, char **argv) {
    knows_who();
    if (argc > 2 && strcmp(argv[1], "-ends") == 0) return atoi(argv[2]);
    if (argc > 2 && strcmp(argv[1], "-late") == 0) return late(atoi(argv[2]));
    if (argc > 2 && strcmp(argv[1], "-storm") == 0) {
        S = mmap(0, (sizeof *S + PG - 1) / PG * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        seed();
        live(atoi(argv[2]));
        return dice(128);
    }
    setvbuf(stdout, 0, _IOLBF, 0);
    S = mmap(0, (sizeof *S + PG - 1) / PG * PG, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    const long most = number_at(MOST), last = number_at(LAST);
    g_many = most / 3 * 2 < 5000 ? (int)(most / 3 * 2) : 5000;
    int groups = 0, wrong = 0;
    for (unsigned i = 0; i < sizeof kGroups / sizeof *kGroups; i++) {
        if (argc > 1 && strcmp(argv[1], kGroups[i].name)) continue;
        const long from = us();
        const int before = S->wrong, are = tasks();
        atomic_store(&S->told, 0);
        S->number[0] = getpid();
        fflush(stdout);
        const pid_t p = fork();
        if (p == 0) { setpgid(0, 0); alarm(200); kGroups[i].what(); fflush(stdout); _exit(0); }
        setpgid(p, p);
        const int status = ended(p);
        kill(-p, SIGKILL);
        if (number_at(MOST) != most || number_at(LAST) != last) {
            put(MOST, "%ld", most);
            put(LAST, "%ld", last);
            printf("    the limits had to be put back\n");
        }
        /* all that has been there is gone */
        for (const long till = us() + 20000000; tasks() != are && us() < till;) nap(1000);
        OK(tasks() == are, "%s: %d tasks, %d before", kGroups[i].name, tasks(), are);
        const int is = status == 0 && S->wrong == before;
        printf("  %-10s %s (%ld ms)", kGroups[i].name, is ? "ok" : "WRONG", (us() - from) / 1000);
        if (status != 0) printf(" ended with %x", (unsigned)status);
        printf("\n");
        groups++;
        wrong += !is;
    }
    printf("THOUSANDS %s cases=%d wrong=%d (groups %d wrong %d)\n", wrong ? "FAIL" : "PASS", S->cases, S->wrong, groups, wrong);
    return wrong != 0;
}
