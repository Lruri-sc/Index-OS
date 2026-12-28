/* Raw ppoll/pselect6 return the unused portion of a nonzero timeout.
 * Exercise the syscall directly, before a libc wrapper can hide the change.
 * See Linux fs/select.c poll_select_finish. Success marker: POLLLEFT PASS. */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    printf("    WRONG line=%d errno=%d\n", __LINE__, errno); return 1; \
} } while (0)

struct pack { const void *mask; size_t length; };
enum test {
    READY, EXPIRE, READONLY, READONLY_EXPIRE, INTR, READONLY_INTR,
    EMPTY, NO_TIME, BAD_TIME, BAD_MASK, MASK_SIZE, BAD_COUNT, BAD_INPUT,
    BAD_OUTPUT, EDGE, CROSS, ZERO_ALIAS, SELECT_ALIAS, INVALID_FD
};

static volatile sig_atomic_t seen, in_handler_sec, in_handler_ns;
static volatile struct timespec *watched;
static void caught(int n) {
    (void)n;
    in_handler_sec=watched->tv_sec;
    in_handler_ns=watched->tv_nsec;
    ++seen;
}

/* Unblock an already pending signal only inside the wait. */
static int pending(void) {
    struct sigaction sa = {.sa_handler=caught,.sa_flags=SA_RESTART};
    sigset_t set;
    sigemptyset(&sa.sa_mask);
    sigemptyset(&set);
    sigaddset(&set,SIGUSR1);
    CHECK(!sigaction(SIGUSR1,&sa,NULL));
    CHECK(!sigprocmask(SIG_BLOCK,&set,NULL));
    CHECK(!raise(SIGUSR1) && !seen);
    return 0;
}

static int check_one(int ps, enum test which) {
    int f[2];
    CHECK(!pipe(f) && f[0]<63 && write(f[1],"a",1)==1);
    size_t page=sysconf(_SC_PAGESIZE);
    char *m=mmap(NULL,3*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(m!=MAP_FAILED);
    char *cut=m+page, *stop=m+2*page;
    CHECK(!mprotect(stop,page,PROT_NONE));

    struct pollfd entry={f[0],POLLIN,0};
    uint64_t set=UINT64_C(1)<<f[0], mask=0;
    struct pack arg={&mask,sizeof mask};
    struct timespec start,end,original={1,0},left={0};
    void *ts=m,*rd=ps?(void *)&set:(void *)&entry;
    long n=ps?f[0]+1:1;
    int ready=1,expect=0,unchanged=0;
    const int expire=which==EXPIRE || which==READONLY_EXPIRE;
    const int intr=which==INTR || which==READONLY_INTR;
    const int ro=which==READONLY || which==READONLY_INTR || which==READONLY_EXPIRE;
    switch (which) {
    case READY: case READONLY: break;
    case EXPIRE: case READONLY_EXPIRE:
        n=ready=0; rd=NULL; original=(struct timespec){0,25000000}; break;
    case INTR: case READONLY_INTR:
        n=ready=0; rd=NULL; expect=EINTR; break;
    case EMPTY:
        original.tv_sec=0; unchanged=1; break;
    case NO_TIME: ts=NULL; break;
    case BAD_TIME:
        original.tv_nsec=1000000000L; expect=EINVAL; unchanged=1; break;
    case BAD_MASK: arg.mask=stop; expect=EFAULT; unchanged=1; break;
    case MASK_SIZE: arg.length=1; expect=EINVAL; unchanged=1; break;
    case BAD_COUNT: n=-1; expect=EINVAL; break;
    case BAD_INPUT: rd=stop; expect=EFAULT; break;
    case BAD_OUTPUT:
        memcpy(cut,rd,sizeof(uint64_t)); rd=cut;
        CHECK(!mprotect(cut,page,PROT_READ)); expect=EFAULT; break;
    case EDGE: ts=stop-sizeof left; break;
    case CROSS: ts=cut-1; break;
    case ZERO_ALIAS:
        /* Closed fd 0 with no events doubles as a zero timespec. The
         * revents output must survive since a zero timeout isn't stored. */
        CHECK(f[0]!=0 && (!close(0) || errno==EBADF));
        original.tv_sec=0; rd=ts; break;
    case SELECT_ALIAS:
        /* The result set shares the first word. Remaining time goes last. */
        original.tv_sec=set; rd=ts; break;
    case INVALID_FD:
        CHECK(!close(f[0])); expect=EBADF; break;
    }
    if (ts) memcpy(ts,&original,sizeof original);
    if (ro) CHECK(!mprotect(m,page,PROT_READ));
    if (intr) { watched=ts; CHECK(!pending()); }
    CHECK(!clock_gettime(CLOCK_MONOTONIC,&start));
    errno=0;
    long result=ps?syscall(SYS_pselect6,n,rd,NULL,NULL,ts,&arg)
                  :syscall(SYS_ppoll,rd,n,ts,arg.mask,arg.length);
    int err=errno;
    CHECK(!clock_gettime(CLOCK_MONOTONIC,&end));
    if (ts) memcpy(&left,ts,sizeof left);
    printf("    rc=%ld err=%d left=%ld.%09ld seen=%d\n",
           result,err,(long)left.tv_sec,(long)left.tv_nsec,seen);
    if (expect) CHECK(result==-1 && err==expect);
    else CHECK(result==ready);
    if (which==ZERO_ALIAS) {
        struct pollfd out;
        memcpy(&out,rd,sizeof out);
        CHECK(!out.fd && !out.events && out.revents==POLLNVAL && !left.tv_nsec);
        return 0;
    }
    if (!expect && ready && which!=SELECT_ALIAS) {
        if (ps) CHECK(set==(UINT64_C(1)<<f[0]));
        else CHECK(entry.revents==POLLIN);
    }
    if (intr) {
        sigset_t current;
        CHECK(seen==1 && in_handler_sec==left.tv_sec && in_handler_ns==left.tv_nsec);
        CHECK(!sigprocmask(SIG_SETMASK,NULL,&current) && sigismember(&current,SIGUSR1));
    }
    if (!ts) return 0;
    if (ro || unchanged) CHECK(!memcmp(&left,&original,sizeof left));
    else if (expire) CHECK(left.tv_sec==0 && left.tv_nsec==0);
    else {
        CHECK(left.tv_sec>=0 && left.tv_sec<original.tv_sec);
        CHECK(left.tv_nsec>=0 && left.tv_nsec<1000000000L);
        /* The kernel's interval is inside these two clock reads. A blind
         * zero on every return is not a valid remaining duration. */
        long elapsed=(end.tv_sec-start.tv_sec)*1000000000L+end.tv_nsec-start.tv_nsec;
        if (original.tv_sec==1) CHECK(left.tv_nsec+elapsed>=1000000000L);
    }
    return 0;
}

#define BOTH(t) {#t,t,3}
#define PS(t) {#t,t,2}
#define PP(t) {#t,t,1}
int main(void) {
    static const struct {const char *name; enum test which; int modes;} cases[]={
        BOTH(READY), BOTH(EXPIRE), BOTH(READONLY), BOTH(READONLY_EXPIRE),
        BOTH(INTR), BOTH(READONLY_INTR), BOTH(EMPTY), BOTH(NO_TIME),
        BOTH(BAD_TIME), BOTH(BAD_MASK), BOTH(MASK_SIZE), BOTH(BAD_COUNT),
        BOTH(BAD_INPUT), BOTH(BAD_OUTPUT), BOTH(EDGE), BOTH(CROSS),
        PP(ZERO_ALIAS), PS(SELECT_ALIAS), PS(INVALID_FD)
    };
    setvbuf(stdout,NULL,_IONBF,0);
    int total=0,bad=0;
    for (unsigned i=0;i<sizeof cases/sizeof cases[0];++i) {
        for (int ps=0;ps<2;++ps) {
            if (!(cases[i].modes&(1<<ps))) continue;
            pid_t pid=fork();
            CHECK(pid>=0);
            if (!pid) { alarm(60); _exit(check_one(ps,cases[i].which)); }
            int st=-1;
            int ok=waitpid(pid,&st,0)==pid && WIFEXITED(st) && !WEXITSTATUS(st);
            printf("  %s %s %s status=%x\n",ps?"pselect6":"ppoll",cases[i].name,ok?"ok":"WRONG",st);
            total++; bad+=!ok;
        }
    }
    printf("POLLLEFT %s cases=%d failures=%d\n",bad?"FAIL":"PASS",total,bad);
    return !!bad;
}
