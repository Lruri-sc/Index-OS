/* Raw arm64 ppoll / pselect6. The timeout and temporary mask are inputs
 * even on an immediately ready pipe. Keep copies inside the supplied pages.
 * See Linux fs/select.c and kernel/signal.c. Success marker: POLLARGS PASS. */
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
    TS_BLOCKED, TS_SPLIT, MASK_BLOCKED, MASK_SPLIT, MASK_SMALL, MASK_BIG,
    SIZE_FIRST, TIME_FIRST, VALUE_FIRST, MASK_NULL, EXACT, CROSS, READ_ONLY,
    PACK_BLOCKED, PACK_SPLIT, PACK_FIRST, PACK_END, PACK_CROSS,
    NFDS_FIRST, ZERO_COUNT, ARRAY_BLOCKED, ARRAY_SPLIT, ARRAY_CROSS, ARRAY_NULL,
    SET_WRITE, SET_EXCEPT, TIME_EMPTY, EMPTY, RECOVER
};
static volatile sig_atomic_t seen;
static void caught(int n) { (void)n; ++seen; }

/* Queue a blocked signal and let the temporary mask unblock it. An invalid
 * input must be rejected before the wait, leaving the signal pending. No
 * timer race, and even an old kernel that ignores the invalid set can return. */
static int pending(void) {
    struct sigaction sa = {.sa_handler=caught};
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
    CHECK(!pipe(f) && f[0] < 64);
    CHECK(write(f[1],"a",1)==1);
    size_t page=sysconf(_SC_PAGESIZE);
    char *m=mmap(NULL,3*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(m!=MAP_FAILED);
    char *cut=m+page, *stop=m+2*page;
    CHECK(!mprotect(stop,page,PROT_NONE));

    uint64_t mask=0, bit=UINT64_C(1)<<f[0], set=bit;
    struct pollfd entry={f[0],POLLIN,POLLERR};
    struct timespec zero={0}, invalid={0,1000000000L};
    struct pack arg={&mask,sizeof mask};
    void *ts=&zero, *pack=&arg, *rd=ps?(void *)&set:(void *)&entry, *wr=NULL, *ex=NULL;
    long n=ps?f[0]+1:1;
    int expect=EFAULT, queued=0, ready=1;
    switch (which) {
    case TS_BLOCKED: ts=stop; break;
    case TS_SPLIT: ts=stop-sizeof(long); break;
    case MASK_BLOCKED: arg.mask=stop; break;
    case MASK_SPLIT: arg.mask=stop-4; break;
    case MASK_SMALL: arg.length=sizeof mask-1; expect=EINVAL; break;
    case MASK_BIG: arg.length=sizeof mask+1; expect=EINVAL; break;
    case SIZE_FIRST: arg.mask=stop; arg.length=0; expect=EINVAL; break;
    case TIME_FIRST: ts=stop; arg.length=0; break;
    case VALUE_FIRST: ts=&invalid; arg.mask=stop; expect=EINVAL; break;
    case MASK_NULL: arg.mask=NULL; arg.length=1; expect=0; break;
    case EXACT: ts=stop-sizeof zero; arg.mask=stop-sizeof mask; expect=0; break;
    case CROSS: ts=cut-1; arg.mask=cut-3; expect=0; break;
    case READ_ONLY:
        ts=m; arg.mask=m+sizeof zero;
        CHECK(!mprotect(m,page,PROT_READ)); expect=0; break;
    case PACK_BLOCKED: pack=stop; break;
    case PACK_SPLIT: pack=stop-sizeof(void *); break;
    case PACK_FIRST: ts=&invalid; pack=stop-sizeof(void *); break;
    case PACK_END: case PACK_CROSS:
        pack=which==PACK_END?stop-sizeof arg:cut-1;
        memcpy(pack,&arg,sizeof arg); expect=0; break;
    case NFDS_FIRST:
        /* Timeout copy precedes validation of the descriptor count. */
        n=-1; ts=stop; break;
    case ZERO_COUNT:
        n=0; rd=stop; ready=0; expect=0; break;
    case ARRAY_BLOCKED: case ARRAY_SPLIT: case SET_WRITE: case SET_EXCEPT:
        rd=which==ARRAY_SPLIT?stop-4:stop;
        if (ps) {
            if (which==SET_WRITE) { wr=rd; rd=NULL; }
            if (which==SET_EXCEPT) { ex=rd; rd=NULL; }
            ts=NULL; queued=1;
        }
        break;
    case ARRAY_NULL: rd=NULL; break;
    case ARRAY_CROSS:
        rd=cut-3;
        if (ps) memcpy(rd,&set,sizeof set);
        else memcpy(rd,&entry,sizeof entry);
        expect=0; break;
    case TIME_EMPTY: n=0; rd=NULL; ts=stop; queued=1; break;
    case EMPTY:
        if (ps) set=0;
        else entry.fd=-1;
        expect=ready=0; break;
    case RECOVER:
        errno=0;
        if (ps) CHECK(syscall(SYS_pselect6,n,rd,NULL,NULL,stop,&arg)==-1 && errno==EFAULT);
        else CHECK(syscall(SYS_ppoll,rd,n,stop,&mask,sizeof mask)==-1 && errno==EFAULT);
        ts=NULL; expect=0; break;
    }
    if (queued) CHECK(!pending());
    errno=0;
    long result=ps?syscall(SYS_pselect6,n,rd,wr,ex,ts,pack)
                  :syscall(SYS_ppoll,rd,n,ts,arg.mask,arg.length);
    int err=errno;
    if (expect) {
        if (result!=-1 || err!=expect) {
            printf("    WRONG result=%ld err=%d expected=%d\n",result,err,expect);
            return 1;
        }
        CHECK(entry.revents==POLLERR && set==bit);
    } else {
        CHECK(result==ready);
        if (n) {
            if (ps) {
                uint64_t got;
                memcpy(&got,rd,sizeof got);
                CHECK(got==(ready?bit:0));
            } else {
                struct pollfd got;
                memcpy(&got,rd,sizeof got);
                CHECK(got.fd==entry.fd && got.events==POLLIN && got.revents==(ready?POLLIN:0));
            }
        }
    }
    if (queued) {
        sigset_t current;
        CHECK(!seen && !sigprocmask(SIG_SETMASK,NULL,&current) && sigismember(&current,SIGUSR1));
        sigdelset(&current,SIGUSR1);
        CHECK(!sigprocmask(SIG_SETMASK,&current,NULL) && seen==1);
    }
    char c;
    CHECK(read(f[0],&c,1)==1 && c=='a');
    return 0;
}

#define BOTH(t) {#t,t,3}
#define PS(t) {#t,t,2}
#define PP(t) {#t,t,1}
int main(void) {
    static const struct {const char *name; enum test which; int modes;} cases[]={
        BOTH(TS_BLOCKED), BOTH(TS_SPLIT), BOTH(MASK_BLOCKED), BOTH(MASK_SPLIT),
        BOTH(MASK_SMALL), BOTH(MASK_BIG), BOTH(SIZE_FIRST), BOTH(TIME_FIRST),
        BOTH(VALUE_FIRST), BOTH(MASK_NULL), BOTH(EXACT), BOTH(CROSS), BOTH(READ_ONLY),
        PS(PACK_BLOCKED), PS(PACK_SPLIT), PS(PACK_FIRST), PS(PACK_END), PS(PACK_CROSS),
        BOTH(NFDS_FIRST), BOTH(ZERO_COUNT), BOTH(ARRAY_BLOCKED), BOTH(ARRAY_SPLIT),
        BOTH(ARRAY_CROSS), PP(ARRAY_NULL), PS(SET_WRITE), PS(SET_EXCEPT),
        BOTH(TIME_EMPTY), BOTH(EMPTY), BOTH(RECOVER)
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
    printf("POLLARGS %s cases=%d failures=%d\n",bad?"FAIL":"PASS",total,bad);
    return !!bad;
}
