/* System calls over large ranges of address space: munmap, mprotect, madvise,
 * msync, mremap and fork cost what is mapped in the range, not what it spans.
 * They hold the one VM lock with interrupts off, so a call that walks 256 GiB
 * page by page keeps every core waiting, and msync(p, huge) never came back.
 * Then what those calls must still do exactly: touch the pages inside the range
 * and no others, in every mapping of it, whatever order those were made in.
 * Each case runs in its own process under its own alarm.
 *   bigrange [case]      one case only
 * Success marker: BIGRANGE PASS. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(t) do { if (!(t)) { \
    printf("    WRONG line=%d errno=%d\n",__LINE__,errno); return 1; } } while (0)
#define IS(got,want) do { errno=0; long g_=(long)(got), w_=(long)(want); if (g_!=w_) { \
    printf("    WRONG line=%d got=%ld want=%ld errno=%d\n",__LINE__,g_,w_,errno); return 1; } } while (0)
#define FAILS(call,e) do { errno=0; long r_=(long)(call); if (r_!=-1 || errno!=(e)) { \
    printf("    WRONG line=%d rc=%ld errno=%d want=%d\n",__LINE__,r_,errno,(e)); return 1; } } while (0)
/* The call itself, and how long it took. */
#define QUICK(call) do { int64_t t_=now_ms(); call; t_=now_ms()-t_; if (t_>=SLOW) { \
    printf("    WRONG line=%d took %lld ms\n",__LINE__,(long long)t_); return 1; } } while (0)

enum { PG=4096, SLOW=1000 };
#define K 1024UL
#define M (K*K)
#define G (M*K)
#define SPAN (256*G)

static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC,&t);
    return t.tv_sec*1000LL+t.tv_nsec/1000000;
}
static int reap(pid_t c) {
    int st=-1;
    return c<=0 || waitpid(c,&st,0)!=c || !WIFEXITED(st) || WEXITSTATUS(st);
}
static long free_kb(void) {
    char b[2048], *p;
    int f=open("/proc/meminfo",O_RDONLY);
    if (f<0) return -1;
    long n=read(f,b,sizeof b-1);
    close(f);
    b[n>0?n:0]=0;
    p=strstr(b,"MemFree:");
    return p?atol(p+8):-1;
}
/* Can the process write (read) this page? Asked of a system call, so that the
 * answer is an error number. The write leaves the time there. */
static int can_write(void *p) { return !syscall(SYS_clock_gettime,CLOCK_MONOTONIC,p); }
static int can_read(const void *p) {
    static int fd[2]={-1,-1};
    char c;
    if (fd[0]<0 && pipe(fd)) return -1;
    return write(fd[1],p,1)==1 && read(fd[0],&c,1)==1;
}
static int mapped(void *p) { return !msync(p,PG,MS_ASYNC); }
static unsigned char *room(size_t n,int prot) {
    void *p=mmap(NULL,n,prot,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0);
    return p==MAP_FAILED?NULL:p;
}
static unsigned char *put(void *at,size_t n) {
    void *p=mmap(at,n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE|MAP_FIXED,-1,0);
    return p==MAP_FAILED?NULL:p;
}
static int file_of(const char *path,int pages,char with) {
    char b[PG];
    int f=open(path,O_CREAT|O_TRUNC|O_RDWR,0644);
    memset(b,with,sizeof b);
    for (int i=0;f>=0 && i<pages;i++) if (write(f,b,PG)!=PG) return -1;
    unlink(path);
    return f;
}
static int byte_at(int f,long at) { unsigned char c; return pread(f,&c,1,at)==1?c:-1; }

/* ---- a long range is no more work than a short one ---- */
static int r_unmap(void) {
    unsigned char *p=room(SPAN,PROT_READ|PROT_WRITE);
    CHECK(p);
    p[0]=1; p[SPAN/2]=2; p[SPAN-1]=3;
    QUICK(IS(munmap(p,SPAN),0));
    CHECK(!mapped(p) && !mapped(p+SPAN/2) && !mapped(p+SPAN-PG));
    CHECK(!can_read(p) && !can_read(p+SPAN-1));
    CHECK((p=room(SPAN,PROT_READ|PROT_WRITE)) && !p[0] && !p[SPAN/2] && !p[SPAN-1]);
    return 0;
}
static int r_protect(void) {
    unsigned char *p=room(SPAN,PROT_NONE);
    CHECK(p && !can_read(p));
    QUICK(IS(mprotect(p,SPAN,PROT_READ|PROT_WRITE),0));
    p[0]=1; p[SPAN/2]=2; p[SPAN-1]=3;
    QUICK(IS(mprotect(p,SPAN,PROT_READ),0));
    CHECK(p[0]==1 && p[SPAN/2]==2 && p[SPAN-1]==3);
    CHECK(!can_write(p) && !can_write(p+SPAN/2) && !can_write(p+SPAN-PG));
    QUICK(IS(mprotect(p,SPAN,PROT_NONE),0));
    CHECK(!can_read(p) && !can_read(p+SPAN-1));
    return 0;
}
static int r_discard(void) {
    static const int how[]={MADV_DONTNEED,8 /* MADV_FREE */};
    for (int k=0;k<2;k++) {
        unsigned char *p=room(SPAN,PROT_READ|PROT_WRITE);
        CHECK(p);
        p[0]=1; p[100*G]=2; p[SPAN-1]=3;
        QUICK(IS(madvise(p,SPAN,how[k]),0));
        CHECK(!p[0] && !p[100*G] && !p[SPAN-1]);
        p[0]=1; p[100*G]=2; p[SPAN-1]=3;
        IS(munmap(p+50*G,G),0);
        QUICK(FAILS(madvise(p,SPAN,how[k]),ENOMEM));
        CHECK(!p[0] && !p[100*G] && !p[SPAN-1]);
        IS(munmap(p,SPAN),0);
    }
    return 0;
}
static int r_shrink(void) {
    unsigned char *p=room(SPAN,PROT_READ|PROT_WRITE);
    CHECK(p);
    p[0]=1; p[PG]=2; p[SPAN-1]=3;
    QUICK(CHECK(mremap(p,SPAN,PG,0)==p));
    CHECK(p[0]==1 && mapped(p) && !mapped(p+PG) && !mapped(p+SPAN-PG));
    return 0;
}
/* fork: quick, right, and without giving the untouched space page tables (one
 * for every 2 MiB of it: half a gigabyte of memory here). */
static int r_fork(void) {
    unsigned char *p=room(SPAN,PROT_READ|PROT_WRITE);
    CHECK(p);
    p[0]=1; p[SPAN/2]=2; p[SPAN-1]=3;
    CHECK(!reap(fork()?:(_exit(0),0)));
    const long before=free_kb();
    pid_t c;
    QUICK(CHECK((c=fork())>=0));
    if (!c) {
        if (p[0]!=1 || p[SPAN/2]!=2 || p[SPAN-1]!=3 || p[G]) _exit(1);
        p[0]=11; p[SPAN-1]=13;
        _exit(p[0]!=11 || p[SPAN-1]!=13);
    }
    CHECK(!reap(c));
    CHECK(p[0]==1 && p[SPAN/2]==2 && p[SPAN-1]==3);
    const long after=free_kb();
    if (before<=0 || before-after>4096) { printf("    WRONG free %ld -> %ld kB\n",before,after); return 1; }
    p[0]=21;
    CHECK(p[0]==21);
    QUICK(for (int i=0;i<10;i++) CHECK(!reap(fork()?:(_exit(p[0]!=21),0))));
    return 0;
}
/* The other processes meanwhile: the longest time one of them stood still. */
static int r_others(void) {
    int fd[2], stop[2];
    long gap=0;
    CHECK(!pipe(fd) && !pipe(stop) && !fcntl(stop[0],F_SETFL,O_NONBLOCK));
    pid_t c=fork();
    if (!c) {
        char x;
        for (int64_t last=now_ms(), t;read(stop[0],&x,1)!=1;last=t) {
            getppid();
            t=now_ms();
            if (t-last>gap) gap=t-last;
        }
        _exit(write(fd[1],&gap,sizeof gap)!=sizeof gap);
    }
    unsigned char *p=room(SPAN,PROT_READ|PROT_WRITE);
    CHECK(c>0 && p);
    p[0]=1;
    IS(mprotect(p,SPAN,PROT_READ),0);
    IS(madvise(p,SPAN,MADV_DONTNEED),0);
    IS(munmap(p,SPAN),0);
    CHECK(write(stop[1],"x",1)==1 && read(fd[0],&gap,sizeof gap)==sizeof gap && !reap(c));
    if (gap>=SLOW) { printf("    WRONG another process stood still for %ld ms\n",gap); return 1; }
    return 0;
}

/* ---- exactly the pages of the range ---- */
static const unsigned long at[]={0,2*M-PG,2*M,2*M+PG,G-PG,G,G+2*M-PG,2*G-PG,2*G,3*G-PG};
enum { SPOTS=sizeof at/sizeof *at };
/* 3 GiB that start on a multiple of 1 GiB, with a page touched at each spot:
 * on both sides of the places where one page table ends and the next begins. */
static unsigned char *spots(void) {
    unsigned char *p=room(4*G,PROT_NONE);
    if (!p) return NULL;
    p=put((void *)(((uintptr_t)p+G-1)&~(G-1)),3*G);
    for (int i=0;p && i<SPOTS;i++) p[at[i]]=i+1;
    return p;
}
static const struct { unsigned long lo, hi; } part[]={
    {2*M-PG,2*G}, {2*M,G}, {0,2*M}, {2*M+PG,G+PG}, {G-PG,G}, {G,G+2*M}, {PG,2*M-PG}, {2*G-PG,3*G}, {0,3*G}};
static int e_discard(void) {
    unsigned char *p=spots();
    CHECK(p);
    for (unsigned k=0;k<sizeof part/sizeof *part;k++) {
        for (int i=0;i<SPOTS;i++) p[at[i]]=i+1;
        IS(madvise(p+part[k].lo,part[k].hi-part[k].lo,MADV_DONTNEED),0);
        for (int i=0;i<SPOTS;i++) IS(p[at[i]],at[i]>=part[k].lo && at[i]<part[k].hi ? 0 : i+1);
    }
    return 0;
}
static int e_unmap(void) {
    for (unsigned k=0;k<sizeof part/sizeof *part;k++) {
        unsigned char *p=spots();
        CHECK(p);
        IS(munmap(p+part[k].lo,part[k].hi-part[k].lo),0);
        for (int i=0;i<SPOTS;i++) {
            const int in=at[i]>=part[k].lo && at[i]<part[k].hi;
            IS(mapped(p+at[i]),!in);
            IS(can_read(p+at[i]),!in);
            if (!in) IS(p[at[i]],i+1);
        }
        CHECK(put(p,3*G));
        for (int i=0;i<SPOTS;i++) IS(p[at[i]],0);
        IS(munmap(p,3*G),0);
    }
    return 0;
}
static int e_protect(void) {
    for (unsigned k=0;k<sizeof part/sizeof *part;k++) {
        unsigned char *p=spots();
        CHECK(p);
        IS(mprotect(p+part[k].lo,part[k].hi-part[k].lo,PROT_READ),0);
        for (int i=0;i<SPOTS;i++) {
            const int in=at[i]>=part[k].lo && at[i]<part[k].hi;
            IS(p[at[i]],i+1);
            IS(can_write(p+at[i]+64),!in);
        }
        IS(mprotect(p+part[k].lo,part[k].hi-part[k].lo,PROT_READ|PROT_WRITE),0);
        for (int i=0;i<SPOTS;i++) { IS(p[at[i]],i+1); IS(can_write(p+at[i]+64),1); }
        IS(munmap(p,3*G),0);
    }
    return 0;
}
static int e_fork(void) {
    unsigned char *p=spots();
    CHECK(p);
    pid_t c=fork();
    if (!c) {
        for (int i=0;i<SPOTS;i++) if (p[at[i]]!=i+1) _exit(1);
        for (int i=0;i<SPOTS;i++) p[at[i]]=100+i;
        for (int i=0;i<SPOTS;i++) if (p[at[i]]!=100+i || p[at[i]+PG-1]) _exit(1);
        _exit(p[M] || p[G+M]);
    }
    CHECK(!reap(c));
    for (int i=0;i<SPOTS;i++) IS(p[at[i]],i+1);
    return 0;
}

/* ---- several mappings, not made in the order of their addresses ---- */
static int m_discard(void) {
    unsigned char *p=room(64*M,PROT_NONE), *q;
    CHECK(p && !munmap(p,64*M));
    int f=file_of("/tmp/bigrange.f",2,'f'), z=file_of("/tmp/bigrange.z",2,'z');
    CHECK(f>=0 && z>=0);
    CHECK(put(p+48*M,16*M) && put(p+16*M,8*M) && put(p,8*M));
    q=mmap(p+32*M,2*PG,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_FIXED,f,0);
    CHECK(q==p+32*M);
    q=mmap(p+40*M,2*PG,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_FIXED,z,0);
    CHECK(q==p+40*M);
    p[0]=1; p[8*M-1]=2; p[16*M]=3; p[24*M-1]=4; p[32*M]=5; p[40*M]=6; p[48*M]=7; p[64*M-1]=8;
    /* all of it is dealt with, in spite of the holes; the file mapping shows the
     * file again and the shared one keeps what was written */
    FAILS(madvise(p,64*M,MADV_DONTNEED),ENOMEM);
    CHECK(!p[0] && !p[8*M-1] && !p[16*M] && !p[24*M-1] && !p[48*M] && !p[64*M-1]);
    IS(p[32*M],'f');
    IS(p[40*M],6);
    /* MADV_FREE is for private anonymous memory: it stops at the first other */
    p[0]=1; p[16*M]=3; p[48*M]=7;
    FAILS(madvise(p,64*M,8),EINVAL);
    CHECK(!p[0] && !p[16*M] && p[48*M]==7);
    IS(madvise(p,8*M,MADV_DONTNEED),0);
    FAILS(madvise(p+8*M,8*M,MADV_DONTNEED),ENOMEM);
    FAILS(madvise(p+24*M,24*M,MADV_DONTNEED),ENOMEM);
    IS(p[48*M],7);
    return 0;
}

/* ---- msync ---- */
static int y_args(void) {
    unsigned char *p=room(4*PG,PROT_READ|PROT_WRITE);
    CHECK(p);
    IS(msync(p,4*PG,MS_SYNC),0);
    IS(msync(p,4*PG,MS_ASYNC),0);
    IS(msync(p,4*PG,MS_INVALIDATE),0);
    IS(msync(p,4*PG,0),0);
    IS(msync(p,1,MS_SYNC),0);
    IS(msync(p,0,MS_SYNC),0);
    FAILS(msync(p+1,PG,MS_SYNC),EINVAL);
    FAILS(msync(p+1,0,MS_SYNC),EINVAL);
    FAILS(msync(p,PG,MS_SYNC|MS_ASYNC),EINVAL);
    FAILS(msync(p,PG,8),EINVAL);
    IS(munmap(p+2*PG,PG),0);
    IS(msync(p,2*PG,MS_SYNC),0);
    IS(msync(p+3*PG,PG,MS_SYNC),0);
    FAILS(msync(p,4*PG,MS_SYNC),ENOMEM);
    FAILS(msync(p+2*PG,PG,MS_SYNC),ENOMEM);
    FAILS(msync(p+2*PG,2*PG,MS_SYNC),ENOMEM);
    IS(msync((void *)(700*G),0,MS_SYNC),0);
    FAILS(msync((void *)(700*G),PG,MS_SYNC),ENOMEM);
    return 0;
}
static int y_file(void) {
    unsigned char *p=room(64*M,PROT_NONE);
    int a=file_of("/tmp/bigrange.a",3,'a'), b=file_of("/tmp/bigrange.b",3,'b'), c=file_of("/tmp/bigrange.c",3,'c');
    CHECK(p && !munmap(p,64*M) && a>=0 && b>=0 && c>=0);
    /* the later address first */
    CHECK(mmap(p+32*M,3*PG,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_FIXED,b,0)==p+32*M);
    CHECK(mmap(p,3*PG,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_FIXED,a,0)==p);
    CHECK(mmap(p+16*M,3*PG,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_FIXED,c,0)==p+16*M);
    p[0]=1; p[2*PG]=2; p[32*M]=3; p[32*M+2*PG]=4; p[16*M]=5;
    IS(msync(p,3*PG,MS_SYNC),0);
    CHECK(byte_at(a,0)==1 && byte_at(a,2*PG)==2 && byte_at(a,PG)=='a');
    p[1]=6; p[32*M+PG]=7;
    FAILS(msync(p,64*M,MS_SYNC),ENOMEM); /* there are holes, and all of it is written */
    CHECK(byte_at(a,1)==6 && byte_at(b,0)==3 && byte_at(b,PG)==7 && byte_at(b,2*PG)==4);
    CHECK(byte_at(c,0)=='c' && p[16*M]==5);
    CHECK(p[0]==1 && p[32*M]==3);
    return 0;
}

/* ---- where the kernel itself is mapped, and past the end of user space ---- */
static int k_window(void) {
    void *k=(void *)G;
    IS(munmap(k,G),0);
    FAILS(msync(k,G,MS_SYNC),ENOMEM);
    FAILS(madvise(k,G,MADV_DONTNEED),ENOMEM);
    unsigned char *p=room(PG,PROT_READ|PROT_WRITE);
    CHECK(p);
    p[0]=1;
    CHECK(!reap(fork()?:(_exit(p[0]!=1),0)));
    return 0;
}

/* Last: on a kernel that walks the range these do not come back. */
static int z_huge(void) {
    static const unsigned long len[]={1UL<<38,1UL<<39,1UL<<40,1UL<<47,1UL<<48,1UL<<56,1UL<<62,(1UL<<63)-PG};
    unsigned char *p=room(4*PG,PROT_READ|PROT_WRITE);
    CHECK(p);
    p[0]=1;
    for (unsigned k=0;k<sizeof len/sizeof *len;k++) {
        QUICK(FAILS(msync(p,len[k],MS_SYNC),ENOMEM));
        QUICK(FAILS(msync(p,len[k],MS_ASYNC),ENOMEM));
    }
    FAILS(msync(p,-2UL*PG,MS_SYNC),ENOMEM); /* the end is before the start */
    IS(msync(p,-1UL,MS_SYNC),0);           /* (rounded up, this is no length at all) */
    FAILS(msync(p+4*PG,1UL<<62,MS_SYNC),ENOMEM);
    CHECK(p[0]==1);
    return 0;
}

static int total, bad;
static const struct { const char *name; int (*fn)(void); } cases[] = {
#define ONE(f) {#f,f}
    ONE(r_unmap), ONE(r_protect), ONE(r_discard), ONE(r_shrink), ONE(r_fork), ONE(r_others),
    ONE(e_discard), ONE(e_unmap), ONE(e_protect), ONE(e_fork), ONE(m_discard),
    ONE(y_args), ONE(y_file), ONE(k_window), ONE(z_huge),
};
int main(int argc,char **argv) {
    setvbuf(stdout,NULL,_IONBF,0);
    for (unsigned k=0;k<sizeof cases/sizeof *cases;k++) {
        if (argc>1 && strcmp(argv[1],cases[k].name)) continue;
        const int64_t t=now_ms();
        pid_t c=fork();
        if (!c) { alarm(60); _exit(cases[k].fn()); }
        int st=-1;
        int ok=c>0 && waitpid(c,&st,0)==c && WIFEXITED(st) && !WEXITSTATUS(st);
        printf("  %s %s status=%x ms=%lld\n",cases[k].name,ok?"ok":"WRONG",st,(long long)(now_ms()-t));
        total++; bad+=!ok;
    }
    printf("BIGRANGE %s cases=%d failures=%d\n",bad?"FAIL":"PASS",total,bad);
    return !!bad;
}
