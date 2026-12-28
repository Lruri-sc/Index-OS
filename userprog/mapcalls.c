/* The memory calls: mmap, munmap, mprotect, mremap, brk, madvise, mincore, the
 * mlock family, shmat and shmdt, and the limits they are held to. What each of them
 * answers, what it changes, and what it leaves alone when it refuses.
 * Asked of the system calls themselves: a libc rounds and checks on its own.
 * Each case runs in its own process under its own alarm.
 *   mapcalls [case]      one case only
 * Success marker: MAPCALLS PASS. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(t) do { errno=0; if (!(t)) { \
    printf("    WRONG line=%d errno=%d\n",__LINE__,errno); return 1; } } while (0)
#define IS(got,want) do { errno=0; long g_=(long)(got), w_=(long)(want); if (g_!=w_) { \
    printf("    WRONG line=%d got=%ld want=%ld errno=%d\n",__LINE__,g_,w_,errno); return 1; } } while (0)
#define FAILS(call,e) do { errno=0; long r_=(long)(call); if (r_!=-1 || errno!=(e)) { \
    printf("    WRONG line=%d rc=%ld errno=%d want=%d\n",__LINE__,r_,errno,(e)); return 1; } } while (0)
#define SYS(n,...) syscall(SYS_##n,##__VA_ARGS__)

enum { PG=4096, NOREPLACE=0x100000, VALIDATE=3, DONTUNMAP=4, GROWS_DOWN=0x01000000, GROWS_UP=0x02000000 };
#define K 1024UL
#define M (K*K)
#define G (M*K)
#define RW (PROT_READ|PROT_WRITE)
#define ANON (MAP_PRIVATE|MAP_ANONYMOUS)
typedef unsigned char byte;
#define AT(x) ((byte *)(x))
static byte *const NOWHERE=AT(3UL<<30);   /* no mapping of ours comes here */
static byte *const BEYOND=AT(1UL<<50);

static long map(const void *at,unsigned long n,long prot,long flags,long fd,unsigned long off) {
    return SYS(mmap,at,n,prot,flags,fd,off);
}
static byte *some(unsigned long n) { long r=map(0,n,RW,ANON,-1,0); return r==-1?NULL:AT(r); }
static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC,&t);
    return t.tv_sec*1000L+t.tv_nsec/1000000;
}

/* 0, or the signal that reading (writing) this byte ends in. */
static sigjmp_buf back;
static void on_touch(int s) { siglongjmp(back,s); }
static int touch(volatile byte *p,int w) {
    struct sigaction s={.sa_handler=on_touch}, a, b;
    sigaction(SIGSEGV,&s,&a); sigaction(SIGBUS,&s,&b);
    int got=sigsetjmp(back,1);
    if (!got) { if (w) *p=*p; else (void)*p; }
    sigaction(SIGSEGV,&a,NULL); sigaction(SIGBUS,&b,NULL);
    return got;
}
#define NONE_AT(p) (touch((p),0)==SIGSEGV)
#define READ_ONLY(p) (!touch((p),0) && touch((p),1)==SIGSEGV)

/* A file whose page k is full of 'a'+k. */
static int letters(const char *path,int pages) {
    char b[PG];
    int f=open(path,O_CREAT|O_TRUNC|O_RDWR,0644);
    for (int i=0;f>=0 && i<pages;i++) { memset(b,'a'+i,PG); if (write(f,b,PG)!=PG) return -1; }
    return f;
}
static int byte_of(int f,long at) { byte c=0; return pread(f,&c,1,at)==1?c:-1; }
/* The number behind `name` in a file of /proc; -1 = none. */
static long number_in(const char *path,const char *name) {
    static char b[8192];
    int f=open(path,O_RDONLY);
    if (f<0) return -1;
    long n=0, r;
    while (n<(long)sizeof b-1 && (r=read(f,b+n,sizeof b-1-n))>0) n+=r;
    close(f);
    b[n]=0;
    char *p=strstr(b,name);
    return p?atol(p+strlen(name)):-1;
}
#define STATUS(name) number_in("/proc/self/status",name)
/* The exit status of `fn` in a process of its own; `user`: that of an ordinary one. */
static int apart(int (*fn)(void),int user) {
    pid_t c=fork();
    if (!c) {
        alarm(40);
        if (user && (setgid(1000) || setuid(1000))) _exit(99);
        _exit(fn());
    }
    int st=-1;
    if (c<=0 || waitpid(c,&st,0)!=c) return -1;
    return WIFEXITED(st)?WEXITSTATUS(st):1000+WTERMSIG(st);
}

/* ---- mmap ---- */
static int low_place(void) {
    FAILS(map(0,PG,RW,ANON|MAP_FIXED,-1,0),EPERM);
    FAILS(map(AT(PG),PG,RW,ANON|NOREPLACE,-1,0),EPERM);
    return 0;
}
static int a_map(void) {
    const char *name="/tmp/mc.map";
    int f=letters(name,2), ro=open(name,O_RDONLY), wo=open(name,O_WRONLY), d=open("/tmp",O_RDONLY), n=open("/dev/null",O_RDWR), p[2];
    int proc=open("/proc/self/status",O_RDONLY), s=socket(AF_UNIX,SOCK_STREAM,0);
    CHECK(f>=0 && ro>=0 && wo>=0 && d>=0 && n>=0 && proc>=0 && s>=0 && !pipe(p));
    FAILS(map(0,0,RW,ANON,-1,0),EINVAL);
    FAILS(map(0,PG,RW,MAP_ANONYMOUS,-1,0),EINVAL);           /* neither shared nor private */
    FAILS(map(0,PG,PROT_READ,0,f,0),EINVAL);
    FAILS(map(0,PG,RW,MAP_ANONYMOUS|VALIDATE,-1,0),EINVAL);
    FAILS(map(0,PG,PROT_READ,VALIDATE|0x800000,f,0),EOPNOTSUPP);
    FAILS(map(0,PG,PROT_READ,MAP_PRIVATE,f,100),EINVAL);
    FAILS(map(0,2*PG,PROT_READ,MAP_PRIVATE,f,-1UL*PG),EOVERFLOW);
    FAILS(map(0,PG,PROT_READ,MAP_PRIVATE,-1,0),EBADF);
    FAILS(map(0,PG,PROT_READ,MAP_PRIVATE,200,0),EBADF);
    FAILS(map(0,PG,PROT_READ,MAP_PRIVATE,d,0),ENODEV);
    FAILS(map(0,PG,PROT_READ,MAP_PRIVATE,p[0],0),ENODEV);
    FAILS(map(0,PG,PROT_READ,MAP_PRIVATE,s,0),ENODEV);
    FAILS(map(0,PG,PROT_READ,MAP_PRIVATE,n,0),ENODEV);
    FAILS(map(0,PG,PROT_READ,MAP_PRIVATE,proc,0),ENODEV);
    FAILS(map(0,PG,PROT_READ,MAP_PRIVATE,wo,0),EACCES);
    FAILS(map(0,PG,PROT_WRITE,MAP_SHARED,wo,0),EACCES);
    FAILS(map(0,PG,RW,MAP_SHARED,ro,0),EACCES);
    byte *m=AT(map(0,PG,RW,MAP_PRIVATE,ro,0));               /* its writes stay its own */
    CHECK(m!=MAP_FAILED);
    m[0]='z';
    IS(byte_of(f,0),'a');
    FAILS(map(0,1UL<<50,RW,ANON,-1,0),ENOMEM);
    FAILS(map(0,-1UL,RW,ANON,-1,0),ENOMEM);
    FAILS(map(BEYOND,PG,RW,ANON|MAP_FIXED,-1,0),ENOMEM);
    FAILS(map(m+100,PG,RW,ANON|MAP_FIXED,-1,0),EINVAL);
    FAILS(map(0,2*M,RW,ANON|MAP_HUGETLB,-1,0),ENOMEM);
    IS(apart(low_place,1),0);
    /* a wish: granted when the place is free, and the page it is in counts */
    byte *w=some(4*PG);
    CHECK(w);
    IS(SYS(munmap,w,4*PG),0);
    IS(map(w+PG+5,PG,RW,ANON,-1,0),w+PG);
    w[PG]=7;
    long o=map(w+PG,PG,RW,ANON,-1,0);
    CHECK(o!=-1 && o!=(long)(w+PG));
    IS(w[PG],7);
    CHECK(map(BEYOND,PG,RW,ANON,-1,0)!=-1);
    CHECK(map(AT(PG),PG,RW,ANON,-1,0)>=0x8000);
    return 0;
}
static int a_zero(void) {   /* /dev/zero: memory by its old name */
    int z=open("/dev/zero",O_RDWR);
    byte *a=AT(map(0,2*PG,RW,MAP_PRIVATE,z,0)), *b=AT(map(0,PG,RW,MAP_SHARED,z,0));
    CHECK(z>=0 && a!=MAP_FAILED && b!=MAP_FAILED);
    IS(a[5]+a[PG+5]+b[5],0);
    a[5]=1; b[5]=2;
    pid_t c=fork();
    if (!c) { int ok=a[5]==1 && b[5]==2; a[5]=3; b[5]=4; _exit(!ok); }
    int st;
    CHECK(waitpid(c,&st,0)==c && !st);
    IS(a[5],1); IS(b[5],4);
    return 0;
}
static int a_fixed(void) {  /* a refusal leaves what is there */
    int f=letters("/tmp/mc.fixed",1), wo=open("/tmp/mc.fixed",O_WRONLY), d=open("/tmp",O_RDONLY);
    byte *m=some(4*PG);
    CHECK(f>=0 && wo>=0 && d>=0 && m);
    for (int i=0;i<4;i++) m[i*PG]=(byte)(i+1);
    FAILS(map(m,PG,RW,MAP_PRIVATE|MAP_FIXED,200,0),EBADF);
    FAILS(map(m,PG,PROT_READ,MAP_PRIVATE|MAP_FIXED,wo,0),EACCES);
    FAILS(map(m,PG,PROT_READ,MAP_PRIVATE|MAP_FIXED,d,0),ENODEV);
    FAILS(map(m,4*PG,PROT_READ,MAP_FIXED|MAP_ANONYMOUS,-1,0),EINVAL);
    FAILS(map(m+PG,PG,RW,ANON|NOREPLACE,-1,0),EEXIST);
    FAILS(map(m-PG,2*PG,RW,ANON|NOREPLACE,-1,0),EEXIST);
    for (int i=0;i<4;i++) { CHECK(!touch(m+i*PG,1)); IS(m[i*PG],i+1); }
    IS(SYS(munmap,m+PG,PG),0);
    IS(map(m+PG,PG,RW,ANON|NOREPLACE,-1,0),m+PG);
    IS(m[PG],0);
    IS(map(m+2*PG,PG,PROT_READ,MAP_PRIVATE|MAP_FIXED,f,0),m+2*PG); /* this one replaces */
    IS(m[2*PG],'a'); IS(m[0],1); IS(m[3*PG],4);
    return 0;
}
static int a_populate(void) {
    byte v[256];
    byte *m=AT(map(0,256*PG,RW,ANON|MAP_POPULATE,-1,0)), *n=some(256*PG);
    CHECK(m!=MAP_FAILED && n);
    int here=0;
    IS(SYS(mincore,m,256*PG,v),0);
    for (int i=0;i<256;i++) here+=v[i]&1;
    IS(here,256);
    IS(SYS(mincore,n,256*PG,v),0);
    for (int i=here=0;i<256;i++) here+=v[i]&1;
    IS(here,0);
    return 0;
}

/* ---- munmap ---- */
static int b_unmap(void) {
    byte *m=some(6*PG);
    CHECK(m);
    for (int i=0;i<6;i++) m[i*PG]=(byte)(i+1);
    FAILS(SYS(munmap,m,0),EINVAL);
    FAILS(SYS(munmap,m+1,PG),EINVAL);
    FAILS(SYS(munmap,BEYOND,PG),EINVAL);
    FAILS(SYS(munmap,m,-1UL),EINVAL);
    IS(m[0],1);
    IS(SYS(munmap,m,1),0);           /* a page is the least there is */
    CHECK(NONE_AT(m));
    IS(m[PG],2);
    IS(SYS(munmap,m,PG),0);          /* nothing there: fine */
    IS(SYS(munmap,m+2*PG,PG),0);
    IS(SYS(munmap,m,4*PG),0);        /* over holes */
    for (int i=0;i<4;i++) CHECK(NONE_AT(m+i*PG));
    IS(m[4*PG],5); IS(m[5*PG],6);
    return 0;
}

/* ---- mprotect ---- */
static int c_protect(void) {
    int f=letters("/tmp/mc.prot",2), ro=open("/tmp/mc.prot",O_RDONLY);
    byte *m=some(5*PG);
    CHECK(f>=0 && ro>=0 && m);
    for (int i=0;i<5;i++) m[i*PG]=(byte)(i+1);
    IS(SYS(mprotect,m,0,PROT_NONE),0);
    FAILS(SYS(mprotect,m+1,PG,PROT_READ),EINVAL);
    FAILS(SYS(mprotect,m,PG,0x70),EINVAL);
    FAILS(SYS(mprotect,m,PG,PROT_READ|GROWS_DOWN|GROWS_UP),EINVAL);
    FAILS(SYS(mprotect,m,PG,PROT_READ|GROWS_UP),EINVAL);
    FAILS(SYS(mprotect,m,PG,PROT_READ|GROWS_DOWN),EINVAL); /* not a stack */
    FAILS(SYS(mprotect,m,-2UL*PG,PROT_READ),ENOMEM);
    FAILS(SYS(mprotect,BEYOND,PG,PROT_READ),ENOMEM);
    CHECK(!touch(m,1));
    IS(SYS(munmap,m+2*PG,PG),0);
    FAILS(SYS(mprotect,m,5*PG,PROT_READ),ENOMEM);    /* it stops at the hole */
    CHECK(READ_ONLY(m) && READ_ONLY(m+PG));
    CHECK(!touch(m+3*PG,1) && !touch(m+4*PG,1));
    FAILS(SYS(mprotect,m+2*PG,2*PG,PROT_READ),ENOMEM);
    CHECK(!touch(m+3*PG,1));
    IS(SYS(mprotect,m,PG+1,PROT_NONE),0);
    CHECK(NONE_AT(m) && NONE_AT(m+PG));
    IS(SYS(mprotect,m,2*PG,RW),0);
    IS(m[0]*10+m[PG],12);
    /* a shared mapping writes the file, if the descriptor could */
    byte *s=AT(map(0,PG,PROT_READ,MAP_SHARED,ro,0)), *w=AT(map(0,2*PG,PROT_READ,MAP_SHARED,f,0));
    CHECK(s!=MAP_FAILED && w!=MAP_FAILED);
    FAILS(SYS(mprotect,s,PG,RW),EACCES);
    IS(w[0],'a');
    IS(SYS(mprotect,w,2*PG,RW),0);
    w[0]='X'; w[PG]='Y';
    IS(SYS(msync,w,2*PG,MS_SYNC),0);
    IS(byte_of(f,0),'X'); IS(byte_of(f,PG),'Y');
    return 0;
}

/* ---- mremap ---- */
static int d_refuse(void) {
    byte *m=some(8*PG);
    CHECK(m);
    for (int i=0;i<8;i++) m[i*PG]=(byte)(i+1);
    FAILS(SYS(mremap,m+1,PG,2*PG,MREMAP_MAYMOVE),EINVAL);
    FAILS(SYS(mremap,m,PG,2*PG,8),EINVAL);
    FAILS(SYS(mremap,m,PG,0,MREMAP_MAYMOVE),EINVAL);
    FAILS(SYS(mremap,m,PG,PG,MREMAP_FIXED,m+4*PG),EINVAL);
    FAILS(SYS(mremap,m,PG,PG,DONTUNMAP,0),EINVAL);
    FAILS(SYS(mremap,m,PG,2*PG,DONTUNMAP|MREMAP_MAYMOVE,0),EINVAL);
    FAILS(SYS(mremap,m,2*PG,2*PG,MREMAP_MAYMOVE|MREMAP_FIXED,m+PG),EINVAL);  /* overlaps */
    FAILS(SYS(mremap,m,PG,PG,MREMAP_MAYMOVE|MREMAP_FIXED,m+4*PG+1),EINVAL);
    FAILS(SYS(mremap,m,PG,PG,MREMAP_MAYMOVE|MREMAP_FIXED,BEYOND),EINVAL);
    FAILS(SYS(mremap,NOWHERE,PG,2*PG,MREMAP_MAYMOVE),EFAULT);
    FAILS(SYS(mremap,m,16*PG,32*PG,MREMAP_MAYMOVE),EFAULT);  /* more than is mapped */
    FAILS(SYS(mremap,m,2*PG,4*PG,0),ENOMEM);                 /* no room, may not move */
    FAILS(SYS(mremap,m,0,PG,MREMAP_MAYMOVE),EINVAL);         /* a second one, of private memory */
    FAILS(SYS(mremap,m,PG,1UL<<48,MREMAP_MAYMOVE),ENOMEM);
    for (int i=0;i<8;i++) IS(m[i*PG],i+1);
    return 0;
}
static int d_move(void) {
    byte *m=some(8*PG), *n, v[8];
    CHECK(m);
    for (int i=0;i<8;i++) if (i!=3) m[i*PG]=(byte)(i+1);
    IS(SYS(mremap,m,8*PG,6*PG,0),m);                 /* shorter */
    CHECK(NONE_AT(m+6*PG) && NONE_AT(m+7*PG));
    IS(SYS(mremap,m,6*PG,8*PG,0),m);                 /* longer, there is room */
    IS(m[6*PG],0);
    n=AT(SYS(mremap,m+2*PG,2*PG,5*PG,MREMAP_MAYMOVE)); /* out of the middle */
    CHECK(n!=MAP_FAILED && n!=m+2*PG);
    IS(SYS(mincore,n,5*PG,v),0);                     /* what nobody touched is still not there */
    IS(v[0]*10000+v[1]*1000+v[2]*100+v[3]*10+v[4],10000);
    IS(n[0],3); IS(n[PG],0); IS(n[4*PG],0);
    CHECK(NONE_AT(m+2*PG) && NONE_AT(m+3*PG));
    IS(m[0],1); IS(m[PG],2); IS(m[4*PG],5);
    /* onto another one, which goes */
    byte *t=some(3*PG);
    CHECK(t);
    t[0]=t[PG]=t[2*PG]=9;
    IS(SYS(mremap,m,2*PG,PG,MREMAP_MAYMOVE|MREMAP_FIXED,t+PG),t+PG);
    IS(t[0]*100+t[PG]*10+t[2*PG],919);
    CHECK(NONE_AT(m) && NONE_AT(m+PG));
    /* the pages go, the mapping stays */
    n=AT(SYS(mremap,t,PG,PG,MREMAP_MAYMOVE|DONTUNMAP,0));
    CHECK(n!=MAP_FAILED && n!=t);
    IS(n[0],9); IS(t[0],0);
    /* protection and the places of a file go along */
    int f=letters("/tmp/mc.move",6);
    byte *r=AT(map(0,6*PG,PROT_READ,MAP_PRIVATE,f,0));
    CHECK(f>=0 && r!=MAP_FAILED);
    IS(r[2*PG],'c');
    n=AT(SYS(mremap,r+PG,3*PG,3*PG,MREMAP_MAYMOVE|MREMAP_FIXED,m));
    IS(n,m);
    for (int i=0;i<3;i++) { IS(n[i*PG],'b'+i); CHECK(READ_ONLY(n+i*PG)); }
    IS(r[0],'a'); IS(r[4*PG],'e'); IS(r[5*PG],'f');
    return 0;
}
static int d_shared(void) {
    int f=letters("/tmp/mc.shared",4);
    byte *m=AT(map(0,2*PG,RW,MAP_SHARED,f,0));
    CHECK(f>=0 && m!=MAP_FAILED);
    long wall=map(m+2*PG,PG,PROT_NONE,ANON|NOREPLACE,-1,0);
    CHECK(wall!=-1 || errno==EEXIST);
    m[0]='1';
    byte *n=AT(SYS(mremap,m,2*PG,4*PG,MREMAP_MAYMOVE));
    CHECK(n!=MAP_FAILED);
    IS(n[0],'1'); IS(n[PG],'b'); IS(n[2*PG],'c'); IS(n[3*PG],'d');
    n[1]='2'; n[3*PG]='3';
    IS(SYS(msync,n,4*PG,MS_SYNC),0);
    IS(byte_of(f,0),'1'); IS(byte_of(f,1),'2'); IS(byte_of(f,3*PG),'3');
    /* length 0: a second mapping of the same memory */
    byte *s=AT(map(0,2*PG,RW,MAP_SHARED|MAP_ANONYMOUS,-1,0)), *t;
    CHECK(s!=MAP_FAILED);
    t=AT(SYS(mremap,s,0,2*PG,MREMAP_MAYMOVE));
    CHECK(t!=MAP_FAILED && t!=s);
    s[PG]=5;
    IS(t[PG],5);
    IS(SYS(munmap,s,2*PG),0);
    IS(t[PG],5);
    return 0;
}

/* ---- brk ---- */
static int e_brk(void) {
    byte *old=AT(SYS(brk,0)), *b=AT(((uintptr_t)old+PG-1)&~(uintptr_t)(PG-1));
    IS(SYS(brk,b+4*PG),b+4*PG);
    IS(b[0]+b[4*PG-1],0);
    b[PG]=7;
    CHECK(NONE_AT(b+4*PG) && NONE_AT(b+40*PG));  /* nothing is there beyond it */
    IS(SYS(brk,b+PG+1),b+PG+1);
    IS(b[PG],7);                                 /* the page it ends in stays */
    IS(SYS(brk,b),b);
    CHECK(NONE_AT(b+PG));
    IS(SYS(brk,b+4*PG),b+4*PG);
    IS(b[PG],0);                                 /* new memory, not the old one again */
    IS(SYS(brk,AT(PG)),b+4*PG);                  /* below where it began: no change */
    IS(SYS(brk,BEYOND),b+4*PG);
    IS(SYS(brk,b+200*M),b+200*M);                /* more than the 64 MiB there used to be */
    b[200*M-1]=1;
    IS(SYS(brk,b+4*PG),b+4*PG);
    IS(map(b+16*PG,PG,RW,ANON|NOREPLACE,-1,0),b+16*PG);
    b[16*PG]=9;
    IS(SYS(brk,b+17*PG),b+4*PG);                 /* not over somebody else's */
    IS(b[16*PG],9);
    return 0;
}

/* ---- madvise ---- */
static int f_advice(void) {
    static const int unknown[]={-1,5,7,12,13,14,15,25,99,100,101,999};
    int f=letters("/tmp/mc.adv",2);
    byte *m=some(6*PG);
    CHECK(m && f>=0);
    for (unsigned k=0;k<sizeof unknown/sizeof *unknown;k++) FAILS(SYS(madvise,m,PG,unknown[k]),EINVAL);
    FAILS(SYS(madvise,m+1,PG,MADV_WILLNEED),EINVAL);
    FAILS(SYS(madvise,m,-1UL,MADV_NORMAL),EINVAL);
    IS(SYS(madvise,m,0,MADV_DONTNEED),0);
    FAILS(SYS(madvise,NOWHERE,PG,MADV_WILLNEED),ENOMEM);
    static const int hint[]={MADV_NORMAL,MADV_RANDOM,MADV_SEQUENTIAL,MADV_WILLNEED,MADV_DONTDUMP,MADV_DODUMP,20,21};
    for (int i=0;i<6;i++) m[i*PG]=(byte)(i+1);
    for (unsigned k=0;k<sizeof hint/sizeof *hint;k++) IS(SYS(madvise,m,6*PG,hint[k]),0);
    IS(m[0],1);
    IS(SYS(munmap,m+2*PG,PG),0);
    FAILS(SYS(madvise,m+PG,3*PG,MADV_DONTNEED),ENOMEM); /* a hole is reported when the rest is done */
    IS(m[0],1); IS(m[PG],0); IS(m[3*PG],0); IS(m[4*PG],5);
    IS(SYS(madvise,m+4*PG,PG,MADV_FREE),0);
    CHECK(m[4*PG]==0 || m[4*PG]==5);
    m[4*PG]=6;
    IS(m[4*PG],6);
    /* a file's page is the file's again; shared memory keeps what it holds */
    byte *p=AT(map(0,2*PG,RW,MAP_PRIVATE,f,0)), *s=AT(map(0,PG,RW,MAP_SHARED|MAP_ANONYMOUS,-1,0));
    CHECK(p!=MAP_FAILED && s!=MAP_FAILED);
    p[0]='z'; s[0]=3;
    IS(SYS(madvise,p,PG,MADV_DONTNEED),0);
    IS(p[0],'a');
    FAILS(SYS(madvise,p,PG,MADV_FREE),EINVAL);
    IS(SYS(madvise,s,PG,MADV_DONTNEED),0);
    IS(s[0],3);
    return 0;
}
static int f_fork(void) {   /* what a child gets to see */
    int f=letters("/tmp/mc.fork",1);
    byte *m=some(5*PG), *s=AT(map(0,PG,RW,MAP_SHARED|MAP_ANONYMOUS,-1,0)), *p=AT(map(0,PG,RW,MAP_PRIVATE,f,0));
    CHECK(m && s!=MAP_FAILED && p!=MAP_FAILED);
    for (int i=0;i<5;i++) m[i*PG]=(byte)(i+1);
    s[0]=8;
    IS(SYS(madvise,m+PG,PG,MADV_DONTFORK),0);
    IS(SYS(madvise,m+2*PG,2*PG,18 /* WIPEONFORK */),0);
    IS(SYS(madvise,m+3*PG,PG,19 /* KEEPONFORK */),0);
    FAILS(SYS(madvise,s,PG,18),EINVAL);
    FAILS(SYS(madvise,p,PG,18),EINVAL);
    pid_t c=fork();
    if (!c) {
        int bad=(m[0]!=1)|(!NONE_AT(m+PG))<<1|(m[2*PG]!=0)<<2|(m[3*PG]!=4)<<3|(m[4*PG]!=5)<<4|(s[0]!=8)<<5;
        m[0]=m[2*PG]=m[4*PG]=99;
        _exit(bad);
    }
    int st=-1;
    CHECK(waitpid(c,&st,0)==c);
    IS(st,0);
    for (int i=0;i<5;i++) IS(m[i*PG],i+1);
    IS(SYS(madvise,m+PG,PG,MADV_DOFORK),0);
    c=fork();
    if (!c) _exit(m[PG]!=2);
    CHECK(waitpid(c,&st,0)==c);
    IS(st,0);
    return 0;
}

/* ---- mincore ---- */
static int g_present(void) {
    enum { MANY=40000 };                     /* more than one go */
    static byte v[MANY+2];
    byte *m=some(6*PG);
    CHECK(m);
    m[0]=m[2*PG]=m[5*PG]=1;
    memset(v,0xee,sizeof v);
    IS(SYS(mincore,m,6*PG,v),0);
    for (int i=0;i<6;i++) IS(v[i]&1,i==0||i==2||i==5);
    IS(v[6],0xee);
    IS(SYS(mincore,m,PG+1,v),0);
    IS(SYS(mincore,m,0,v),0);
    FAILS(SYS(mincore,m+1,PG,v),EINVAL);
    FAILS(SYS(mincore,BEYOND,PG,v),ENOMEM);
    FAILS(SYS(mincore,m,6*PG,NOWHERE),EFAULT);
    FAILS(SYS(mincore,m,6*PG,BEYOND),EFAULT);
    IS(SYS(munmap,m+3*PG,PG),0);
    FAILS(SYS(mincore,m,6*PG,v),ENOMEM);
    IS(SYS(madvise,m,PG,MADV_DONTNEED),0);
    IS(SYS(mincore,m,PG,v),0);
    IS(v[0]&1,0);
    byte *big=AT(map(0,(unsigned long)MANY*PG,RW,ANON|MAP_NORESERVE,-1,0));
    CHECK(big!=MAP_FAILED);
    for (long i=0;i<MANY;i+=1000) big[i*PG]=1;
    big[(MANY-1L)*PG]=1;
    IS(SYS(mincore,big,(unsigned long)MANY*PG,v),0);
    for (long i=0;i<MANY;i++) if ((v[i]&1)!=(i%1000==0 || i==MANY-1)) IS(i,-1);
    return 0;
}

/* ---- mlock and the others ---- */
static int here(byte *m,int pages) {
    static byte v[32768];
    int n=0;
    if (SYS(mincore,m,(long)pages*PG,v)) return -1;
    for (int i=0;i<pages;i++) n+=v[i]&1;
    return n;
}
static int locks(void) {     /* as somebody without privileges: 64 KiB is the limit */
    struct rlimit r={64*K,64*K};
    byte *m=some(40*PG);
    CHECK(m && !setrlimit(RLIMIT_MEMLOCK,&r));
    FAILS(SYS(mlock,m,17*PG),ENOMEM);
    IS(here(m,40),0);
    IS(SYS(mlock,m+5,15*PG),0);              /* reaches into a sixteenth page */
    IS(here(m,40),16);
    IS(STATUS("VmLck:"),64);
    IS(SYS(mlock,m,16*PG),0);                /* the same again costs nothing */
    FAILS(SYS(mlock,m+16*PG,PG),ENOMEM);
    FAILS(map(0,PG,RW,ANON|MAP_LOCKED,-1,0),EAGAIN);
    FAILS(SYS(madvise,m,PG,MADV_DONTNEED),EINVAL);
    IS(SYS(munlock,m,8*PG),0);
    IS(STATUS("VmLck:"),32);
    IS(SYS(madvise,m,PG,MADV_DONTNEED),0);
    IS(SYS(mlock2,m+20*PG,8*PG,1),0);        /* locked when they are touched */
    IS(here(m+20*PG,8),0);
    FAILS(SYS(mlockall,MCL_CURRENT),ENOMEM);
    IS(SYS(mlockall,MCL_FUTURE),0);
    FAILS(map(0,PG,RW,ANON,-1,0),EAGAIN);
    IS(SYS(munlockall),0);
    IS(STATUS("VmLck:"),0);
    CHECK(some(PG));
    r.rlim_cur=0;
    CHECK(!setrlimit(RLIMIT_MEMLOCK,&r));
    FAILS(SYS(mlock,m,PG),EPERM);
    FAILS(SYS(mlockall,MCL_CURRENT),EPERM);
    FAILS(map(0,PG,RW,ANON|MAP_LOCKED,-1,0),EPERM);
    IS(SYS(munlock,m,PG),0);
    return 0;
}
static int h_lock(void) {
    byte *m=some(4*PG), *big;
    CHECK(m);
    FAILS(SYS(mlock,NOWHERE,PG),ENOMEM);
    FAILS(SYS(mlock2,m,PG,2),EINVAL);
    FAILS(SYS(mlockall,0),EINVAL);
    FAILS(SYS(mlockall,8),EINVAL);
    FAILS(SYS(mlockall,4),EINVAL);
    FAILS(SYS(munlock,NOWHERE,PG),ENOMEM);
    IS(SYS(mlock,m,0),0);
    IS(SYS(munmap,m+2*PG,PG),0);
    FAILS(SYS(mlock,m,4*PG),ENOMEM);
    IS(apart(locks,1),0);
    big=some(64*M);                          /* more than one go */
    CHECK(big);
    IS(SYS(mlock,big,64*M),0);
    IS(here(big,16384),16384);
    CHECK(STATUS("VmLck:")>=64*1024);
    IS(SYS(munlock,big,64*M),0);
    IS(SYS(munmap,big,64*M),0);
    IS(SYS(mlockall,MCL_CURRENT|MCL_FUTURE),0);
    big=some(8*PG);
    CHECK(big);
    IS(here(big,8),8);
    IS(SYS(munlockall),0);
    IS(STATUS("VmLck:"),0);
    return 0;
}

/* ---- the stack ---- */
static __attribute__((noinline)) int deep(const char *from,long bytes) {
    volatile char b[1024];
    for (unsigned i=0;i<sizeof b;i+=64) b[i]=(char)i;
    return from-(const char *)b<bytes?deep(from,bytes)+b[bytes&1023]:b[0];
}
static void at_the_end(int s) { (void)s; _exit(77); }
static int stack_of(long kib,unsigned long limit) {   /* 0, or 77 when it did not reach that far */
    pid_t c=fork();
    if (!c) {
        static char alt[16384];
        stack_t ss={.ss_sp=alt,.ss_size=sizeof alt};
        struct sigaction s={.sa_handler=at_the_end,.sa_flags=SA_ONSTACK};
        struct rlimit r={limit,RLIM_INFINITY};
        char here=0;
        alarm(40);
        if (sigaltstack(&ss,NULL) || sigaction(SIGSEGV,&s,NULL) || (limit && setrlimit(RLIMIT_STACK,&r))) _exit(98);
        deep(&here,kib*1024);
        _exit(0);
    }
    int st=-1;
    if (c<=0 || waitpid(c,&st,0)!=c) return -1;
    return WIFEXITED(st)?WEXITSTATUS(st):1000+WTERMSIG(st);
}
static int i_stack(void) {
    struct rlimit r;
    CHECK(!getrlimit(RLIMIT_STACK,&r));
    IS(r.rlim_cur,8*M);
    IS(stack_of(900,0),0);
    IS(stack_of(2000,0),0);
    IS(stack_of(7900,0),0);
    IS(stack_of(8400,0),77);
    IS(stack_of(3000,2*M),77);
    IS(stack_of(40000,64*M),0);
    CHECK(STATUS("VmStk:")<=1024+128);       /* nobody needed more in this process */
    return 0;
}
static int i_gap(void) {     /* it keeps away from what lies below it */
    char here;
    byte *m=AT(((uintptr_t)&here&~(uintptr_t)(PG-1))-4*M);
    IS(map(m,PG,RW,MAP_SHARED|MAP_ANONYMOUS|NOREPLACE,-1,0),m);
    memset(m,5,PG);
    IS(stack_of(2500,0),0);
    IS(stack_of(3500,0),77);
    IS(stack_of(6000,0),77);
    for (int i=0;i<PG;i++) IS(m[i],5);
    return 0;
}

/* ---- limits ---- */
static int limit(int what,unsigned long to) { struct rlimit r={to,RLIM_INFINITY}; return setrlimit(what,&r); }
static int j_space(void) {
    CHECK(!limit(RLIMIT_AS,64*M));
    FAILS(map(0,64*M,PROT_NONE,ANON,-1,0),ENOMEM);
    byte *m=some(40*M);
    CHECK(m);
    FAILS(map(0,30*M,RW,ANON,-1,0),ENOMEM);
    FAILS(SYS(mremap,m,40*M,70*M,MREMAP_MAYMOVE),ENOMEM);
    IS(map(m,40*M,RW,ANON|MAP_FIXED,-1,0),m);    /* in its place: no more than before */
    byte *b=AT(SYS(brk,0));
    IS(SYS(brk,b+30*M),b);
    IS(SYS(munmap,m,20*M),0);
    CHECK(some(30*M));
    CHECK(!limit(RLIMIT_AS,RLIM_INFINITY));
    CHECK(!limit(RLIMIT_DATA,16*M));
    FAILS(map(0,16*M,RW,ANON,-1,0),ENOMEM);
    m=AT(map(0,64*M,PROT_NONE,ANON,-1,0));       /* nobody can put data here yet */
    CHECK(m!=MAP_FAILED);
    FAILS(SYS(mprotect,m,32*M,RW),ENOMEM);
    b=AT(SYS(brk,0));
    IS(SYS(brk,b+32*M),b);
    CHECK(map(0,M,RW,MAP_SHARED|MAP_ANONYMOUS,-1,0)!=-1);
    CHECK(!limit(RLIMIT_DATA,RLIM_INFINITY));
    /* more than the machine has: refused, unless one asks for it that way */
    FAILS(map(0,64*G,RW,ANON,-1,0),ENOMEM);
    CHECK(map(0,64*G,RW,ANON|MAP_NORESERVE,-1,0)!=-1);
    CHECK(map(0,64*G,PROT_NONE,ANON,-1,0)!=-1);
    return 0;
}
static void *sets_limit(void *x) { (void)x; struct rlimit r={33,34}; return (void *)(long)setrlimit(RLIMIT_NPROC,&r); }
static int others_limits(void) {
    struct rlimit r={10,20};
    FAILS(SYS(prlimit64,getppid(),RLIMIT_NPROC,NULL,&r),EPERM);
    CHECK(!setrlimit(RLIMIT_NICE,&(struct rlimit){0,0}));
    FAILS(setrlimit(RLIMIT_NICE,&(struct rlimit){0,1}),EPERM);
    return 0;
}
static int j_limits(void) {
    struct rlimit r={9,9};
    pthread_t t;
    void *x;
    FAILS(SYS(prlimit64,99999,RLIMIT_AS,NULL,&r),ESRCH);
    FAILS(SYS(prlimit64,0,16,NULL,&r),EINVAL);
    FAILS(SYS(prlimit64,0,RLIMIT_AS,NOWHERE,NULL),EFAULT);
    FAILS(SYS(setrlimit,RLIMIT_AS,NULL),EFAULT);
    FAILS(SYS(setrlimit,RLIMIT_AS,&(struct rlimit){20,10}),EINVAL);
    FAILS(SYS(getrlimit,16,&r),EINVAL);
    CHECK(!pthread_create(&t,NULL,sets_limit,NULL) && !pthread_join(t,&x) && !x);
    CHECK(!getrlimit(RLIMIT_NPROC,&r));      /* one process, one set of limits */
    IS(r.rlim_cur,33); IS(r.rlim_max,34);
    struct rlimit w={30,34}, o={0,0};
    CHECK(!prlimit(0,RLIMIT_NPROC,&w,&o));
    IS(o.rlim_cur,33);
    IS(apart(others_limits,1),0);
    return 0;
}

/* ---- files ---- */
static int k_file(void) {
    int f=letters("/tmp/mc.file",12);
    byte *m=AT(map(0,12*PG,PROT_READ,MAP_PRIVATE,f,0)), *n;
    CHECK(f>=0 && m!=MAP_FAILED);
    /* cut into pieces before anybody has looked: each keeps its place in the file */
    IS(SYS(munmap,m+3*PG,PG),0);
    IS(SYS(mprotect,m+6*PG,2*PG,RW),0);
    IS(SYS(munmap,m,PG),0);
    IS(SYS(munmap,m+11*PG,PG),0);
    for (int i=1;i<11;i++) if (i!=3) IS(m[i*PG+7],'a'+i);
    CHECK(NONE_AT(m) && NONE_AT(m+3*PG) && NONE_AT(m+11*PG));
    /* a length that is no whole number of pages shows the whole page */
    n=AT(map(0,PG+100,PROT_READ,MAP_PRIVATE,f,4*PG));
    CHECK(n!=MAP_FAILED);
    IS(n[0],'e'); IS(n[PG+99],'f'); IS(n[PG+200],'f');
    /* what the file got after it was mapped */
    n=AT(map(0,2*PG,PROT_READ,MAP_PRIVATE,f,12*PG));
    CHECK(n!=MAP_FAILED);
    IS(pwrite(f,"new",3,12*PG+10),3);
    IS(n[10],'n'); IS(n[13],0);
    return 0;
}

/* ---- /proc ---- */
struct line { unsigned long lo, hi, off, ino; int column; char perm[5], dev[12], name[128]; };
static struct line now[1200];
static int maps(void) {
    static char b[256*1024];
    int f=open("/proc/self/maps",O_RDONLY), n=0;
    long got=0, r;
    while ((r=read(f,b+got,sizeof b-1-got))>0) got+=r;
    close(f);
    b[got]=0;
    for (char *s=b,*e;*s;s=e+1) {
        e=strchr(s,'\n');
        if (!e || n==(int)(sizeof now/sizeof *now)) return -1;
        *e=0;
        struct line *l=&now[n++];
        l->name[0]=0;
        int k=-1;
        if (sscanf(s,"%lx-%lx %4s %lx %11s %lu%n",&l->lo,&l->hi,l->perm,&l->off,l->dev,&l->ino,&k)<6 || k<0) return -1;
        while (s[k]==' ') k++;
        l->column=k;
        snprintf(l->name,sizeof l->name,"%s",s+k);
    }
    return n;
}
static struct line *line_of(const void *p) {
    int n=maps();
    for (int i=0;i<n;i++) if (now[i].lo<=(uintptr_t)p && (uintptr_t)p<now[i].hi) return &now[i];
    return NULL;
}
static int l_maps(void) {
    char local=0;
    struct stat st;
    int f=letters("/tmp/mc.maps",4);
    CHECK(f>=0 && !fstat(f,&st));
    byte *m=AT(map(0,2*PG,PROT_READ,MAP_PRIVATE,f,PG)), *s=AT(map(0,PG,RW,MAP_SHARED,f,0)), *z=AT(map(0,PG,PROT_NONE,ANON,-1,0));
    byte *b=AT(SYS(brk,0));
    CHECK(m!=MAP_FAILED && s!=MAP_FAILED && z!=MAP_FAILED);
    IS(SYS(brk,b+3*PG),b+3*PG);
    int n=maps();
    CHECK(n>6);
    for (int i=0;i<n;i++) CHECK(now[i].lo<now[i].hi && (!i || now[i-1].hi<=now[i].lo));
    struct line *l=line_of(&local);
    CHECK(l && !strcmp(l->name,"[stack]") && !strcmp(l->perm,"rw-p"));
    l=line_of(b+2*PG);
    CHECK(l && !strcmp(l->name,"[heap]") && !strcmp(l->perm,"rw-p"));
    l=line_of((void *)(uintptr_t)l_maps);
    CHECK(l && !strcmp(l->perm,"r-xp") && strstr(l->name,"/mapcalls") && l->ino);
    l=line_of(m);
    CHECK(l && !strcmp(l->name,"/tmp/mc.maps") && !strcmp(l->perm,"r--p"));
    IS(l->lo,m); IS(l->hi,m+2*PG); IS(l->off,PG); IS(l->ino,st.st_ino); IS(l->column,73);
    l=line_of(s);
    CHECK(l && !strcmp(l->name,"/tmp/mc.maps") && !strcmp(l->perm,"rw-s"));
    l=line_of(z);
    CHECK(l && !strcmp(l->perm,"---p") && !l->ino);
    /* a long list is there to its end */
    byte *a=AT(map(0,800*PG,PROT_NONE,ANON,-1,0));
    CHECK(a!=MAP_FAILED);
    for (int i=0;i<200;i++) IS(SYS(mprotect,a+2*i*PG,PG,PROT_READ),0);
    n=maps();
    CHECK(n>400);
    l=line_of(a+2*199*PG);
    CHECK(l && !strcmp(l->perm,"r--p") && l->hi-l->lo==PG);
    return 0;
}
static int l_sizes(void) {
    struct rusage u;
    long size=STATUS("VmSize:"), rss=STATUS("VmRSS:");
    CHECK(size>0 && rss>0 && rss<=size);
    byte *m=some(32*M);
    CHECK(m);
    IS(STATUS("VmSize:"),size+32*1024);
    CHECK(STATUS("VmRSS:")<rss+256);         /* nobody has touched it */
    memset(m,1,8*M);
    long now_=STATUS("VmRSS:");
    CHECK(now_>=rss+8*1024 && now_<rss+8*1024+256);
    IS(SYS(munmap,m,32*M),0);
    CHECK(STATUS("VmRSS:")<rss+256 && STATUS("VmHWM:")>=rss+8*1024);
    IS(STATUS("VmSize:"),size);
    CHECK(!getrusage(RUSAGE_SELF,&u) && u.ru_maxrss>=rss+8*1024);
    return 0;
}

/* ---- many of them ---- */
static int m_full(void) {   /* the list is full: an error, and nothing is lost */
    enum { MOST=3000 };
    byte *a=AT(map(0,(2L*MOST+8)*PG,PROT_NONE,ANON,-1,0));
    CHECK(a!=MAP_FAILED);
    IS(SYS(munmap,a,(2L*MOST+8)*PG),0);
    byte *t=a+(2L*MOST+2)*PG;                    /* three pages in one */
    IS(map(t,3*PG,RW,ANON|NOREPLACE,-1,0),t);
    t[0]=1; t[PG]=2; t[2*PG]=3;
    int n=0;
    for (;n<MOST;n++) {
        long r=map(a+2L*n*PG,PG,RW,ANON|NOREPLACE,-1,0);
        int e=errno;
        if (r==-1) { IS(e,ENOMEM); break; }
        a[2L*n*PG]=(byte)n;
    }
    CHECK(n>300);
    if (n==MOST) return 0;                       /* (no limit in sight) */
    FAILS(SYS(munmap,t+PG,PG),ENOMEM);
    FAILS(SYS(mprotect,t+PG,PG,PROT_READ),ENOMEM);
    FAILS(SYS(madvise,t+PG,PG,MADV_DONTFORK),EAGAIN);
    for (int i=0;i<3;i++) { CHECK(!touch(t+i*PG,1)); IS(t[i*PG],i+1); }
    for (int i=0;i<n;i++) IS(a[2L*i*PG],(byte)i);
    IS(SYS(munmap,a,PG),0);
    IS(SYS(munmap,t+PG,PG),0);
    CHECK(NONE_AT(t+PG));
    IS(t[0]*10+t[2*PG],13);
    return 0;
}
static int m_join(void) {   /* neighbours that are alike are one */
    enum { N=2000 };
    byte *a=AT(map(0,(long)N*PG,PROT_NONE,ANON,-1,0));
    CHECK(a!=MAP_FAILED);
    IS(SYS(munmap,a,(long)N*PG),0);
    for (int i=0;i<N;i++) { IS(map(a+(long)i*PG,PG,RW,ANON|NOREPLACE,-1,0),a+(long)i*PG); a[(long)i*PG]=(byte)i; }
    int n=maps();
    CHECK(n>0 && n<40);
    for (int i=0;i<100;i++) IS(SYS(mprotect,a+2L*i*PG,PG,PROT_READ),0);
    IS(maps(),n+199);
    IS(SYS(mprotect,a,200L*PG,RW),0);
    IS(maps(),n);
    for (int i=0;i<N;i++) IS(a[(long)i*PG],(byte)i);
    return 0;
}
static int m_tables(void) { /* what an address space took for them comes back */
    long before=number_in("/proc/meminfo","MemFree:");
    byte *a=AT(map(0,64*G,PROT_NONE,ANON|MAP_NORESERVE,-1,0));
    CHECK(before>0 && a!=MAP_FAILED);
    IS(SYS(munmap,a,64*G),0);
    for (long i=0;i<2000;i++) {
        byte *m=a+i*16*M;
        IS(map(m,16*M,RW,ANON|NOREPLACE,-1,0),m);
        for (int k=0;k<8;k++) m[k*2*M]=1;
        IS(SYS(munmap,m,16*M),0);
    }
    long lost=before-number_in("/proc/meminfo","MemFree:");
    printf("    2000 rounds: %ld KiB less\n",lost);
    CHECK(lost<2048);
    return 0;
}

/* ---- System V segments ---- */
static int n_segment(void) {
    int id=shmget(IPC_PRIVATE,3*PG,0600|IPC_CREAT);
    byte *spot=some(8*PG);
    CHECK(id>=0 && spot);
    spot[0]=1;
    FAILS(SYS(shmat,9999,0,0),EINVAL);
    FAILS(SYS(shmat,id,spot+100,0),EINVAL);
    FAILS(SYS(shmat,id,spot,0),EINVAL);              /* something is there */
    FAILS(SYS(shmat,id,0,SHM_REMAP),EINVAL);
    CHECK(SYS(shmat,id,BEYOND,0)==-1);
    IS(spot[0],1);
    IS(SYS(shmat,id,spot+PG+100,SHM_RND|SHM_REMAP),spot+PG);
    IS(spot[PG],0);
    byte *m=AT(SYS(shmat,id,0,0)), *r=AT(SYS(shmat,id,0,SHM_RDONLY));
    CHECK(m!=MAP_FAILED && r!=MAP_FAILED);
    m[2*PG]=6;
    IS(r[2*PG],6); IS(spot[3*PG],6);
    CHECK(READ_ONLY(r));
    FAILS(SYS(mprotect,r,PG,RW),EACCES);
    FAILS(SYS(shmdt,spot),EINVAL);
    FAILS(SYS(shmdt,m+PG),EINVAL);
    FAILS(SYS(shmdt,m+1),EINVAL);
    IS(SYS(mprotect,m+PG,PG,PROT_READ),0);           /* in three pieces now */
    IS(SYS(shmdt,m),0);
    for (int i=0;i<3;i++) CHECK(NONE_AT(m+i*PG));
    FAILS(SYS(shmdt,m),EINVAL);
    IS(r[2*PG],6);
    IS(SYS(shmdt,r),0);
    IS(SYS(shmdt,spot+PG),0);
    CHECK(NONE_AT(spot+PG));
    IS(spot[0],1);
    IS(shmctl(id,IPC_RMID,NULL),0);
    FAILS(shmctl(id,IPC_RMID,NULL),EINVAL);
    /* shared memory without a name has no number either */
    byte *s=AT(map(0,PG,RW,MAP_SHARED|MAP_ANONYMOUS,-1,0));
    CHECK(s!=MAP_FAILED);
    s[0]=7;
    for (int i=0;i<64;i++) {
        long at=SYS(shmat,i,0,SHM_RDONLY);
        if (at!=-1) { CHECK(*AT(at)!=7); SYS(shmdt,at); }
    }
    return 0;
}

/* ---- memory.max ---- */
#define GROUP "/sys/fs/cgroup/mapcalls"
static int put(const char *path,const char *text) {
    int f=open(path,O_WRONLY|O_CREAT|O_TRUNC,0644), n=(int)strlen(text), ok=f>=0 && write(f,text,n)==n;
    if (f>=0) close(f);
    return ok;
}
static int in_group(void) {
    char me[16];
    snprintf(me,sizeof me,"%d",getpid());
    CHECK(put(GROUP "/cgroup.procs",me));
    for (int i=0;i<12;i++) {                         /* 24 MiB in all, 2 at a time */
        byte *m=some(2*M);
        CHECK(m);
        memset(m,1,2*M);
        if (i&1) IS(SYS(munmap,m,2*M),0);
        else { IS(SYS(madvise,m,2*M,MADV_DONTNEED),0); IS(SYS(munmap,m,2*M),0); }
    }
    for (int i=0;i<6;i++) {                          /* and what children had goes with them */
        pid_t c=fork();
        if (!c) { byte *m=some(2*M); if (!m) _exit(1); memset(m,1,2*M); _exit(0); }
        int st=-1;
        CHECK(waitpid(c,&st,0)==c);
        IS(st,0);
    }
    return 0;
}
static int o_group(void) {
    mkdir(GROUP,0755);
    CHECK(put(GROUP "/memory.max","6291456"));
    IS(apart(in_group,0),0);
    IS(apart(in_group,0),0);
    return 0;
}

/* ---- whatever is done over and over, and by several at once ---- */
static int p_again(void) {  /* the same page, given back and touched again as often as one likes */
    byte *last=NULL;
    int same=0;
    for (int i=0;i<6000;i++) {
        byte *m=some(PG);
        CHECK(m);
        same+=m==last;
        IS(m[0],0);
        m[0]=1;
        IS(SYS(munmap,m,PG),0);
        last=m;
    }
    byte *b=AT(((uintptr_t)SYS(brk,0)+PG-1)&-(uintptr_t)PG);
    for (int i=0;i<6000;i++) {
        IS(SYS(brk,b+PG),b+PG);
        IS(b[0],0);
        b[0]=1;
        IS(SYS(brk,b),b);
    }
    printf("    %d of 6000 times the same place\n",same);
    return 0;
}
static int number, reads, writes;
static volatile int enough;
static void *renames(void *x) {
    (void)x;
    while (!enough) { dup2(writes,number); dup2(reads,number); }
    return NULL;
}
static int p_number(void) { /* the file that is mapped is the one whose mode was asked for */
    int a=letters("/tmp/mc.reads",1), got=0;
    long until;
    pthread_t t;
    writes=letters("/tmp/mc.writes",1);
    CHECK(a>=0 && writes>=0 && pwrite(writes,"b",1,0)==1);
    reads=open("/tmp/mc.reads",O_RDONLY);
    number=dup(reads);
    CHECK(reads>=0 && number>=0 && !pthread_create(&t,NULL,renames,NULL));
    for (until=now_ms()+1500;now_ms()<until;) {
        byte *m=AT(map(0,PG,RW,MAP_SHARED,number,0));
        if (m==MAP_FAILED) { int e=errno; IS(e,EACCES); continue; }
        IS(m[0],'b');
        IS(SYS(munmap,m,PG),0);
        got++;
    }
    enough=1;
    CHECK(!pthread_join(t,NULL));
    printf("    mapped %d times\n",got);
    return 0;
}
static int p_lock_moves(void) { /* with the pages, and is counted once */
    enum { N=8 };
    byte *m=some(N*PG);
    long before=STATUS("VmLck:");
    CHECK(m);
    memset(m,7,N*PG);
    IS(SYS(mlock,m,N*PG),0);
    IS(STATUS("VmLck:"),before+N*4);
    FAILS(SYS(madvise,m,N*PG,MADV_DONTNEED),EINVAL);
    byte *n=AT(SYS(mremap,m,N*PG,N*PG,MREMAP_MAYMOVE|DONTUNMAP,0));
    CHECK(n!=MAP_FAILED && n!=m);
    IS(STATUS("VmLck:"),before+N*4);
    IS(SYS(madvise,m,N*PG,MADV_DONTNEED),0);
    FAILS(SYS(madvise,n,N*PG,MADV_DONTNEED),EINVAL);
    IS(n[0]*10+m[0],70);
    return 0;
}
static int p_pieces(void) {  /* shared memory is one mapping again when its pieces are alike; a segment that is counted (shm_nattch) stays in pieces */
    enum { N=200 };
    int id=shmget(IPC_PRIVATE,N*PG,0600);
    byte *s=AT(map(0,N*PG,RW,MAP_SHARED|MAP_ANONYMOUS,-1,0)), *g=AT(shmat(id,NULL,0));
    CHECK(s!=MAP_FAILED && id>=0 && g!=AT(-1) && !shmctl(id,IPC_RMID,NULL));
    for (int i=0;i<N;i++) s[i*PG]=g[i*PG]=(byte)(i+1);
    int n=maps();
    CHECK(n>0);
    for (int round=0;round<4;round++) for (int how=0;how<2;how++) for (int i=0;i<N;i+=2) {
        IS(SYS(mprotect,s+i*PG,PG,how?RW:PROT_NONE),0);
        IS(SYS(mprotect,g+i*PG,PG,how?RW:PROT_READ),0);
    }
    IS(maps(),n+N-1);
    for (int i=0;i<N;i++) { IS(s[i*PG],(byte)(i+1)); IS(g[i*PG],(byte)(i+1)); }
    IS(shmdt(g),0);
    CHECK(NONE_AT(g) && NONE_AT(g+(N-1)*PG));
    return 0;
}

static int total, bad;
static const struct { const char *name; int (*fn)(void); } cases[] = {
#define ONE(f) {#f,f}
    ONE(a_map), ONE(a_zero), ONE(a_fixed), ONE(a_populate), ONE(b_unmap), ONE(c_protect), ONE(d_refuse), ONE(d_move),
    ONE(d_shared), ONE(e_brk), ONE(f_advice), ONE(f_fork), ONE(g_present), ONE(h_lock), ONE(i_stack), ONE(i_gap),
    ONE(j_space), ONE(j_limits), ONE(k_file), ONE(l_maps), ONE(l_sizes), ONE(m_full), ONE(m_join), ONE(m_tables),
    ONE(n_segment), ONE(o_group), ONE(p_again), ONE(p_number), ONE(p_lock_moves), ONE(p_pieces),
};
int main(int argc,char **argv) {
    setvbuf(stdout,NULL,_IONBF,0);
    for (unsigned k=0;k<sizeof cases/sizeof *cases;k++) {
        if (argc>1 && strcmp(argv[1],cases[k].name)) continue;
        const long t=now_ms();
        pid_t c=fork();
        if (!c) { alarm(60); _exit(cases[k].fn()); }
        int st=-1;
        int ok=c>0 && waitpid(c,&st,0)==c && WIFEXITED(st) && !WEXITSTATUS(st);
        printf("  %s %s status=%x ms=%ld\n",cases[k].name,ok?"ok":"WRONG",st,now_ms()-t);
        total++; bad+=!ok;
    }
    printf("MAPCALLS %s cases=%d failures=%d\n",bad?"FAIL":"PASS",total,bad);
    return !!bad;
}
