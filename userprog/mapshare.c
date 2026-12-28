/* What several mappings have in common: a file, a program, memory without a file.
 * What one of them stores is there for the others, for read() and for the file;
 * what write() and ftruncate() do is there for all of them; where a file ends,
 * nobody can look. Every case but the last few runs on tmpfs and on the disk.
 * Each runs in its own process under its own alarm.
 *   mapshare [case]      one case only
 * Success marker: MAPSHARE PASS. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <elf.h>
#include <linux/futex.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/shm.h>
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

enum { PG=4096 };
#define M (1024UL*1024UL)
#define RW (PROT_READ|PROT_WRITE)
typedef unsigned char byte;

static const char *dir;                 /* where the files of this round are */
static char where[2][64];               /* the names of the last two of them */
static int turn;

static byte letter(long page) { return (byte)('a'+page%26); }

/* A new file of so many pages, each full of its letter. */
static int file_of(long pages) {
    byte page[PG];
    char *name=where[turn^=1];
    snprintf(name,sizeof where[0],"%s/mapshare.%d",dir,turn);
    unlink(name);
    int f=open(name,O_CREAT|O_EXCL|O_RDWR,0644);
    for (long i=0;f>=0 && i<pages;i++) {
        memset(page,letter(i),PG);
        if (write(f,page,PG)!=PG) { printf("    no room for page %ld errno=%d\n",i,errno); return -1; }
    }
    return f;
}
static byte *shared(int f,long pages) {
    byte *m=mmap(0,pages*PG,RW,MAP_SHARED,f,0);
    return m==MAP_FAILED?NULL:m;
}
static byte *looked_at(int f,long pages,int how) {
    byte *m=mmap(0,pages*PG,PROT_READ,how,f,0);
    return m==MAP_FAILED?NULL:m;
}
static int in_file(int f,long at) { byte c; return pread(f,&c,1,at)==1?c:-1; }
static int put(int f,long at,byte c) { return pwrite(f,&c,1,at)==1; }

/* 0, or the signal that reading (writing) this byte ends in, and its si_code. */
static sigjmp_buf back;
static volatile int code;
static void on_touch(int s,siginfo_t *i,void *u) { (void)u; code=i->si_code; siglongjmp(back,s); }
static int touch(volatile byte *p,int store) {
    struct sigaction a={.sa_sigaction=on_touch,.sa_flags=SA_SIGINFO};
    sigaction(SIGSEGV,&a,0);
    sigaction(SIGBUS,&a,0);
    int s=sigsetjmp(back,1);
    if (s==0) { if (store) *p=*p; else (void)*p; }
    signal(SIGSEGV,SIG_DFL);
    signal(SIGBUS,SIG_DFL);
    return s;
}
static int no_page(volatile byte *p) { return touch(p,0)==SIGBUS && code==BUS_ADRERR; }

/* 1 when the child ended with 0. */
static int well(pid_t k) { int st; return waitpid(k,&st,0)==k && WIFEXITED(st) && WEXITSTATUS(st)==0; }

/* Two processes that take turns: say() lets the other one go on, hear() waits. */
static int up[2], down[2];
static int lines(void) { return pipe(up)==0 && pipe(down)==0; }
static void say(int parent) { if (write(parent?down[1]:up[1],"x",1)!=1) _exit(9); }
static void hear(int parent) { char c; if (read(parent?up[0]:down[0],&c,1)!=1) _exit(8); }

/* ---- one file, looked at from several sides ---- */

static int stores(void) {
    int f=file_of(4);
    CHECK(f>=0 && lines());
    int again=open(where[turn],O_RDONLY);
    byte *w=shared(f,4), *r=looked_at(again,4,MAP_SHARED), *p=looked_at(again,4,MAP_PRIVATE);
    CHECK(again>=0 && w && r && p);
    IS(r[0],'a');                          /* it has been looked at, and then changes */
    IS(p[0],'a');
    w[0]='0';
    w[PG]='1';
    IS(r[0],'0');
    IS(r[PG],'1');
    IS(p[0],'0');                          /* a private one that never stored there */
    IS(p[PG],'1');
    IS(in_file(again,0),'0');
    IS(in_file(again,PG),'1');
    IS(in_file(again,PG+1),'b');
    pid_t k=fork();
    if (k==0) {                            /* somebody who opens and maps it on his own */
        int g=open(where[turn],O_RDWR);
        byte *m=shared(g,4);
        if (!m || m[0]!='0') _exit(1);
        say(0); hear(0);
        if (m[0]!='2' || m[3*PG]!='3') _exit(2);
        m[2*PG]='4';
        say(0); hear(0);
        _exit(0);
    }
    hear(1); w[0]='2'; w[3*PG]='3'; say(1);
    hear(1);
    IS(w[2*PG],'4');
    IS(in_file(f,2*PG),'4');
    say(1);
    CHECK(well(k));
    IS(w[2*PG],'4');
    return 0;
}

static int writes(void) {
    int f=file_of(4);
    CHECK(f>=0);
    byte *w=shared(f,4), *p=mmap(0,4*PG,RW,MAP_PRIVATE,f,0);
    CHECK(w && p!=MAP_FAILED);
    IS(w[0]+p[0],2*'a');
    CHECK(put(f,0,'1') && put(f,PG,'2'));  /* a page that was looked at, and one that was not */
    IS(w[0],'1');
    IS(p[0],'1');
    IS(w[PG],'2');
    IS(p[PG],'2');
    w[2*PG+10]='3';                        /* a store, and a write() next to it */
    CHECK(put(f,2*PG+11,'4'));
    IS(w[2*PG+10],'3');
    IS(w[2*PG+11],'4');
    IS(in_file(f,2*PG+10),'3');
    IS(in_file(f,2*PG+11),'4');
    byte two[PG];                          /* across the border of two pages */
    memset(two,'5',PG);
    IS(pwrite(f,two,PG,2*PG+PG/2),PG);
    IS(w[2*PG+10],'3');
    IS(w[2*PG+PG/2-1],'c');
    IS(w[2*PG+PG/2],'5');
    IS(w[3*PG+PG/2-1],'5');
    IS(w[3*PG+PG/2],'d');
    byte got[2*PG];                        /* one read() over what is new and what is old */
    IS(pread(f,got,2*PG,2*PG),2*PG);
    IS(memcmp(got,w+2*PG,2*PG),0);
    /* An own copy is one's own, but only of the page that was stored to. */
    p[0]='6';
    IS(w[0],'1');
    IS(in_file(f,0),'1');
    CHECK(put(f,0,'7') && put(f,3*PG,'8'));
    IS(p[0],'6');
    IS(p[3*PG],'8');
    return 0;
}

static int ends(void) {
    int f=file_of(2);
    CHECK(f>=0);
    IS(ftruncate(f,PG+100),0);
    byte *w=shared(f,4), *p=mmap(0,4*PG,RW,MAP_PRIVATE,f,0);
    CHECK(w && p!=MAP_FAILED);
    IS(w[PG+99],'b');                      /* the rest of the last page is zeros ... */
    IS(w[PG+100]+w[2*PG-1]+p[PG+100],0);
    CHECK(no_page(w+2*PG));                /* ... and behind it there is nothing */
    CHECK(no_page(p+2*PG));
    IS(touch(p+2*PG,1),SIGBUS);
    IS(touch(w+3*PG,1),SIGBUS);
    w[PG+200]='x';                         /* nothing that is stored there is in the file */
    IS(in_file(f,PG+200),-1);
    struct stat st;
    IS(fstat(f,&st),0);
    IS(st.st_size,PG+100);
    CHECK(put(f,3*PG,'n'));                /* the file gets longer: the mapping has it */
    IS(w[3*PG],'n');
    IS(p[3*PG],'n');
    IS(w[2*PG],0);
    IS(w[PG+200],0);
    IS(in_file(f,PG+200),0);
    w[2*PG]='o';
    IS(in_file(f,2*PG),'o');
    return 0;
}

static int shrinks(void) {
    int f=file_of(4);
    CHECK(f>=0);
    byte *w=shared(f,4), *p=mmap(0,4*PG,RW,MAP_PRIVATE,f,0);
    CHECK(w && p!=MAP_FAILED);
    for (int i=0;i<4;i++) { w[i*PG]='0'; p[i*PG+1]='1'; } /* everybody has all of it, and copies */
    IS(ftruncate(f,PG+10),0);
    IS(w[PG]+w[PG+9],'0'+'b');
    IS(w[PG+10],0);
    CHECK(no_page(w+2*PG) && no_page(w+3*PG));
    CHECK(no_page(p+2*PG) && no_page(p+3*PG));
    IS(p[1],'1');
    IS(ftruncate(f,4*PG),0);               /* and back: what was there is not */
    IS(w[2*PG]+w[3*PG]+w[PG+10],0);
    IS(p[2*PG]+p[2*PG+1],0);
    w[3*PG]='2';
    IS(in_file(f,3*PG),'2');
    int g=open(where[turn],O_RDWR|O_TRUNC);
    CHECK(g>=0);
    CHECK(no_page(w) && no_page(p+PG));
    CHECK(put(g,0,'3'));
    IS(w[0],'3');
    IS(w[1],0);
    IS(p[0],'3');
    return 0;
}

/* What was stored is in the file when nobody maps it any more. */
static int kept(void) {
    enum { N=600 };                        /* pages; there used to be 512 in all */
    int f=file_of(N);
    CHECK(f>=0);
    byte *w=shared(f,N);
    CHECK(w);
    for (int i=0;i<N;i++) w[i*PG+i]='0';
    IS(msync(w,N*PG,MS_SYNC),0);
    IS(munmap(w,N*PG),0);
    for (int i=0;i<N;i++) IS(in_file(f,i*PG+i),'0');
    IS(in_file(f,1),'a');
    pid_t k=fork();                        /* one that is killed */
    if (k==0) {
        w=shared(f,N);
        for (int i=0;w && i<N;i+=2) w[i*PG+i]='1';
        raise(SIGKILL);
    }
    int st;
    IS(waitpid(k,&st,0),k);
    CHECK(WIFSIGNALED(st) && WTERMSIG(st)==SIGKILL);
    for (int i=0;i<N;i++) IS(in_file(f,i*PG+i),i%2?'0':'1');
    k=fork();                              /* one that becomes another program */
    if (k==0) {
        w=shared(f,N);
        if (w) w[5]='2';
        execl("/bin/busybox","true",(char *)0);
        _exit(1);
    }
    CHECK(well(k));
    IS(in_file(f,5),'2');
    w=shared(f,N);
    CHECK(w);
    w[7]='3';
    IS(fsync(f),0);
    IS(fdatasync(f),0);
    IS(syscall(SYS_sync_file_range,f,0,PG,7),0);
    IS(syncfs(f),0);
    sync();
    w[8]='4';
    IS(in_file(f,7),'3');
    IS(in_file(f,8),'4');
    /* Of a file without a name there is a copy as well. */
    IS(unlink(where[turn]),0);
    w[9]='5';
    IS(in_file(f,9),'5');
    IS(close(f),0);
    IS(w[9],'5');
    IS(w[(N-1)*PG+1],letter(N-1));
    int p[2];
    CHECK(pipe(p)==0);
    FAILS(fsync(p[0]),EINVAL);
    FAILS(syscall(SYS_sync_file_range,p[0],0,PG,7),ESPIPE);
    FAILS(fsync(200),EBADF);
    FAILS(syncfs(200),EBADF);
    return 0;
}

static int forks(void) {
    int f=file_of(2);
    CHECK(f>=0 && lines());
    byte *w=shared(f,2), *p=mmap(0,2*PG,RW,MAP_PRIVATE,f,0);
    CHECK(w && p!=MAP_FAILED);
    p[0]='1';
    pid_t k=fork();
    if (k==0) {
        if (p[0]!='1' || p[PG]!='b') _exit(1);
        p[0]='2'; w[0]='3';
        say(0); hear(0);
        if (p[0]!='2' || p[PG]!='5' || w[PG]!='5') _exit(2);
        _exit(0);
    }
    hear(1);
    IS(p[0],'1');
    IS(w[0],'3');
    w[PG]='5';
    say(1);
    CHECK(well(k));
    IS(p[0],'1');
    IS(p[PG],'5');
    IS(in_file(f,0),'3');
    return 0;
}

static int changes(void) {
    int f=file_of(6);
    CHECK(f>=0);
    byte *w=looked_at(f,2,MAP_SHARED);     /* to be read, then to be written */
    CHECK(w);
    IS(w[0],'a');
    IS(touch(w,1),SIGSEGV);
    IS(mprotect(w,PG,RW),0);
    w[0]='0';
    IS(in_file(f,0),'0');
    IS(touch(w+PG,1),SIGSEGV);
    IS(mprotect(w,2*PG,RW),0);
    byte *more=mremap(w,2*PG,6*PG,MREMAP_MAYMOVE); /* over more of the file */
    CHECK(more!=MAP_FAILED);
    IS(more[0],'0');
    IS(more[5*PG],'f');
    more[5*PG]='1';
    IS(in_file(f,5*PG),'1');
    byte *twin=mremap(more+PG,0,3*PG,MREMAP_MAYMOVE); /* a second one of the same */
    CHECK(twin!=MAP_FAILED);
    IS(twin[0],'b');
    twin[2*PG]='2';
    IS(more[3*PG],'2');
    IS(munmap(more,6*PG),0);
    IS(twin[2*PG],'2');
    IS(madvise(twin,3*PG,MADV_DONTNEED),0); /* gives back the entries, not the bytes */
    IS(twin[2*PG],'2');
    byte *p=mmap(0,2*PG,RW,MAP_PRIVATE,f,PG);
    CHECK(p!=MAP_FAILED);
    p[PG]='3';
    IS(madvise(p,2*PG,MADV_DONTNEED),0);   /* of a private one it is the file again */
    IS(p[PG],'c');
    byte there[2]={0,0};
    IS(mincore(p,2*PG,there),0);
    IS((there[0]&1)+(there[1]&1),2);
    return 0;
}

/* read() into what is mapped of another file, write() from what is mapped of the
 * same one, none of it in memory yet: a kernel that asks for the locks in two
 * different orders stands still here. */
static int crossing(void) {
    enum { N=48, ROUNDS=25 };
    int f[2]={file_of(N),file_of(N)};
    CHECK(f[0]>=0 && f[1]>=0);
    pid_t k[4];
    for (int i=0;i<4;i++) if ((k[i]=fork())==0) {
        int from=f[i&1], to=i<2?f[!(i&1)]:from;
        for (int r=0;r<ROUNDS;r++) {
            byte *m=shared(to,N);
            if (!m) _exit(1);
            if (i<2) { if (pread(from,m,N*PG,0)!=N*PG) _exit(2); }
            else if (pwrite(to,m,N*PG,0)!=N*PG) _exit(3);
            if (munmap(m,N*PG)) _exit(4);
        }
        _exit(0);
    }
    for (int i=0;i<4;i++) CHECK(well(k[i]));
    for (int i=0;i<2;i++) for (int n=0;n<N;n++) IS(in_file(f[i],n*PG+77),letter(n));
    return 0;
}

/* Nothing that is stored while the page is being written to the file gets lost. */
static int counts(void) {
    enum { WHO=3, EACH=30000 };
    int f=file_of(1);
    CHECK(f>=0 && ftruncate(f,0)==0 && ftruncate(f,PG)==0);
    pid_t k[WHO];
    for (int i=0;i<WHO;i++) if ((k[i]=fork())==0) {
        unsigned *n=(unsigned *)shared(f,1);
        for (int j=0;n && j<EACH;j++) __atomic_fetch_add(n,1,__ATOMIC_RELAXED);
        _exit(n==NULL);
    }
    unsigned *n=(unsigned *)shared(f,1), last=0, now=0;
    CHECK(n);
    for (int i=0;i<60;i++) {
        IS(msync(n,PG,MS_SYNC),0);
        IS(pread(f,&now,4,0),4);
        CHECK(now>=last);
        last=now;
    }
    for (int i=0;i<WHO;i++) CHECK(well(k[i]));
    IS(*n,WHO*EACH);
    IS(munmap(n,PG),0);
    IS(pread(f,&now,4,0),4);
    IS(now,WHO*EACH);
    return 0;
}

/* A word that two processes wait on by different addresses, in a page nobody has
 * looked at; and a signal whose stack is such a page. */
static volatile sig_atomic_t on_it;
static byte *stack;
static void lies(int s) { byte here; (void)s; on_it=&here>=stack && &here<stack+8*PG; }
static int waits(void) {
    int f=file_of(12);
    CHECK(f>=0 && ftruncate(f,0)==0 && ftruncate(f,12*PG)==0);
    pid_t k=fork();
    if (k==0) {
        int *word=(int *)shared(f,1);
        struct timespec t={10,0};
        if (!word) _exit(1);
        while (__atomic_load_n(word,__ATOMIC_ACQUIRE)==0)
            if (syscall(SYS_futex,word,FUTEX_WAIT,0,&t,0,0)==-1 && errno==ETIMEDOUT) _exit(2);
        _exit(0);
    }
    int *word=(int *)shared(f,1);
    CHECK(word);
    usleep(100000);
    __atomic_store_n(word,1,__ATOMIC_RELEASE);
    IS(syscall(SYS_futex,word,FUTEX_WAKE,1,0,0,0),1);
    CHECK(well(k));
    stack=mmap(0,8*PG,RW,MAP_SHARED,f,4*PG);
    CHECK(stack!=MAP_FAILED);
    stack_t s={.ss_sp=stack,.ss_size=8*PG};
    struct sigaction a={.sa_handler=lies,.sa_flags=SA_ONSTACK};
    IS(sigaltstack(&s,0),0);
    IS(sigaction(SIGUSR1,&a,0),0);
    raise(SIGUSR1);
    IS(on_it,1);
    return 0;
}

/* ---- programs ---- */

/* The program of the next case: the sum of a byte 5 MiB into its file, one behind
 * what its file has of that segment, and one in a page of which the file has none. */
__asm__(".pushsection .rodata\n.balign 4\n"
        "program: mov x1,#0x900000\n ldrb w0,[x1]\n add x3,x1,#0x1000\n ldrb w2,[x3,#0x234]\n"
        " add w0,w0,w2\n add x3,x1,#0x3000\n ldrb w2,[x3]\n add w0,w0,w2\n strb w0,[x3]\n"
        " mov x8,#93\n svc #0\nprogram_end:\n.popsection\n");
extern const char program[], program_end[];

static int build(const char *name) {
    struct { Elf64_Ehdr e; Elf64_Phdr p[2]; } h;
    memset(&h,0,sizeof h);
    memcpy(h.e.e_ident,ELFMAG,SELFMAG);
    h.e.e_ident[EI_CLASS]=ELFCLASS64;
    h.e.e_ident[EI_DATA]=ELFDATA2LSB;
    h.e.e_ident[EI_VERSION]=EV_CURRENT;
    h.e.e_type=ET_EXEC;
    h.e.e_machine=EM_AARCH64;
    h.e.e_version=EV_CURRENT;
    h.e.e_entry=0x400200;
    h.e.e_phoff=sizeof h.e;
    h.e.e_ehsize=sizeof h.e;
    h.e.e_phentsize=sizeof h.p[0];
    h.e.e_phnum=2;
    h.p[0]=(Elf64_Phdr){PT_LOAD,PF_R|PF_X,0,0x400000,0x400000,0x1000,0x1000,0x1000};
    h.p[1]=(Elf64_Phdr){PT_LOAD,PF_R|PF_W,5*M,0x900000,0x900000,0x1234,0x4000,0x1000};
    unlink(name);
    int f=open(name,O_CREAT|O_EXCL|O_RDWR,0755);
    if (f<0 || pwrite(f,&h,sizeof h,0)!=sizeof h) return -1;
    if (pwrite(f,program,program_end-program,0x200)!=program_end-program) return -1;
    if (!put(f,5*M,42) || !put(f,5*M+0x1234,99)) return -1; /* 99 is not the program's */
    return f;
}
static int run(const char *name) {
    int st;
    pid_t k=fork();
    if (k==0) { execl(name,name,(char *)0); _exit(errno==ETXTBSY?201:202); }
    return waitpid(k,&st,0)==k && WIFEXITED(st)?WEXITSTATUS(st):-1;
}
static int programs(void) {
    char name[64], copy[64];
    snprintf(name,sizeof name,"%s/mapshare.x",dir);
    snprintf(copy,sizeof copy,"%s/mapshare.sleep",dir);
    int f=build(name);
    CHECK(f>=0);
    IS(run(name),201);                     /* not while somebody may write it */
    close(f);
    IS(run(name),42);
    IS(run(name),42);                      /* what it stored was its own */
    f=open(name,O_RDWR);
    CHECK(f>=0 && put(f,5*M,43));
    close(f);
    IS(run(name),43);
    /* One that is running can be looked at, removed and replaced, but not written. */
    unlink(copy);
    int from=open("/bin/busybox",O_RDONLY), to=open(copy,O_CREAT|O_EXCL|O_WRONLY,0755);
    CHECK(from>=0 && to>=0);
    static byte b[65536];
    for (ssize_t n;(n=read(from,b,sizeof b))>0;) CHECK(write(to,b,(size_t)n)==n);
    close(to);
    CHECK(lines());
    pid_t k=fork();
    if (k==0) {
        dup2(down[0],0);
        dup2(up[1],1);
        execl(copy,"cat",(char *)0);
        _exit(1);
    }
    say(1);                                /* it answers, and waits for more */
    hear(1);
    FAILS(open(copy,O_WRONLY),ETXTBSY);
    FAILS(open(copy,O_RDWR),ETXTBSY);
    FAILS(open(copy,O_WRONLY|O_TRUNC),ETXTBSY);
    FAILS(truncate(copy,0),ETXTBSY);
    int r=open(copy,O_RDONLY);
    CHECK(r>=0);
    IS(in_file(r,1),'E');
    IS(unlink(copy),0);
    to=open(copy,O_CREAT|O_EXCL|O_WRONLY,0755);
    CHECK(to>=0);
    close(to);
    say(1);                                /* and runs on */
    hear(1);
    IS(kill(k,SIGKILL),0);
    IS(waitpid(k,0,0),k);
    unlink(copy);
    unlink(name);
    return 0;
}

/* ---- memory without a file ---- */

static int large(void) {
    enum { N=16384 };                      /* 64 MiB; there used to be 8 for all */
    unsigned *m=mmap(0,N*4096UL,RW,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    CHECK(m!=MAP_FAILED);
    pid_t k=fork();
    if (k==0) {
        for (unsigned i=0;i<N;i++) m[i*1024UL]=i+1;
        _exit(0);
    }
    CHECK(well(k));
    for (unsigned i=0;i<N;i++) IS(m[i*1024UL],i+1);
    IS(munmap(m,N*4096UL),0);
    return 0;
}
static int segments(void) {
    enum { SIZE=48*1024*1024 };
    int id=shmget(IPC_PRIVATE,SIZE,IPC_CREAT|0600);
    CHECK(id>=0);
    byte *a=shmat(id,0,0), *b=shmat(id,0,SHM_RDONLY);
    CHECK(a!=(void *)-1 && b!=(void *)-1);
    a[SIZE-1]='1';
    IS(b[SIZE-1],'1');
    IS(b[0],0);
    IS(shmctl(id,IPC_RMID,0),0);
    IS(shmdt(b),0);
    pid_t k=fork();
    if (k==0) { a[SIZE/2]='2'; _exit(a[SIZE-1]!='1'); }
    CHECK(well(k));
    IS(a[SIZE/2],'2');
    IS(shmdt(a),0);
    FAILS(shmat(id,0,0),EINVAL);
    return 0;
}
static int nameless(void) {
    int f=(int)syscall(SYS_memfd_create,"mapshare",1);
    CHECK(f>=0);
    IS(fcntl(f,F_GETFD),FD_CLOEXEC);
    struct stat st;
    IS(fstat(f,&st),0);
    IS(st.st_nlink,0);
    IS(ftruncate(f,3*PG),0);
    byte *w=shared(f,3), *r=looked_at(f,3,MAP_SHARED);
    CHECK(w && r);
    w[2*PG]='1';
    IS(r[2*PG],'1');
    pid_t k=fork();
    if (k==0) { byte *m=shared(f,3); if (m) m[PG]='2'; _exit(!m || m[2*PG]!='1'); }
    CHECK(well(k));
    IS(r[PG],'2');
    IS(close(f),0);
    IS(r[PG],'2');
    return 0;
}
/* How /proc shows it: shared or private, which file, which part of it. */
static int shown(void) {
    dir="/tmp";
    int f=file_of(3);
    struct stat st;
    CHECK(f>=0 && fstat(f,&st)==0);
    byte *w=mmap(0,PG,RW,MAP_SHARED,f,2*PG), *p=looked_at(f,3,MAP_PRIVATE);
    CHECK(w!=MAP_FAILED && p);
    FILE *m=fopen("/proc/self/maps","r");
    CHECK(m);
    char line[400];
    int seen=0;
    while (fgets(line,sizeof line,m)) {
        unsigned long lo,hi,off,ino;
        char how[8], name[200]="";
        if (sscanf(line,"%lx-%lx %7s %lx %*s %lu %199s",&lo,&hi,how,&off,&ino,name)<5) continue;
        if (lo==(unsigned long)w && !strcmp(how,"rw-s") && off==2*PG && ino==st.st_ino && !strcmp(name,where[turn])) seen|=1;
        if (lo==(unsigned long)p && !strcmp(how,"r--p") && off==0 && ino==st.st_ino && !strcmp(name,where[turn])) seen|=2;
    }
    fclose(m);
    IS(seen,3);
    return 0;
}

/* A debugger may store where the program itself may not: into a copy if the mapping is
 * private, and not at all if it is shared. */
static int debugged(void) {
    int f=file_of(1), st;
    CHECK(f>=0);
    volatile byte *s=looked_at(f,1,MAP_SHARED), *p=looked_at(f,1,MAP_PRIVATE);
    CHECK(s && p);
    IS(s[0],letter(0)); IS(p[0],letter(0));
    pid_t k=fork();
    CHECK(k>=0);
    if (k==0) { ptrace(PTRACE_TRACEME,0,0,0); raise(SIGSTOP); _exit(p[0]!='Z' || s[0]!=letter(0)); }
    CHECK(waitpid(k,&st,0)==k && WIFSTOPPED(st));
    errno=0;
    long w=ptrace(PTRACE_PEEKDATA,k,p,0);
    CHECK(!errno);
    w=(w&~255L)|'Z';
    FAILS(ptrace(PTRACE_POKEDATA,k,s,w),EIO);
    IS(ptrace(PTRACE_POKEDATA,k,p,w),0);
    IS(in_file(f,0),letter(0)); IS(s[0],letter(0)); IS(p[0],letter(0));
    IS(ptrace(PTRACE_CONT,k,0,0),0);
    CHECK(waitpid(k,&st,0)==k);
    IS(st,0);
    return 0;
}

static const struct { const char *name; int (*f)(void); int files; } cases[]={
    {"stores",stores,1},{"writes",writes,1},{"ends",ends,1},{"shrinks",shrinks,1},{"kept",kept,1},
    {"forks",forks,1},{"changes",changes,1},{"crossing",crossing,1},{"counts",counts,1},{"waits",waits,1},
    {"programs",programs,1},{"debugged",debugged,1},{"large",large,0},{"segments",segments,0},{"nameless",nameless,0},{"shown",shown,0},
};
static int one(unsigned i,const char *d) {
    struct timespec a,b;
    dir=d;
    printf("  %s%s%s\n",cases[i].name,cases[i].files?" ":"",cases[i].files?d:"");
    fflush(stdout);
    clock_gettime(CLOCK_MONOTONIC,&a);
    pid_t k=fork();
    if (k==0) { setpgid(0,0); alarm(100); int r=cases[i].f(); fflush(stdout); _exit(r); }
    int st;
    while (waitpid(k,&st,0)!=k) ;
    kill(-k,SIGKILL);
    clock_gettime(CLOCK_MONOTONIC,&b);
    int bad=!WIFEXITED(st) || WEXITSTATUS(st)!=0;
    printf("  %s %s (%ld ms)\n",bad?"WRONG":"right",cases[i].name,
           (b.tv_sec-a.tv_sec)*1000L+(b.tv_nsec-a.tv_nsec)/1000000);
    if (bad && WIFSIGNALED(st)) printf("    ended by signal %d\n",WTERMSIG(st));
    return bad;
}
int main(int n,char **v) {
    static const char *const places[]={"/tmp","/mapshare.d"};
    int asked=0, wrong=0;
    mkdir(places[1],0755);
    for (unsigned i=0;i<sizeof cases/sizeof *cases;i++) {
        if (n>1 && strcmp(v[1],cases[i].name)) continue;
        for (int d=0;d<(cases[i].files?2:1);d++) { asked++; wrong+=one(i,places[d]); }
    }
    for (int d=0;d<2;d++) for (int i=0;i<2;i++) {
        snprintf(where[0],sizeof where[0],"%s/mapshare.%d",places[d],i);
        unlink(where[0]);
    }
    rmdir(places[1]);
    printf("MAPSHARE %s cases=%d failures=%d\n",wrong?"FAIL":"PASS",asked,wrong);
    return wrong!=0;
}
