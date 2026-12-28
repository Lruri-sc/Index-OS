/* What a tracer may rely on:
 *   steps      a single step is one instruction, whichever way the tracee gets back to user mode
 *              (one that was not armed let it run on to its end)
 *   killed     reading a tracee's memory while another process kills it: what is read is the
 *              tracee's or there is an error, and nothing worse happens
 *   memory     where ptrace() may read and write, on both sides
 * ptracestep [part of a name] [rounds]          Marker: PTRACESTEP PASS */
#define _GNU_SOURCE
#include <errno.h>
#include <elf.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

static int rounds=60, bad;
static volatile uint64_t word;
#define WRONG(...) do { if (bad++<8) { printf("    WRONG "); printf(__VA_ARGS__); printf("\n"); } } while (0)
static long raw(long request,pid_t t,uint64_t at,uint64_t data) { return syscall(SYS_ptrace,request,t,at,data); }
static uint64_t pc_of(pid_t t) {
    struct user_regs_struct r;
    struct iovec v={&r,sizeof r};
    return ptrace(PTRACE_GETREGSET,t,(void *)NT_PRSTATUS,&v)?0:r.pc;
}

static void steps(void) {
    int lost=0, made=0;
    for (int i=0;i<rounds;i++) {
        pid_t t=fork();
        int st=0;
        if (!t) {
            ptrace(PTRACE_TRACEME,0,0,0); raise(SIGSTOP);
            for (volatile unsigned k=0;k<3000000u;k++) {}
            _exit(7);
        }
        waitpid(t,&st,0);
        uint64_t pc=pc_of(t);
        for (int s=0;s<20;s++) {
            if (ptrace(PTRACE_SINGLESTEP,t,0,0) || waitpid(t,&st,0)!=t) { WRONG("step: errno=%d",errno); break; }
            if (!WIFSTOPPED(st) || WSTOPSIG(st)!=SIGTRAP) { lost++; break; }
            uint64_t now=pc_of(t);
            if (now==pc) WRONG("a step that went nowhere, pc=%llx",(unsigned long long)now); /* (every instruction here moves on) */
            pc=now; made++;
        }
        if (WIFSTOPPED(st)) { ptrace(PTRACE_CONT,t,0,0); waitpid(t,&st,0); if (!WIFEXITED(st) || WEXITSTATUS(st)!=7) WRONG("status %x at the end",st); }
    }
    printf("    %d steps, %d lost\n",made,lost);
    if (lost) WRONG("%d steps lost",lost);
}

static void killed(void) {
    unsigned long reads=0;
    for (int i=0;i<rounds;i++) {
        int p[2], st=0, fd=open("/bin/busybox",O_RDONLY);
        const size_t size=(size_t)lseek(fd,0,SEEK_END)&~4095UL;
        char *file=mmap(0,size,PROT_READ,MAP_PRIVATE,fd,0); /* (not touched before the fork: the tracee reads it) */
        close(fd);
        if (pipe(p) || file==MAP_FAILED) { WRONG("no pipe or no file: errno=%d",errno); return; }
        pid_t t=fork();
        if (!t) { word=0x1111111111111111ULL; ptrace(PTRACE_TRACEME,0,0,0); raise(SIGSTOP); for (;;) pause(); }
        waitpid(t,&st,0);
        pid_t k=fork();
        if (!k) { usleep((useconds_t)(i*137%4000)); kill(t,SIGKILL); _exit(0); }
        size_t at=0;
        for (;;at=(at+4096)%size,reads++) {
            errno=0;
            const uint64_t w=(uint64_t)ptrace(PTRACE_PEEKDATA,t,(void *)&word,0);
            if (errno) break;
            if (w!=0x1111111111111111ULL) { WRONG("read %llx",(unsigned long long)w); break; }
            errno=0; ptrace(PTRACE_PEEKDATA,t,file+at,0);
            if (errno) break;
            if (ptrace(PTRACE_POKEDATA,t,(void *)(&word+0),(void *)0x1111111111111111ULL)) break;
        }
        if (errno!=ESRCH && errno!=EIO) WRONG("errno=%d at the end",errno);
        if (waitpid(t,&st,0)!=t || !WIFSIGNALED(st) || WTERMSIG(st)!=SIGKILL) WRONG("status %x of the killed one",st);
        errno=0; if (ptrace(PTRACE_CONT,t,0,0)!=-1 || errno!=ESRCH) WRONG("a dead one goes on: errno=%d",errno);
        waitpid(k,&st,0); munmap(file,size); close(p[0]); close(p[1]);
    }
    printf("    %lu times read\n",reads);
}

static void memory(void) {
    uint64_t *mine=mmap(0,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    uint64_t *theirs=mmap(0,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    int st=0;
    if (mine==MAP_FAILED || theirs==MAP_FAILED) { WRONG("no memory"); return; }
    mine[0]=5; theirs[0]=6; word=77;
    mprotect(mine,4096,PROT_READ); mprotect(theirs,4096,PROT_READ); munmap((char *)theirs+4096,4096);
    pid_t t=fork();
    if (!t) { ptrace(PTRACE_TRACEME,0,0,0); raise(SIGSTOP); _exit(theirs[0]==9 ? 3 : 4); }
    waitpid(t,&st,0);
#define NO(call,want) do { errno=0; long r=(call); if (r!=-1 || errno!=(want)) WRONG("line %d: r=%ld errno=%d want=%d",__LINE__,r,errno,want); } while (0)
#define YES(call) do { errno=0; long r=(call); if (r!=0) WRONG("line %d: r=%ld errno=%d",__LINE__,r,errno); } while (0)
    uint64_t got=0;
    YES(raw(PTRACE_PEEKDATA,t,(uint64_t)&word,(uint64_t)&got)); if (got!=77) WRONG("got %llu",(unsigned long long)got);
    /* into the tracer's memory only where it may store itself */
    NO(raw(PTRACE_PEEKDATA,t,(uint64_t)&word,(uint64_t)mine),EFAULT); if (mine[0]!=5) WRONG("read-only memory of the tracer's was written");
    NO(raw(PTRACE_PEEKDATA,t,(uint64_t)&word,8),EFAULT);
    struct user_regs_struct r; struct iovec v={mine,sizeof r};
    NO(raw(PTRACE_GETREGSET,t,NT_PRSTATUS,(uint64_t)&v),EFAULT); if (mine[0]!=5) WRONG("read-only memory of the tracer's was written");
    v.iov_base=&r; YES(raw(PTRACE_GETREGSET,t,NT_PRSTATUS,(uint64_t)&v)); if (v.iov_len!=sizeof r) WRONG("%zu bytes of registers",v.iov_len);
    NO(raw(PTRACE_GETREGSET,t,NT_PRSTATUS,8),EFAULT); NO(raw(PTRACE_GETSIGINFO,t,0,(uint64_t)mine),EFAULT);
    YES(raw(PTRACE_SETREGSET,t,NT_PRSTATUS,(uint64_t)&v));
    /* the tracee's: a breakpoint goes into what the tracee may only read, into a copy of its own */
    YES(raw(PTRACE_POKEDATA,t,(uint64_t)theirs,9)); if (theirs[0]!=6) WRONG("the tracer's own page was written");
    YES(raw(PTRACE_PEEKDATA,t,(uint64_t)theirs,(uint64_t)&got)); if (got!=9) WRONG("got %llu",(unsigned long long)got);
    NO(raw(PTRACE_PEEKDATA,t,(uint64_t)theirs+4096,(uint64_t)&got),EIO); NO(raw(PTRACE_POKEDATA,t,(uint64_t)theirs+4096,1),EIO);
    NO(raw(PTRACE_PEEKDATA,t,0,(uint64_t)&got),EIO); NO(raw(PTRACE_PEEKDATA,t,~0UL-3,(uint64_t)&got),EIO);
    NO(raw(PTRACE_PEEKDATA,getppid(),(uint64_t)&word,(uint64_t)&got),ESRCH); NO(raw(PTRACE_CONT,t+1000,0,0),ESRCH);
    ptrace(PTRACE_CONT,t,0,0); waitpid(t,&st,0);
    if (!WIFEXITED(st) || WEXITSTATUS(st)!=3) WRONG("status %x at the end",st);
}

int main(int c,char **v) {
    static const struct { const char *name; void (*f)(void); } parts[]={{"steps",steps},{"killed",killed},{"memory",memory}};
    int wrong=0, n=0;
    setvbuf(stdout,0,_IOLBF,0);
    if (c>2) rounds=atoi(v[2]);
    for (unsigned i=0;i<sizeof parts/sizeof *parts;i++) {
        if (c>1 && *v[1] && !strstr(parts[i].name,v[1])) continue;
        bad=0; n++;
        parts[i].f();
        printf("  %-10s %s\n",parts[i].name,bad?"WRONG":"ok");
        if (bad) wrong++;
    }
    printf("PTRACESTEP %s cases=%d wrong=%d\n",wrong?"FAIL":"PASS",n,wrong);
    return wrong!=0;
}
