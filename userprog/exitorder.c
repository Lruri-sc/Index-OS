/* What a process had is gone when its parent hears that it has ended: descriptors are
 * closed, locks and ports are free, memory is unmapped (Linux do_exit: exit_mm and
 * exit_files come before exit_notify). Right after waitpid() has returned, or in the
 * handler of SIGCHLD, the parent looks. The child ends in six ways.
 * Also: a wait() finds every child that has ended, however many there are, and who waits
 * for a lock gets it when its holder is killed.
 *   exitorder [part of a name] [rounds]                Marker: EXITORDER PASS */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void die(const char *what) { printf("    %s: %s\n",what,strerror(errno)); _exit(3); }
/* What an earlier child had may still be there where it should not: that has been counted. */
#define AGAIN(fails) do { for (int n_=0;(fails) && n_<3000;n_++) usleep(1000); } while (0)
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec*1e3+t.tv_nsec/1e6; }

/* ---- how it ends ---- */
static void *spin(void *p) { for (;;) (void)*(volatile char *)&p; }
static void *naps(void *p) { for (;;) pause(); return p; }
enum { EXIT, KILLED, KILLED_BUSY, EXIT_THREADS, KILLED_THREADS, THREAD_LAST, ENDS };
static const char *const end_name[ENDS]={"exit","killed asleep","killed busy","exit, 3 threads","killed, 3 threads","last thread"};
static void *leaves(void *p) { usleep(300); _exit(0); return p; }
static void end(int how) {
    pthread_t t;
    switch (how) {
    case EXIT: _exit(0);
    case KILLED: for (;;) pause();
    case KILLED_BUSY: spin(0);
    case EXIT_THREADS: case KILLED_THREADS:
        if (pthread_create(&t,0,spin,0) || pthread_create(&t,0,naps,0)) die("thread");
        if (how==EXIT_THREADS) { usleep(300); _exit(0); }
        for (;;) pause();
    case THREAD_LAST:
        if (pthread_create(&t,0,leaves,0)) die("thread");
        pthread_exit(0);
    }
}

/* ---- what it had: `have` in the child, `check` in the parent: 0 = it is gone ---- */
static char path[64]="/tmp/exitorder.x";
static int up[2], pipe_[2];
static struct sockaddr_in at={.sin_family=AF_INET};
static struct sockaddr_un un={.sun_family=AF_UNIX,.sun_path="/tmp/exitorder.sock"};

static void lock_have(void) { int f=open(path,O_RDWR|O_CREAT,0644); if (f<0 || flock(f,LOCK_EX)) die("flock"); }
static int lock_check(void) { int f=open(path,O_RDWR), r=flock(f,LOCK_EX|LOCK_NB); close(f); return r!=0; }
static void record_have(void) { struct flock l={.l_type=F_WRLCK}; int f=open(path,O_RDWR|O_CREAT,0644); if (fcntl(f,F_SETLKW,&l)) die("fcntl"); }
static int record_check(void) { struct flock l={.l_type=F_WRLCK}; int f=open(path,O_RDWR|O_CREAT,0644), r=fcntl(f,F_SETLK,&l); close(f); return r!=0; }
static void port_have(void) { int s=socket(AF_INET,SOCK_STREAM,0); int r; AGAIN(r=bind(s,(void *)&at,sizeof at)); if (r || listen(s,1)) die("listen"); }
static int port_check(void) { int s=socket(AF_INET,SOCK_STREAM,0), r=bind(s,(void *)&at,sizeof at); close(s); return r!=0; }
static void udp_have(void) { int s=socket(AF_INET,SOCK_DGRAM,0); int r; AGAIN(r=bind(s,(void *)&at,sizeof at)); if (r) die("bind"); }
static int udp_check(void) { int s=socket(AF_INET,SOCK_DGRAM,0), r=bind(s,(void *)&at,sizeof at); close(s); return r!=0; }
static void pipe_have(void) { close(pipe_[0]); }
static int pipe_check(void) { struct pollfd p={.fd=pipe_[0],.events=POLLIN}; poll(&p,1,0); return !(p.revents&POLLHUP); }
static void unix_have(void) { int s=socket(AF_UNIX,SOCK_STREAM,0); int r; AGAIN(r=bind(s,(void *)&un,sizeof un)); if (r || listen(s,1)) die("unix"); }
static int unix_check(void) { int s=socket(AF_UNIX,SOCK_STREAM,0), r=connect(s,(void *)&un,sizeof un); close(s); unlink(un.sun_path); return r==0; }

static const struct { const char *name; void (*have)(void); int (*check)(void); } all[]={
    {"flock",lock_have,lock_check},{"record lock",record_have,record_check},{"tcp port",port_have,port_check},
    {"udp port",udp_have,udp_check},{"pipe",pipe_have,pipe_check},{"unix listener",unix_have,unix_check}};

static volatile sig_atomic_t heard, early;
static int (*look)(void);
static void on_child(int s) { (void)s; int e=errno; if (waitpid(-1,0,WNOHANG)>0) { early=look()!=0; heard=1; } errno=e; }

static int bad;
static void run(unsigned k,int how,int by_signal,int rounds) {
    int wrong=0;
    double t=now(), most=0;
    if (by_signal) { heard=0; look=all[k].check; signal(SIGCHLD,on_child); }
    for (int i=0;i<rounds;i++) {
        char c;
        pid_t pid;
        AGAIN(pipe(up)); AGAIN(pipe(pipe_));
        heard=0;
        /* Not before the parent has closed its own copies: the child may be gone by then. */
        sigset_t s, o;
        sigemptyset(&s);
        if (by_signal) sigaddset(&s,SIGCHLD);
        sigprocmask(SIG_BLOCK,&s,&o);
        AGAIN((pid=fork())<0);
        if (pid<0) die("fork");
        if (pid==0) { signal(SIGCHLD,SIG_DFL); sigprocmask(SIG_SETMASK,&o,0); close(up[0]); all[k].have(); if (write(up[1],"x",1)!=1) _exit(2); close(up[1]); end(how); }
        close(up[1]); close(pipe_[1]);
        if (read(up[0],&c,1)!=1) die("child");
        if (how==KILLED || how==KILLED_BUSY || how==KILLED_THREADS) {
            if (i&1) usleep(500);
            kill(pid,SIGKILL);
        }
        double w=now();
        if (by_signal) {
            while (!heard) sigsuspend(&o);
            wrong+=early;
        } else {
            if (waitpid(pid,0,0)!=pid) die("waitpid");
            wrong+=all[k].check()!=0;
        }
        w=now()-w;
        sigprocmask(SIG_SETMASK,&o,0);
        if (w>most) most=w;
        close(up[0]); close(pipe_[0]);
    }
    signal(SIGCHLD,SIG_DFL);
    printf("  %-14s %-18s %-8s %3d of %d too early   (%.2f ms a round, longest wait %.1f ms)\n",
           all[k].name,end_name[how],by_signal?"SIGCHLD":"waitpid",wrong,rounds,(now()-t)/rounds,most);
    fflush(stdout);
    bad+=wrong!=0;
}

static void full_table(void) {
    enum { MOST=200 };
    static pid_t kid[MOST];
    int n=0, lost=0, e=0;
    for (;n<MOST;n++) {
        kid[n]=fork();
        if (kid[n]<0) { e=errno; break; }
        if (kid[n]==0) _exit(n&127);
    }
    for (int i=0;i<n;i++) {
        int st=-1;
        if (waitpid(kid[i],&st,0)!=kid[i] || !WIFEXITED(st) || WEXITSTATUS(st)!=(i&127)) lost++;
    }
    const int ok=lost==0 && (n==MOST || e==EAGAIN);
    printf("  %d children that have ended, then fork() says %s: the status of %d is lost\n",n,n==MOST?"nothing":strerror(e),lost);
    fflush(stdout);
    bad+=!ok;
}
static int take(int kind,int f) {
    struct flock l={.l_type=F_WRLCK};
    return kind==0?flock(f,LOCK_EX):fcntl(f,kind==1?F_SETLKW:F_OFD_SETLKW,&l);
}
static void next_in_line(int kind) {
    static const char *const name[]={"flock","fcntl lock","OFD lock"};
    int p[2], got=0;
    double most=0;
    for (int i=0;i<10;i++) {
        char c;
        AGAIN(pipe(p));
        const pid_t holder=fork();
        if (holder==0) { if (take(kind,open(path,O_RDWR)) || write(p[1],"h",1)!=1) _exit(1); spin(0); }
        if (read(p[0],&c,1)!=1) die("holder");
        const pid_t waiter=fork();
        if (waiter==0) { alarm(5); if (write(p[1],"w",1)!=1 || take(kind,open(path,O_RDWR)) || write(p[1],"g",1)!=1) _exit(1); _exit(0); }
        if (read(p[0],&c,1)!=1) die("waiter");
        usleep(2000);
        close(p[1]);
        kill(holder,SIGKILL);
        waitpid(holder,0,0);
        const double t=now();
        if (read(p[0],&c,1)==1 && c=='g') { got++; if (now()-t>most) most=now()-t; }
        waitpid(waiter,0,0);
        close(p[0]);
    }
    printf("  %s: its holder is killed, who waits gets it %d of 10 times (at most %.1f ms later)\n",name[kind],got,most);
    fflush(stdout);
    bad+=got!=10;
}
int main(int c,char **v) {
    int rounds=c>2?atoi(v[2]):20, ran=0;
    at.sin_port=htons(4567);
    at.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    close(open(path,O_RDWR|O_CREAT,0644));
    for (unsigned k=0;k<sizeof all/sizeof *all;k++) {
        if (c>1 && !strstr(all[k].name,v[1])) continue;
        for (int how=0;how<ENDS;how++) { run(k,how,0,rounds); ran++; }
        run(k,EXIT,1,rounds); run(k,KILLED_THREADS,1,rounds); ran+=2;
    }
    if (c==1) { for (int k=0;k<3;k++) next_in_line(k); full_table(); ran+=4; }
    printf("EXITORDER %s cases=%d wrong=%d\n",bad?"FAIL":"PASS",ran,bad);
    return bad!=0;
}
