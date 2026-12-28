/* Terminals: who sits at them, who is told, who may take them, and what /dev has besides.
 * The answers are those of Linux 6.12 (drivers/tty/tty_jobctrl.c, drivers/tty/tty_io.c).
 *   ctty [part of a name]                                    Marker: CTTY PASS */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define CHECK(t) do { if (!(t)) { printf("    WRONG line=%d errno=%d\n",__LINE__,errno); bad=1; } } while (0)
#define IS(got,want) do { errno=0; long g_=(long)(got), w_=(long)(want); if (g_!=w_) { \
    printf("    WRONG line=%d got=%ld want=%ld errno=%d\n",__LINE__,g_,w_,errno); bad=1; } } while (0)
#define FAILS(call,e) do { errno=0; long r_=(long)(call); if (r_!=-1 || errno!=(e)) { \
    printf("    WRONG line=%d rc=%ld errno=%d want=%d\n",__LINE__,r_,r_==-1?errno:0,(e)); bad=1; } } while (0)
#define USER 1000
static int bad;
static int master;          /* a pty: this side, */
static char pts[32];        /* and the name of the other */
static void new_pty(void) {
    int z=0, n=-1;
    master=open("/dev/ptmx",O_RDWR|O_NOCTTY);
    CHECK(master>=0); IS(ioctl(master,TIOCSPTLCK,&z),0); IS(ioctl(master,TIOCGPTN,&n),0);
    snprintf(pts,sizeof pts,"/dev/pts/%d",n);
}
static int opens(const char *p,int how) { int f=open(p,how,0644); return f<0?-1:close(f); }
static void drop(void) { if (setgroups(0,0) || setgid(USER) || setuid(USER)) { printf("    no user\n"); _exit(3); } }
/* `f` in a process of its own (`user`: as one; `session`: at the head of a new one): 0 or what is wrong */
enum { USERS=1, SESSION=2 };
static pid_t starts(void (*f)(void),int how) {
    fflush(stdout);
    pid_t c=fork();
    if (!c) { bad=0; alarm(40); if ((how&SESSION) && setsid()<0) _exit(4); if (how&USERS) drop(); f(); fflush(stdout); _exit(bad); }
    return c;
}
static int ends(pid_t c) { int st=0; if (waitpid(c,&st,0)!=c) return -1; return st; }
static int does(void (*f)(void),int how) { return ends(starts(f,how)); }
static void nap(int ms) { struct timespec t={ms/1000,ms%1000*1000000L}; while (nanosleep(&t,&t) && errno==EINTR) {} }
static _Atomic int *shared; /* a page for all */

/* ---- /dev ---- */
static void d_user(void) {
    struct stat s;
    int f;
    char b[4]="xyz";
    static const struct { const char *n; int major,minor,mode; } dev[]={{"/dev/null",1,3,0666},{"/dev/zero",1,5,0666},{"/dev/full",1,7,0666},{"/dev/random",1,8,0666},
        {"/dev/urandom",1,9,0666},{"/dev/tty",5,0,0666},{"/dev/console",5,1,0600},{"/dev/ptmx",5,2,0666}};
    for (unsigned i=0;i<sizeof dev/sizeof *dev;i++) {
        IS(stat(dev[i].n,&s),0); IS(s.st_mode,S_IFCHR|dev[i].mode); IS(s.st_rdev,makedev(dev[i].major,dev[i].minor)); IS(s.st_uid,0);
        if (dev[i].mode==0666) IS(access(dev[i].n,R_OK|W_OK),0); else FAILS(access(dev[i].n,R_OK),EACCES);
    }
    f=open("/dev/null",O_RDWR); CHECK(f>=0); IS(write(f,b,3),3); IS(read(f,b,3),0); IS(fstat(f,&s),0); IS(s.st_rdev,makedev(1,3)); IS(s.st_mode,S_IFCHR|0666); close(f);
    f=open("/tmp/ctty.link",O_WRONLY|O_TRUNC); CHECK(f>=0); IS(write(f,b,3),3); IS(fstat(f,&s),0); IS(s.st_rdev,makedev(1,3)); close(f);
    IS(stat("/tmp/ctty.link",&s),0); IS(s.st_rdev,makedev(1,3)); IS(access("/tmp/ctty.link",W_OK),0); IS(lstat("/tmp/ctty.link",&s),0); CHECK(S_ISLNK(s.st_mode));
    f=open("/dev/full",O_WRONLY); CHECK(f>=0); FAILS(write(f,b,1),ENOSPC); close(f);
    f=open("/dev/zero",O_RDONLY); CHECK(f>=0); IS(read(f,b,3),3); CHECK(!b[0] && !b[1] && !b[2]); close(f);
    FAILS(opens("/dev/null",O_RDONLY|O_DIRECTORY),ENOTDIR); FAILS(opens("/dev/null",O_WRONLY|O_CREAT|O_EXCL),EEXIST); IS(opens("/dev/null",O_WRONLY|O_CREAT|O_TRUNC),0);
    FAILS(opens("/dev/pts/77",O_RDWR),ENOENT); FAILS(stat("/dev/pts/77",&s),ENOENT); FAILS(opens("/dev/console",O_RDONLY),EACCES);
}
static void devices(void) {
    unlink("/tmp/ctty.link"); IS(symlink("/dev/null","/tmp/ctty.link"),0);
    IS(does(d_user,USERS),0);
    IS(unlink("/tmp/ctty.link"),0);
}

/* ---- a session and its terminal ---- */
static void s_leader(void) {
    struct stat s, f;
    char b[16]={0};
    int t, u, d;
    pid_t c;
    signal(SIGTTOU,SIG_IGN); /* (it moves the foreground group about from behind it) */
    FAILS(setsid(),EPERM); IS(getsid(0),getpid()); IS(getpgrp(),getpid());
    FAILS(opens("/dev/tty",O_RDWR),ENXIO);
    new_pty();
    FAILS(opens("/dev/tty",O_RDWR),ENXIO);
    t=open(pts,O_RDWR|O_NOCTTY); CHECK(t>=0); FAILS(opens("/dev/tty",O_RDWR),ENXIO); FAILS(ioctl(t,TIOCGSID,&u),ENOTTY); FAILS(ioctl(t,TIOCNOTTY),ENOTTY); close(t);
    t=open(pts,O_WRONLY); CHECK(t>=0); FAILS(opens("/dev/tty",O_RDWR),ENXIO); close(t); /* (whoever may only write does not get it) */
    t=open(pts,O_RDWR); CHECK(t>=0);
    IS(tcgetsid(t),getpid()); IS(tcgetpgrp(t),getpgrp()); IS(ioctl(t,TIOCSCTTY,0),0); IS(tcgetsid(master),getpid()); IS(tcgetpgrp(master),getpgrp());
    d=open("/dev/tty",O_RDWR); CHECK(d>=0); IS(write(d,"abc",3),3); IS(read(master,b,sizeof b),3); CHECK(!memcmp(b,"abc",3)); close(d);
    IS(fstat(t,&f),0); IS(stat(pts,&s),0); IS(f.st_rdev,s.st_rdev); IS(f.st_ino,s.st_ino); IS(f.st_dev,s.st_dev); CHECK(ttyname(t) && !strcmp(ttyname(t),pts));
    /* no second one */
    int first=master;
    char other[32];
    memcpy(other,pts,sizeof other);
    new_pty(); u=open(pts,O_RDWR); CHECK(u>=0); FAILS(ioctl(u,TIOCSCTTY,0),EPERM); FAILS(ioctl(u,TIOCSCTTY,1),EPERM); IS(tcgetsid(t),getpid()); FAILS(tcgetsid(u),ENOTTY); close(u); close(master);
    master=first;
    /* a child sits there with it; groups */
    c=fork();
    if (!c) {
        bad=0; IS(opens("/dev/tty",O_RDWR),0); IS(setpgid(0,0),0); IS(tcgetpgrp(t),getppid());
        FAILS(ioctl(t,TIOCSCTTY,0),EPERM); fflush(stdout); _exit(bad);
    }
    IS(ends(c),0);
    c=fork();
    if (!c) { setpgid(0,0); pause(); _exit(0); }
    setpgid(c,c); IS(tcsetpgrp(t,c),0); IS(tcgetpgrp(t),c); IS(tcsetpgrp(t,getpgrp()),0);
    FAILS(tcsetpgrp(t,0x7ffffff0),ESRCH); FAILS(tcsetpgrp(t,-5),EINVAL); FAILS(tcsetpgrp(t,getpgid(getppid())),EPERM); /* (that one is not of this session) */
    FAILS(ioctl(t,TIOCSPGRP,(void *)8),EFAULT);
    kill(c,SIGKILL); ends(c);
    /* /proc/self/stat: tty_nr and tpgid */
    char line[512]={0}, *p;
    long tty=-1, fg=-1;
    int n=open("/proc/self/stat",O_RDONLY);
    CHECK(n>=0 && read(n,line,sizeof line-1)>0); close(n);
    p=strrchr(line,')'); CHECK(p && sscanf(p+2,"%*c %*d %*d %*d %ld %ld",&tty,&fg)==2); IS(tty,f.st_rdev); IS(fg,getpgrp());
}
static void a_session(void) { IS(setpgid(0,0),0); FAILS(setsid(),EPERM); IS(does(s_leader,SESSION),0); IS(does(s_leader,SESSION|USERS),0); }

/* ---- strangers ---- */
static void stranger(void) {
    int s=0, t=open(pts,O_RDWR|O_NOCTTY);
    CHECK(t>=0); FAILS(tcgetsid(t),ENOTTY); FAILS(tcgetpgrp(t),ENOTTY); FAILS(tcsetpgrp(t,getpgrp()),ENOTTY); FAILS(ioctl(t,TIOCNOTTY),ENOTTY);
    IS(ioctl(master,TIOCGSID,&s),0); IS(s,shared[0]); IS(ioctl(master,TIOCGPGRP,&s),0); IS(s,shared[0]); FAILS(tcsetpgrp(master,getpgrp()),ENOTTY);
    IS(opens(pts,O_RDWR),0); FAILS(opens("/dev/tty",O_RDWR),ENXIO); /* (somebody sits there: it is not taken) */
    FAILS(ioctl(t,TIOCSCTTY,0),EPERM); if (getuid()) FAILS(ioctl(t,TIOCSCTTY,1),EPERM);
}
static void thief(void) {
    int t=open(pts,O_RDWR|O_NOCTTY);
    CHECK(t>=0); FAILS(ioctl(t,TIOCSCTTY,0),EPERM); IS(ioctl(t,TIOCSCTTY,1),0); IS(tcgetsid(t),getpid()); IS(tcgetpgrp(t),getpgrp()); IS(opens("/dev/tty",O_RDWR),0);
}
static void sitter(void) { /* sits there until it is told to go: then /dev/tty is gone for it, or not (shared[2]) */
    int t=open(pts,O_RDWR);
    CHECK(t>=0); IS(tcgetsid(t),getpid()); shared[0]=getpid(); shared[1]=1;
    while (shared[1]!=2) nap(5);
    if (shared[2]) { FAILS(opens("/dev/tty",O_RDWR),ENXIO); FAILS(tcgetpgrp(t),ENOTTY); } else { IS(opens("/dev/tty",O_RDWR),0); IS(tcgetpgrp(t),getpgrp()); }
}
static pid_t seated(int gone) { shared[1]=0; shared[2]=gone; pid_t c=starts(sitter,SESSION); while (!shared[1]) nap(5); return c; }
static void strangers(void) {
    pid_t c;
    new_pty(); IS(chmod(pts,0666),0);
    c=seated(0);
    IS(does(stranger,SESSION),0); IS(does(stranger,SESSION|USERS),0); shared[1]=2; IS(ends(c),0);
    c=seated(1);
    pid_t d=starts(thief,SESSION); IS(ends(d),0); shared[1]=2; IS(ends(c),0);
    /* the session is over with the process that began it, whoever is left of it */
    c=seated(0); shared[1]=2; IS(ends(c),0);
    int s=0;
    FAILS(ioctl(master,TIOCGSID,&s),ENOTTY); IS(does(s_leader,SESSION),0);
}

/* ---- to get up ---- */
static volatile sig_atomic_t hups, conts;
static void on_hup(int s) { (void)s; hups++; }
static void on_cont(int s) { (void)s; conts++; }
static void g_leader(void) {
    int t=open(pts,O_RDWR), st;
    pid_t c;
    CHECK(t>=0);
    c=fork();
    if (!c) { /* one of the session, for itself and its children */
        bad=0; IS(opens("/dev/tty",O_RDWR),0); IS(ioctl(t,TIOCNOTTY),0); FAILS(opens("/dev/tty",O_RDWR),ENXIO); FAILS(tcgetpgrp(t),ENOTTY); FAILS(ioctl(t,TIOCNOTTY),ENOTTY); fflush(stdout);
        if (!(c=fork())) { FAILS(opens("/dev/tty",O_RDWR),ENXIO); FAILS(ioctl(t,TIOCSCTTY,0),EPERM); fflush(stdout); _exit(bad); }
        IS(ends(c),0); fflush(stdout); _exit(bad);
    }
    IS(ends(c),0); IS(opens("/dev/tty",O_RDWR),0); IS(tcgetsid(t),getpid());
    /* the leader, for all: its foreground group hears SIGHUP and SIGCONT */
    signal(SIGHUP,on_hup); signal(SIGCONT,on_cont);
    shared[3]=0;
    c=fork();
    if (!c) {
        bad=0; setpgid(0,0); shared[3]=1; for (int i=0;i<600 && !(hups && conts);i++) nap(5);
        IS(hups,1); IS(conts,1); FAILS(opens("/dev/tty",O_RDWR),ENXIO); fflush(stdout); _exit(bad);
    }
    while (!shared[3]) nap(5);
    IS(tcsetpgrp(t,c),0); IS(ioctl(t,TIOCNOTTY),0); FAILS(opens("/dev/tty",O_RDWR),ENXIO); FAILS(tcgetsid(t),ENOTTY); IS(ends(c),0); IS(hups,0);
    /* and may sit down again, here or elsewhere */
    IS(ioctl(t,TIOCSCTTY,0),0); IS(opens("/dev/tty",O_RDWR),0); IS(tcsetpgrp(t,getpgrp()),0); IS(ioctl(t,TIOCNOTTY),0); IS(hups,1);
    signal(SIGHUP,SIG_DFL);
    st=0; (void)st;
}
static void to_get_up(void) { new_pty(); IS(does(g_leader,SESSION),0); IS(does(s_leader,SESSION),0); }

/* ---- one terminal, many who want it ---- */
static void racer(void) {
    int t=open(pts,O_RDWR|O_NOCTTY);
    shared[4]++;
    while (!shared[5]) {}
    if (!ioctl(t,TIOCSCTTY,0)) shared[6]++;
    shared[7]++;
    while (shared[5]!=2) nap(1);
}
static void many(void) {
    new_pty();
    for (int k=0;k<40;k++) {
        pid_t c[3];
        shared[4]=shared[5]=shared[6]=shared[7]=0;
        for (int i=0;i<3;i++) c[i]=starts(racer,SESSION);
        while (shared[4]<3) nap(1);
        shared[5]=1; while (shared[7]<3) nap(1);
        IS(shared[6],1); shared[5]=2;
        for (int i=0;i<3;i++) IS(ends(c[i]),0);
        if (bad) return;
    }
}

/* ---- the console is one like the others ---- */
static void c_user(void) {
    struct stat s;
    int t=open("/dev/console",O_RDWR);
    CHECK(t>=0); IS(fstat(t,&s),0); IS(s.st_uid,USER); IS(s.st_mode,S_IFCHR|0600); FAILS(opens("/dev/tty",O_RDWR),ENXIO); /* (it is not taken by opening it) */
    FAILS(tcgetsid(t),ENOTTY); IS(ioctl(t,TIOCSCTTY,0),0); IS(tcgetsid(t),getpid()); IS(opens("/dev/tty",O_RDWR),0); CHECK(ttyname(t) && !strcmp(ttyname(t),"/dev/console"));
    IS(tcgetpgrp(t),getpgrp()); IS(fchmod(t,0620),0); IS(fchown(t,-1,USER),0); FAILS(fchown(t,0,0),EPERM); IS(fchmod(t,0600),0);
    pid_t c=fork();
    if (!c) { bad=0; IS(setsid(),getpid()); FAILS(opens("/dev/tty",O_RDWR),ENXIO); FAILS(tcgetpgrp(t),ENOTTY); FAILS(ioctl(t,TIOCSCTTY,0),EPERM); fflush(stdout); _exit(bad); }
    IS(ends(c),0);
}
static void console(void) {
    struct stat s;
    int t=open("/dev/console",O_RDWR|O_NOCTTY);
    CHECK(t>=0); IS(fstat(t,&s),0); IS(s.st_rdev,makedev(5,1)); IS(s.st_uid,0); IS(s.st_mode,S_IFCHR|0600); IS(isatty(t),1);
    IS(fchown(t,USER,USER),0); IS(fchmod(t,0600),0); IS(does(c_user,SESSION|USERS),0);
    IS(chown("/dev/console",0,0),0); IS(chmod("/dev/console",0600),0); IS(stat("/dev/console",&s),0); IS(s.st_uid,0); IS(s.st_mode,S_IFCHR|0600); close(t);
    pid_t c=fork();
    if (!c) { drop(); _exit(open("/dev/console",O_RDONLY)>=0 || chmod("/dev/console",0666)!=-1); }
    IS(ends(c),0);
}

static const struct { const char *name; void (*f)(void); } all[]={
    {"devices",devices},{"a session",a_session},{"strangers",strangers},{"to get up",to_get_up},{"many want it",many},{"the console",console}};
int main(int c,char **v) {
    setvbuf(stdout,0,_IOLBF,0);
    int wrong=0, ran=0;
    umask(022);
    shared=mmap(0,4096,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    for (unsigned k=0;k<sizeof all/sizeof *all;k++) {
        if (c>1 && !strstr(all[k].name,v[1])) continue;
        int st=does(all[k].f,0);
        if (WIFSIGNALED(st)) printf("    WRONG ended by signal %d\n",WTERMSIG(st));
        printf("  %-24s %s\n",all[k].name,st?"WRONG":"ok");
        wrong+=!!st; ran++;
    }
    printf("CTTY %s cases=%d wrong=%d\n",wrong?"FAIL":"PASS",ran,wrong);
    return wrong!=0;
}
