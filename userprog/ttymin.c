/* Read from a noncanonical slave PTY. Each case starts with a fresh
 * pair. A one-second alarm distinguishes a stuck read from a short read. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { int e_=errno; \
    printf("    line=%d %s errno=%d\n",__LINE__,#c,e_); return 1; } } while (0)

static volatile sig_atomic_t hits;
static void interrupted(int sig) { (void)sig; ++hits; }
static long now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC,&t);
    return t.tv_sec*1000L+t.tv_nsec/1000000L;
}
static int master,slave;
static int mode(int minimum,int tenths) {
    struct termios t;
    CHECK(!tcgetattr(slave,&t));
    cfmakeraw(&t);
    t.c_cc[VMIN]=minimum;
    t.c_cc[VTIME]=tenths;
    CHECK(!tcsetattr(slave,TCSANOW,&t) && !tcgetattr(slave,&t));
    CHECK(!(t.c_lflag&ICANON) && t.c_cc[VMIN]==minimum && t.c_cc[VTIME]==tenths);
    return 0;
}
static int setup(int minimum,int tenths,int nonblock) {
    master=posix_openpt(O_RDWR|O_NOCTTY);
    CHECK(master>=0 && !grantpt(master) && !unlockpt(master));
    slave=open(ptsname(master),O_RDWR|O_NOCTTY|(nonblock?O_NONBLOCK:0));
    CHECK(slave>=0 && !mode(minimum,tenths));
    return 0;
}
static int reap(pid_t c) {
    int st=-1;
    return c>0 && waitpid(c,&st,0)==c && WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}
static int send_bytes(const char *s) {
    size_t n=strlen(s);
    return !n || write(master,s,n)==(ssize_t)n;
}
enum { SINGLE, VECTOR, NONBLOCK, INTERRUPT, RESTART, ZERO };
struct sample {
    const char *name;
    int minimum,tenths,size;
    const char *seed;
    int delay;
    const char *extra;
    int method;
    const char *want;
    int error,ready;
};
static int sample(const struct sample *t) {
    struct sigaction sa={.sa_handler=interrupted};
    if (t->method==RESTART) sa.sa_flags=SA_RESTART;
    CHECK(!sigaction(SIGALRM,&sa,NULL));
    CHECK(!setup(t->minimum,t->tenths,t->method==NONBLOCK));
    CHECK(send_bytes(t->seed));
    struct pollfd pf={slave,POLLIN,0};
    int ready=poll(&pf,1,0);
    int interrupts=t->method==INTERRUPT || t->method==RESTART;
    char buf[32];
    memset(buf,'?',sizeof buf);
    struct iovec iov[]={{buf,0},{buf,1},{buf+1,0},{buf+1,t->size?t->size-1:0}};
    pid_t c=-1;
    long start=now();
    if (t->delay) {
        c=fork();
        CHECK(c>=0);
        if (!c) {
            usleep(t->delay*1000);
            _exit(!send_bytes(t->extra));
        }
    }
    if (interrupts) {
        struct itimerval small={{0,0},{0,100000}};
        CHECK(!setitimer(ITIMER_REAL,&small,NULL));
    } else alarm(1);
    errno=0;
    ssize_t n=t->method==VECTOR?readv(slave,iov,4):read(slave,buf,t->size);
    int e=errno;
    long elapsed=now()-start;
    alarm(0);
    if (c>0) CHECK(!reap(c));
    printf("    min=%d time=%d poll=%d n=%zd errno=%d ms=%ld hits=%d\n",
           t->minimum,t->tenths,ready,n,e,elapsed,(int)hits);
    if (t->error) CHECK(n==-1 && e==t->error);
    else {
        CHECK(n==(ssize_t)strlen(t->want) && !memcmp(buf,t->want,n));
        CHECK(buf[n]=='?');
    }
    CHECK(ready==t->ready && hits==interrupts);
    if (t->size==0 && *t->seed) CHECK(read(slave,buf,1)==1 && buf[0]==t->seed[0]);
    if (!interrupts && t->tenths && !t->error && t->size>0 &&
        ((!t->minimum && n==0) || (t->minimum && n<t->minimum && n<t->size)))
        CHECK(elapsed>=t->delay+t->tenths*100);
    return 0;
}
static int readiness(void) {
    CHECK(!setup(3,0,0));
    int ep=epoll_create1(0);
    struct epoll_event ev={.events=EPOLLIN|EPOLLET,.data.u64=17};
    CHECK(ep>=0 && !epoll_ctl(ep,EPOLL_CTL_ADD,slave,&ev));
    for (int i=1;i<=3;i++) {
        CHECK(send_bytes("a"));
        int expect=i==3;
        struct pollfd pf={slave,POLLIN,0};
        CHECK(poll(&pf,1,0)==expect);
        fd_set rf; FD_ZERO(&rf); FD_SET(slave,&rf);
        struct timeval zero={0,0};
        CHECK(select(slave+1,&rf,NULL,NULL,&zero)==expect);
        CHECK(epoll_wait(ep,&ev,1,0)==expect);
        if (expect) CHECK(ev.events==EPOLLIN && ev.data.u64==17);
        CHECK(epoll_wait(ep,&ev,1,0)==0);
    }
    char bytes[8];
    CHECK(read(slave,bytes,sizeof bytes)==3 && !memcmp(bytes,"aaa",3));
    CHECK(send_bytes("b") && epoll_wait(ep,&ev,1,0)==0);
    CHECK(!mode(3,2) && epoll_wait(ep,&ev,1,0)==1);
    CHECK(epoll_wait(ep,&ev,1,0)==0);
    CHECK(!mode(3,0) && !mode(1,0) && epoll_wait(ep,&ev,1,0)==1);
    CHECK(epoll_wait(ep,&ev,1,0)==0);
    CHECK(read(slave,bytes,1)==1 && bytes[0]=='b');
    return 0;
}
static int until_full(void) {
    CHECK(!setup(3,0,0) && send_bytes("a"));
    int d=dup(slave);
    CHECK(d>=0);
    pid_t c=fork();
    if (!c) {
        usleep(80000);
        _exit(!send_bytes("bc"));
    }
    CHECK(c>0);
    struct pollfd pf={d,POLLIN,0};
    int got=poll(&pf,1,1000);
    char bytes[8];
    int n=read(d,bytes,sizeof bytes);
    CHECK(!reap(c) && got==1 && n==3 && !memcmp(bytes,"abc",3));
    return 0;
}
static int no_carry(void) {
    CHECK(!setup(3,2,0) && send_bytes("a"));
    char bytes[8];
    CHECK(read(slave,bytes,sizeof bytes)==1 && bytes[0]=='a');
    CHECK(!mode(0,2));
    alarm(1);
    long start=now();
    CHECK(read(slave,bytes,sizeof bytes)==0 && now()-start>=200);
    CHECK(send_bytes("ab") && read(slave,bytes,sizeof bytes)==2 && !memcmp(bytes,"ab",2));
    CHECK(!mode(0,0) && !read(slave,bytes,sizeof bytes));
    return 0;
}
static int hangup(void) {
    CHECK(!setup(3,0,0) && send_bytes("a"));
    pid_t c=fork();
    if (!c) { usleep(80000); _exit(close(master)!=0); }
    CHECK(c>0 && !close(master));
    char bytes[8];
    int n=read(slave,bytes,sizeof bytes);
    CHECK(!reap(c) && n==1 && bytes[0]=='a');
    CHECK(read(slave,bytes,sizeof bytes)==0);
    return 0;
}
/* An empty record can wait for the first byte. Checking only the
 * threshold at the time of park would miss this byte's expiry. */
static int delayed_vector(void) {
    CHECK(!setup(4,2,0));
    pid_t c=fork();
    if (!c) {
        usleep(80000);
        if (!send_bytes("ab")) _exit(1);
        usleep(100000);
        _exit(!send_bytes("c"));
    }
    CHECK(c>0);
    char buf[8];
    memset(buf,'?',sizeof buf);
    struct iovec v[]={{buf,1},{buf+1,2},{buf+3,5}};
    long start=now();
    int n=readv(slave,v,3);
    long elapsed=now()-start;
    CHECK(!reap(c) && n==3 && !memcmp(buf,"abc?????",8));
    /* The time before this process was scheduled is unknown. Only
     * test the minimum wait from the start of this read. */
    CHECK(elapsed>=200);
    return 0;
}
static int no_read(void) {
    CHECK(!setup(3,0,0) && send_bytes("a"));
    struct iovec iov[]={{NULL,0},{NULL,0}};
    CHECK(readv(slave,iov,2)==0);
    char ch;
    CHECK(read(slave,&ch,1)==1 && ch=='a');
    return 0;
}
int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    static const struct sample cases[]={
        {"immediate",0,0,8,"",0,"",SINGLE,"",0,0},
        {"immediate data",0,0,8,"ab",0,"",SINGLE,"ab",0,1},
        {"timeout",0,2,8,"",0,"",SINGLE,"",0,0},
        {"first byte",0,2,8,"",50,"a",SINGLE,"a",0,0},
        {"minimum",3,0,8,"a",80,"bc",SINGLE,"abc",0,0},
        {"capped",3,0,1,"a",0,"",SINGLE,"a",0,0},
        {"enough",3,0,8,"abcd",0,"",SINGLE,"abcd",0,1},
        {"gap",3,2,8,"a",100,"b",SINGLE,"ab",0,1},
        {"late first",2,2,8,"",300,"a",SINGLE,"a",0,0},
        {"gap full",3,2,8,"a",100,"bc",SINGLE,"abc",0,1},
        {"empty nb",3,2,8,"",0,"",NONBLOCK,"",EAGAIN,0},
        {"partial nb",3,0,8,"a",0,"",NONBLOCK,"a",0,0},
        {"empty zero",0,0,8,"",0,"",NONBLOCK,"",0,0},
        {"empty timed nb",0,2,8,"",0,"",NONBLOCK,"",EAGAIN,0},
        {"vector",3,0,8,"a",80,"bc",VECTOR,"abc",0,0},
        {"vector full",3,0,8,"abcd",0,"",VECTOR,"abcd",0,1},
        {"vector gap",3,2,8,"a",100,"b",VECTOR,"ab",0,1},
        {"vector first",0,2,8,"",50,"a",VECTOR,"a",0,0},
        {"vector timeout",0,2,8,"",0,"",VECTOR,"",0,0},
        {"restart timed empty",0,3,8,"",200,"a",RESTART,"a",0,0},
        {"interrupt timed empty",0,3,8,"",0,"",INTERRUPT,"",EINTR,0},
        {"interrupt empty",3,0,8,"",0,"",INTERRUPT,"",EINTR,0},
        {"interrupt",3,0,8,"a",0,"",INTERRUPT,"a",0,0},
        {"restart partial",3,2,8,"a",0,"",RESTART,"a",0,1},
        {"zero",3,0,0,"",0,"",ZERO,"",0,0},
        {"zero timed",0,2,0,"",0,"",ZERO,"",0,0},
        {"zero queued nb",3,0,0,"a",0,"",NONBLOCK,"",0,0}
    };
    static const struct {const char *name; int (*run)(void);} more[]={
        {"readiness",readiness},{"until full",until_full},{"no carry",no_carry},
        {"hangup",hangup},{"zero vector",no_read},{"delayed vector",delayed_vector}
    };
    const int groups=sizeof cases/sizeof cases[0];
    const int count=groups+sizeof more/sizeof more[0];
    int bad=0;
    for (int i=0;i<count;i++) {
        pid_t c=fork();
        if (!c) {
            alarm(90);
            _exit(i<groups ? sample(&cases[i]) : more[i-groups].run());
        }
        int status=reap(c);
        printf("  %s: %s status=%d\n",i<groups?cases[i].name:more[i-groups].name,
               status?"WRONG":"ok",status);
        bad+=status!=0;
    }
    printf("TTYMIN %s cases=%d failures=%d\n",bad?"FAIL":"PASS",count,bad);
    return bad!=0;
}
