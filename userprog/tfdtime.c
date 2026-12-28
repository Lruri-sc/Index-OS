/* timerfd: relative and absolute time, old settings, deferred reads,
 * readv as one counter and periodic expirations preserved by gettime. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define CHECK(expr) do { if (!(expr)) { int e=errno; printf("    line=%d %s errno=%d\n",__LINE__,#expr,e); return 1; } } while (0)
#define NB TFD_NONBLOCK
#define ABS TFD_TIMER_ABSTIME
static struct timespec ms(long t) {
    return (struct timespec){t/1000,(t%1000)*1000000L};
}
static long long nanos(struct timespec t) {
    return t.tv_sec*1000000000LL+t.tv_nsec;
}
static int live(struct timespec t,long limit) {
    return t.tv_sec>=0 && t.tv_nsec>=0 && t.tv_nsec<1000000000L &&
           t.tv_sec<=limit/1000 && nanos(t)>0 && nanos(t)<=limit*1000000LL;
}
static struct itimerspec spec(long first,long interval) {
    return (struct itimerspec){.it_value=ms(first),.it_interval=ms(interval)};
}
static int set(int fd,long first,long interval) {
    struct itimerspec t=spec(first,interval);
    return timerfd_settime(fd,0,&t,NULL);
}
static int ready(int f) {
    struct pollfd p={f,POLLIN|POLLOUT,0};
    return poll(&p,1,0)<0?-1:p.revents;
}
static int tick(int f,uint64_t expected) {
    uint64_t n=0;
    return read(f,&n,8)==8 && n==expected;
}
static int empty(int f) {
    uint64_t n=0;
    return read(f,&n,8)==-1 && errno==EAGAIN;
}
static int make(void) {
    return timerfd_create(CLOCK_MONOTONIC,NB);
}
static int invalid_clock(void) {
    CHECK(timerfd_create(CLOCK_PROCESS_CPUTIME_ID,0)==-1 && errno==EINVAL);
    CHECK(timerfd_create(CLOCK_THREAD_CPUTIME_ID,0)==-1 && errno==EINVAL);
    CHECK(timerfd_create(-1,0)==-1 && errno==EINVAL);
    return 0;
}
static int create_bits(void) {
    CHECK(timerfd_create(CLOCK_MONOTONIC,1)==-1 && errno==EINVAL);
    int f=timerfd_create(CLOCK_BOOTTIME,TFD_CLOEXEC|NB);
    CHECK(f>=0 && (fcntl(f,F_GETFD)&FD_CLOEXEC) && (fcntl(f,F_GETFL)&O_NONBLOCK));
    CHECK(empty(f));
    return 0;
}
static int wrong_fd(void) {
    int p[2];
    struct itimerspec t=spec(20,0),u;
    CHECK(!pipe(p));
    CHECK(timerfd_gettime(p[0],&u)==-1 && errno==EINVAL);
    CHECK(timerfd_settime(p[1],0,&t,NULL)==-1 && errno==EINVAL);
    CHECK(!close(p[0]) && timerfd_gettime(p[0],&u)==-1 && errno==EBADF);
    CHECK(timerfd_settime(-1,0,&t,NULL)==-1 && errno==EBADF);
    return 0;
}
static int bad(int which) {
    int f=make();
    struct itimerspec t=spec(60,0),u;
    CHECK(f>=0 && !set(f,4000,125));
    if(which==1)t.it_value.tv_sec=-1;
    if(which==2)t.it_value.tv_nsec=1000000000L;
    if(which==3)t.it_interval.tv_sec=-1;
    if(which==4)t.it_interval.tv_nsec=-1;
    if(which==5) {t=spec(0,0);t.it_interval.tv_nsec=1000000000L;}
    CHECK(timerfd_settime(f,which?0:4,&t,NULL)==-1 && errno==EINVAL);
    CHECK(!timerfd_gettime(f,&u) && live(u.it_value,4000) && nanos(u.it_interval)==125000000);
    return 0;
}
static int set_bits(void){return bad(0);}
static int negative(void){return bad(1);}
static int billion(void){return bad(2);}
static int interval_seconds(void){return bad(3);}
static int interval_nanos(void){return bad(4);}
static int bad_cancel(void){return bad(5);}
static int previous(void) {
    int f=make(),d=dup(f);
    struct itimerspec t=spec(4000,125),u;
    CHECK(f>=0 && d>=0 && !timerfd_settime(f,0,&t,&u));
    CHECK(!nanos(u.it_value) && !nanos(u.it_interval));
    t=spec(3000,75);
    CHECK(!timerfd_settime(d,0,&t,&u));
    CHECK(live(u.it_value,4000) && nanos(u.it_interval)==125000000);
    CHECK(!timerfd_gettime(f,&u) && live(u.it_value,3000) && nanos(u.it_interval)==75000000);
    return 0;
}
static int same_buffer(void) {
    int f=make();
    struct itimerspec t=spec(2000,33),u;
    CHECK(f>=0 && !set(f,4000,75));
    CHECK(!syscall(SYS_timerfd_settime,f,0,&t,&t));
    CHECK(live(t.it_value,4000) && nanos(t.it_interval)==75000000);
    CHECK(!timerfd_gettime(f,&u) && live(u.it_value,2000) && nanos(u.it_interval)==33000000);
    return 0;
}
static int disabled(void) {
    int f=make();
    struct itimerspec u;
    CHECK(f>=0 && !set(f,0,71) && !timerfd_gettime(f,&u));
    CHECK(!nanos(u.it_value) && nanos(u.it_interval)==71000000 && !ready(f) && empty(f));
    return 0;
}
static int fractional(void) {
    int f=make();
    struct itimerspec t=spec(4000,0),u;
    t.it_interval.tv_nsec=123456789;
    CHECK(f>=0 && !timerfd_settime(f,0,&t,NULL));
    CHECK(!timerfd_gettime(f,&u) && nanos(u.it_interval)==123456789);
    t.it_interval.tv_nsec=1;
    CHECK(!timerfd_settime(f,0,&t,&u) && nanos(u.it_interval)==123456789);
    CHECK(!timerfd_gettime(f,&u) && nanos(u.it_interval)==1);
    return 0;
}
static int cancel_pending(void) {
    int f=make();
    struct itimerspec t=spec(0,0),u;
    CHECK(f>=0 && !set(f,1,0));
    usleep(80000);
    CHECK(ready(f)==POLLIN && !timerfd_settime(f,0,&t,&u));
    CHECK(nanos(u.it_value)==0 && !ready(f) && empty(f));
    return 0;
}
static int recurring(int replace) {
    int f=make();
    struct itimerspec t=spec(4000,40),u;
    CHECK(f>=0 && !set(f,20,200));
    usleep(280000);
    CHECK(ready(f)==POLLIN);
    int rc=replace?timerfd_settime(f,0,&t,&u):timerfd_gettime(f,&u);
    CHECK(!rc && live(u.it_value,200) && nanos(u.it_interval)==200000000);
    if(replace) CHECK(!ready(f) && empty(f));
    else {
        uint64_t x;
        CHECK(ready(f)==POLLIN && !timerfd_gettime(f,&u) && live(u.it_value,200));
        CHECK(read(f,&x,8)==8 && x>=2);
    }
    return 0;
}
static int periodic_get(void){return recurring(0);}
static int periodic_old(void){return recurring(1);}
static int clock_test(int clock,int past) {
    int f=timerfd_create(clock,NB);
    struct itimerspec t={0},u;
    CHECK(f>=0 && !clock_gettime(clock,&t.it_value));
    if(past)t.it_value.tv_sec-=1;
    else t.it_value.tv_sec+=3;
    CHECK(!timerfd_settime(f,ABS,&t,NULL) && !timerfd_gettime(f,&u));
    if(past) CHECK(!nanos(u.it_value) && ready(f)==POLLIN && tick(f,1) && empty(f));
    else CHECK(live(u.it_value,3000) && !ready(f) && empty(f));
    return 0;
}
static int realtime_past(void){return clock_test(CLOCK_REALTIME,1);}
static int realtime_future(void){return clock_test(CLOCK_REALTIME,0);}
static int monotonic(void){return clock_test(CLOCK_MONOTONIC,0);}
static int boottime(void){return clock_test(CLOCK_BOOTTIME,0);}
static int alarm_clocks(void) {
    struct timespec a,b;
    CHECK(!clock_gettime(CLOCK_REALTIME,&a) && !clock_gettime(8,&b));
    CHECK(b.tv_sec>=a.tv_sec && b.tv_sec-a.tv_sec<=1);
    CHECK(!clock_test(8,0) && !clock_test(9,0));
    return 0;
}
static int alarm_rights(void) {
    uint32_t h[2]={0x20080522,0},d[6];
    int a=timerfd_create(8,NB),b=timerfd_create(9,NB);
    CHECK(a>=0 && b>=0 && !set(a,4000,47) && !set(b,4000,47));
    CHECK(!syscall(SYS_capget,h,d));
    d[3]&=~(1u<<3); /* CAP_WAKE_ALARM in the high word */
    CHECK(!syscall(SYS_capset,h,d));
    CHECK(timerfd_create(8,NB)==-1 && errno==EPERM);
    CHECK(timerfd_create(9,NB)==-1 && errno==EPERM);
    CHECK(set(a,0,0)==-1 && errno==EPERM);
    CHECK(set(b,0,0)==-1 && errno==EPERM);
    struct itimerspec u;
    CHECK(!timerfd_gettime(a,&u) && live(u.it_value,4000) && nanos(u.it_interval)==47000000);
    CHECK(!set(make(),40,0));
    return 0;
}
static int realtime_periods(void) {
    int f=timerfd_create(CLOCK_REALTIME,NB);
    struct itimerspec t={.it_interval={1,0}},u;
    CHECK(f>=0 && !clock_gettime(CLOCK_REALTIME,&t.it_value));
    t.it_value.tv_sec-=3;
    CHECK(!timerfd_settime(f,ABS,&t,NULL));
    CHECK(!timerfd_gettime(f,&u) && live(u.it_value,1000) && ready(f)==POLLIN);
    uint64_t n;
    CHECK(read(f,&n,8)==8 && n>=4);
    return 0;
}
static int joined(pid_t pid){
    int st=-1;
    return pid>0 && waitpid(pid,&st,0)==pid && st==0;
}
static int later(int action) {
    int f=timerfd_create(CLOCK_MONOTONIC,0);
    CHECK(f>=0);
    if(action) CHECK(!set(f,4000,0));
    pid_t c=fork();
    if(!c) {
        usleep(80000);
        if(action==1) {
            if(set(f,0,0))_exit(1);
            usleep(80000);
        }
        _exit(set(f,80,0)!=0);
    }
    CHECK(c>0);
    int ok=tick(f,1);
    CHECK(joined(c) && ok && !ready(f));
    return 0;
}
static int first_arm(void){return later(0);}
static int disarm_rearm(void){return later(1);}
static int earlier(void){return later(2);}
static volatile sig_atomic_t hits;
static void caught(int n){(void)n;hits++;}
static int interrupted(void){
    struct sigaction sa={.sa_handler=caught};
    int f=timerfd_create(CLOCK_MONOTONIC,0);
    CHECK(f>=0 && !sigaction(SIGUSR1,&sa,NULL));
    pid_t pid=getpid(),c=fork();
    if(!c) {usleep(80000);_exit(kill(pid,SIGUSR1)!=0);}
    CHECK(c>0);
    uint64_t x;
    int n=read(f,&x,8),err=errno;
    CHECK(joined(c) && hits==1 && n==-1 && err==EINTR);
    CHECK(!set(f,20,0) && tick(f,1));
    return 0;
}
static int restart(int vector) {
    struct sigaction sa={.sa_handler=caught,.sa_flags=SA_RESTART};
    int f=timerfd_create(CLOCK_MONOTONIC,0);
    CHECK(f>=0 && !sigaction(SIGUSR1,&sa,NULL) && !set(f,4000,0));
    pid_t pid=getpid(),c=fork();
    if(!c) {
        usleep(80000);
        if(kill(pid,SIGUSR1))_exit(1);
        usleep(80000);
        _exit(set(f,40,0)!=0);
    }
    CHECK(c>0);
    uint64_t x=0;
    struct iovec v[]={{&x,3},{(unsigned char *)&x+3,5}};
    int n=vector?readv(f,v,2):read(f,&x,8);
    CHECK(joined(c) && hits==1 && n==8 && x==1 && !ready(f));
    return 0;
}
static int restart_read(void){return restart(0);}
static int restart_vector(void){return restart(1);}
static int ceiling(void){
    int f=make();
    struct itimerspec t={.it_interval={INT64_MAX,999999999},.it_value={INT64_MAX,0}},u;
    CHECK(f>=0 && !timerfd_settime(f,0,&t,NULL) && !timerfd_gettime(f,&u));
    CHECK(u.it_interval.tv_sec==INT64_MAX/1000000000LL &&
          u.it_interval.tv_nsec==INT64_MAX%1000000000LL);
    CHECK(u.it_value.tv_sec>0 && u.it_value.tv_sec<=u.it_interval.tv_sec &&
          u.it_value.tv_nsec>=0 && u.it_value.tv_nsec<1000000000L && !ready(f));
    return 0;
}
static int inaccessible(void){
    int f=make();
    struct itimerspec u;
    size_t len=sysconf(_SC_PAGESIZE);
    void *p=mmap(NULL,len,PROT_NONE,MAP_ANONYMOUS|MAP_PRIVATE,-1,0);
    CHECK(p!=MAP_FAILED && f>=0 && !set(f,2000,31));
    CHECK(timerfd_settime(f,0,p,NULL)==-1 && errno==14);
    CHECK(timerfd_gettime(f,p)==-1 && errno==14);
    CHECK(!timerfd_gettime(f,&u) && live(u.it_value,2000) && nanos(u.it_interval)==31000000);
    CHECK(!munmap(p,len));
    return 0;
}
static int alias_flags(void) {
    int f=timerfd_create(CLOCK_MONOTONIC,0),a=dup(f);
    CHECK(f>=0 && a>=0 && !fcntl(a,F_SETFL,O_NONBLOCK));
    CHECK(empty(f) && !set(a,10,0));
    usleep(80000);
    CHECK(tick(f,1) && empty(a) && !close(f));
    CHECK(!fcntl(a,F_SETFL,0) && !set(a,30,0) && tick(a,1));
    return 0;
}
static int sizes(void) {
    uint64_t x[2]={0,17};
    int f=make();
    CHECK(f>=0 && !set(f,1,0));
    usleep(80000);
    CHECK(read(f,x,7)==-1 && errno==EINVAL && ready(f)==POLLIN);
    CHECK(read(f,x,sizeof x)==8 && x[0]==1 && x[1]==17 && empty(f));
    return 0;
}
static int split(void) {
    int f=make();
    unsigned char b[12];
    memset(b,0x88,sizeof b);
    struct iovec v[]={{b+1,3},{NULL,0},{b+5,5}};
    CHECK(f>=0 && !set(f,1,0));
    usleep(80000);
    CHECK(readv(f,v,2)==-1 && errno==EINVAL && ready(f)==POLLIN);
    CHECK(readv(f,v,3)==8 && !ready(f));
    uint64_t val;
    memcpy(&val,b+1,3);
    memcpy((unsigned char *)&val+3,b+5,5);
    CHECK(val==1 && b[0]==0x88 && b[4]==0x88 && b[10]==0x88 && b[11]==0x88);
    return 0;
}
static int future_vector(void) {
    uint64_t x=0,y=71;
    struct iovec v[]={{&x,8},{&y,8}};
    int f=timerfd_create(CLOCK_MONOTONIC,0);
    CHECK(f>=0 && !set(f,40,0) && readv(f,v,2)==8 && x==1 && y==71);
    return 0;
}
struct replacement { int fd,alias,other; size_t len; void *page; };
static void *change(void *arg){
    struct replacement *p=arg;
    usleep(80000);
    int bad=dup2(p->other,p->fd)!=p->fd;
    if(p->page && mprotect(p->page,p->len,PROT_NONE)) bad=1;
    if(set(p->alias,40,0))bad=1;
    return bad?arg:NULL;
}
static int hold(int vector){
    int f=timerfd_create(CLOCK_MONOTONIC,0);
    struct replacement r={f,dup(f),eventfd(17,EFD_NONBLOCK),sysconf(_SC_PAGESIZE),NULL};
    CHECK(f>=0 && r.alias>=0 && r.other>=0);
    uint64_t x=0;
    if(vector) {
        r.page=mmap(NULL,r.len,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        CHECK(r.page!=MAP_FAILED);
        struct iovec *v=r.page;
        v[0]=(struct iovec){&x,3};
        v[1]=(struct iovec){(unsigned char *)&x+3,5};
    }
    pthread_t th;
    void *err=NULL;
    CHECK(!pthread_create(&th,NULL,change,&r));
    int n=vector?readv(f,r.page,2):read(f,&x,8);
    CHECK(!pthread_join(th,&err) && !err && n==8 && x==1 && tick(f,17));
    CHECK(!ready(r.alias));
    if(vector) CHECK(!munmap(r.page,r.len));
    return 0;
}
static int preserved(void){return hold(0);}
static int preserved_vector(void){return hold(1);}
static int old_target(void) {
    int f=make();
    size_t len=sysconf(_SC_PAGESIZE);
    void *page=mmap(NULL,len,PROT_READ,MAP_ANONYMOUS|MAP_PRIVATE,-1,0);
    struct itimerspec t=spec(4000,87),u;
    CHECK(f>=0 && page!=MAP_FAILED && !set(f,2000,11));
    CHECK(timerfd_settime(f,0,&t,page)==-1 && errno==14);
    CHECK(!timerfd_gettime(f,&u) && live(u.it_value,4000) && nanos(u.it_interval)==87000000);
    CHECK(!munmap(page,len));
    return 0;
}
static int nested(void) {
    int f=make(),a=epoll_create1(0),b=epoll_create1(0);
    struct epoll_event ev={.events=EPOLLIN|EPOLLET,.data.u64=11},out;
    CHECK(f>=0 && a>=0 && b>=0 && !epoll_ctl(a,EPOLL_CTL_ADD,f,&ev));
    ev.events=EPOLLIN;ev.data.u64=22;
    CHECK(!epoll_ctl(b,EPOLL_CTL_ADD,a,&ev));
    for(int i=0;i<3;i++) {
        CHECK(!set(f,40,0) && epoll_wait(b,&out,1,1000)==1 && out.data.u64==22);
        CHECK(ready(a)==POLLIN && epoll_wait(a,&out,1,0)==1 && out.data.u64==11);
        CHECK(!ready(a) && tick(f,1) && !ready(f));
    }
    return 0;
}
int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    static const struct { const char *name;int (*fn)(void); } tests[]={
        {"invalid clock",invalid_clock},{"create bits",create_bits},{"wrong fd",wrong_fd},
        {"set bits",set_bits},{"negative",negative},{"billion",billion},
        {"interval seconds",interval_seconds},{"interval nanos",interval_nanos},{"bad cancel",bad_cancel},
        {"previous",previous},{"same buffer",same_buffer},{"disabled",disabled},
        {"fractional",fractional},{"cancel pending",cancel_pending},{"periodic get",periodic_get},
        {"periodic old",periodic_old},{"realtime past",realtime_past},{"realtime future",realtime_future},
        {"monotonic",monotonic},{"boottime",boottime},{"realtime periods",realtime_periods},
        {"alarm clocks",alarm_clocks},{"alarm rights",alarm_rights},
        {"first arm",first_arm},{"disarm rearm",disarm_rearm},{"earlier",earlier},
        {"interrupted",interrupted},{"restart read",restart_read},{"restart vector",restart_vector},
        {"ceiling",ceiling},{"inaccessible",inaccessible},{"alias flags",alias_flags},{"sizes",sizes},
        {"split",split},{"future vector",future_vector},{"preserved",preserved},
        {"preserved vector",preserved_vector},{"old target",old_target},{"nested",nested}
    };
    int count=sizeof tests/sizeof tests[0],bad=0;
    for(int i=0;i<count;i++){
        pid_t c=fork();
        if(!c){ alarm(10);_exit(tests[i].fn()); }
        int ok=joined(c);
        printf("  %s: %s status=%d\n",tests[i].name,ok?"ok":"WRONG",!ok);
        bad+=!ok;
    }
    printf("TFDTIME %s cases=%d failures=%d\n",bad?"FAIL":"PASS",count,bad);
    return bad!=0;
}
