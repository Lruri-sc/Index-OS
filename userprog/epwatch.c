/* Polling an epoll file must not consume its registrations or fabricate
 * a writable event. Nested readiness follows the underlying description. */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) { int err=errno; \
    printf("    line=%d %s errno=%d\n",__LINE__,#x,err);return 1; } } while(0)
#define RD (EPOLLIN|EPOLLRDNORM)
#define BOTH (RD|EPOLLOUT)
static int make_ep(void) { return epoll_create1(EPOLL_CLOEXEC); }
static int attach(int q,int target,int op,uint32_t flags,uint64_t key) {
    struct epoll_event ev={.events=flags,.data.u64=key};
    return epoll_ctl(q,op,target,&ev);
}
static int add(int q,int f,uint32_t flags,uint64_t key) {
    return attach(q,f,EPOLL_CTL_ADD,flags,key);
}
static int mod(int q,int f,uint32_t flags,uint64_t key) {
    return attach(q,f,EPOLL_CTL_MOD,flags,key);
}
static int del(int q,int f){ return epoll_ctl(q,EPOLL_CTL_DEL,f,NULL); }
static int mask(int f,int events) {
    struct pollfd p={f,events,0};
    return poll(&p,1,0)<0 ? -1 : p.revents;
}
static int pick(int q,int timeout,uint32_t flags,uint64_t key) {
    struct epoll_event ev={0};
    int n=epoll_wait(q,&ev,1,timeout);
    if(n==1 && ev.events==flags && ev.data.u64==key) return 1;
    printf("    waited=%d mask=%x key=%llu\n",n,ev.events,(unsigned long long)ev.data.u64);
    return 0;
}
static int quiet(int q){
    struct epoll_event ev={0};
    return epoll_wait(q,&ev,1,0)==0;
}
static int send_one(int f) {
    uint64_t x=1;
    return write(f,&x,8)==8;
}
static int take(int f,uint64_t want) {
    uint64_t v=0;
    return read(f,&v,8)==8 && v==want;
}
static int joined(pid_t c){
    int st=-1;
    return c>0 && waitpid(c,&st,0)==c && st==0;
}
static int selected(int q,int readable) {
    fd_set r,w,x;
    FD_ZERO(&r);FD_ZERO(&w);FD_ZERO(&x);
    FD_SET(q,&r);FD_SET(q,&w);FD_SET(q,&x);
    struct timeval tv={0,0};
    return select(q+1,&r,&w,&x,&tv)==readable && !!FD_ISSET(q,&r)==readable &&
        !FD_ISSET(q,&w) && !FD_ISSET(q,&x);
}

static int empty(void) {
    int q=make_ep();
    CHECK(q>=0 && quiet(q) && !mask(q,BOTH) && !mask(q,EPOLLOUT));
    return 0;
}
static int direct(void) {
    int q=make_ep(),f=eventfd(1,EFD_NONBLOCK);
    CHECK(q>=0 && f>=0 && !add(q,f,EPOLLIN,7));
    CHECK(mask(q,BOTH)==RD && mask(q,EPOLLRDNORM)==EPOLLRDNORM);
    CHECK(mask(q,EPOLLOUT)==0 && pick(q,0,EPOLLIN,7));
    CHECK(take(f,1) && mask(q,BOTH)==0 && quiet(q));
    return 0;
}
static int sets(void) {
    int q=make_ep(),f=eventfd(0,0);
    CHECK(q>=0 && f>=0 && !add(q,f,EPOLLIN|EPOLLET,1));
    CHECK(selected(q,0) && send_one(f) && selected(q,1) && selected(q,1));
    CHECK(pick(q,0,EPOLLIN,1) && selected(q,0));
    return 0;
}
static int level(void) {
    int a=make_ep(),b=make_ep(),f=eventfd(0,EFD_NONBLOCK);
    CHECK(a>=0 && b>=0 && f>=0 && !add(a,b,BOTH,0x123456789ULL));
    CHECK(quiet(a) && !add(b,f,EPOLLIN,5) && quiet(a));
    CHECK(send_one(f) && pick(a,0,RD,0x123456789ULL) && pick(a,0,RD,0x123456789ULL));
    CHECK(pick(b,0,EPOLLIN,5) && pick(a,0,RD,0x123456789ULL));
    CHECK(take(f,1) && quiet(a) && !mask(a,BOTH));
    return 0;
}
static int inner_edge(void) {
    int a=make_ep(),b=make_ep(),f=eventfd(1,EFD_NONBLOCK);
    CHECK(a>=0 && b>=0 && f>=0 && !add(a,b,EPOLLIN,1) && !add(b,f,EPOLLIN|EPOLLET,2));
    CHECK(pick(a,0,EPOLLIN,1) && pick(a,0,EPOLLIN,1));
    CHECK(mask(b,EPOLLIN)==1 && pick(b,0,EPOLLIN,2) && quiet(a));
    CHECK(!mask(b,BOTH) && send_one(f) && pick(a,0,EPOLLIN,1));
    CHECK(pick(b,0,EPOLLIN,2) && quiet(a) && take(f,2));
    return 0;
}
static int inner_once(void) {
    int a=make_ep(),b=make_ep(),f=eventfd(1,0);
    CHECK(a>=0 && b>=0 && f>=0 && !add(a,b,EPOLLIN,1) && !add(b,f,EPOLLIN|EPOLLONESHOT,2));
    CHECK(pick(a,0,EPOLLIN,1) && pick(b,0,EPOLLIN,2) && quiet(a));
    CHECK(send_one(f) && quiet(a) && !mask(b,BOTH));
    CHECK(!mod(b,f,EPOLLIN|EPOLLONESHOT,3) && pick(a,0,EPOLLIN,1));
    CHECK(pick(b,0,EPOLLIN,3) && quiet(a));
    return 0;
}
static int outer_edge(void) {
    int a=make_ep(),b=make_ep(),f=eventfd(0,EFD_NONBLOCK);
    CHECK(a>=0 && b>=0 && f>=0 && !add(a,b,EPOLLIN|EPOLLET,1) && !add(b,f,EPOLLIN,2));
    CHECK(send_one(f) && pick(a,0,EPOLLIN,1) && quiet(a));
    CHECK(mask(b,RD)==RD && quiet(a));
    CHECK(send_one(f) && pick(a,0,EPOLLIN,1) && quiet(a));
    CHECK(take(f,2) && send_one(f) && pick(a,0,EPOLLIN,1) && quiet(a));
    return 0;
}
static int outer_once(void) {
    int a=make_ep(),b=make_ep(),f=eventfd(0,EFD_NONBLOCK);
    CHECK(a>=0 && b>=0 && f>=0 && !add(a,b,EPOLLIN|EPOLLONESHOT,9));
    CHECK(!add(b,f,EPOLLIN,8) && quiet(a) && send_one(f));
    CHECK(pick(a,0,EPOLLIN,9) && quiet(a) && mask(b,RD)==RD);
    CHECK(!mod(a,b,EPOLLIN|EPOLLONESHOT,4) && pick(a,0,EPOLLIN,4) && quiet(a));
    CHECK(pick(b,0,EPOLLIN,8) && take(f,1));
    return 0;
}
static int wrong_direction(void) {
    int a=make_ep(),b=make_ep(),f=eventfd(1,EFD_NONBLOCK);
    CHECK(a>=0 && b>=0 && f>=0 && !add(b,f,EPOLLIN,1));
    CHECK(!add(a,b,EPOLLOUT,3) && quiet(a));
    CHECK(!mod(a,b,EPOLLRDNORM,4) && pick(a,0,EPOLLRDNORM,4));
    CHECK(!mod(a,b,0,5) && quiet(a));
    return 0;
}
static int hangup(void) {
    int a=make_ep(),b=make_ep(),p[2];
    CHECK(a>=0 && b>=0 && !pipe(p) && !add(b,p[0],0,9) && !add(a,b,BOTH,10));
    CHECK(quiet(a) && !close(p[1]) && pick(a,0,RD,10));
    CHECK(pick(b,0,EPOLLHUP,9) && !close(p[0]) && quiet(a));
    return 0;
}
static int alias(void) {
    int a=make_ep(),b=make_ep(),f=eventfd(0,EFD_NONBLOCK),d=dup(b);
    CHECK(a>=0 && b>=0 && f>=0 && d>=0 && !add(b,f,EPOLLIN,1) && !add(a,b,EPOLLIN,2));
    CHECK(!close(b));
    int other=eventfd(0,EFD_NONBLOCK);
    CHECK(other==b && send_one(other) && quiet(a));
    CHECK(send_one(f) && pick(a,0,EPOLLIN,2) && pick(d,0,EPOLLIN,1));
    CHECK(!close(d) && quiet(a) && take(other,1));
    return 0;
}
static int self(void) {
    int q=make_ep(),d=dup(q);
    CHECK(q>=0 && d>=0 && add(q,d,EPOLLIN,1)==-1 && errno==EINVAL);
    CHECK(add(d,q,EPOLLIN,1)==-1 && errno==EINVAL);
    return 0;
}
static int cycle2(void) {
    int a=make_ep(),b=make_ep();
    CHECK(a>=0 && b>=0 && !add(a,b,EPOLLIN,1));
    CHECK(add(b,a,EPOLLIN,2)==-1 && errno==ELOOP);
    CHECK(!del(a,b) && !add(b,a,EPOLLIN,2) && quiet(b));
    return 0;
}
static int cycle3(void) {
    int a=make_ep(),b=make_ep(),c=make_ep(),d=dup(a);
    CHECK(a>=0 && b>=0 && c>=0 && d>=0);
    CHECK(!add(a,b,EPOLLIN,1) && !add(b,c,EPOLLOUT,2));
    CHECK(add(c,d,EPOLLIN,3)==-1 && errno==ELOOP);
    CHECK(!del(a,b) && !add(c,d,EPOLLIN,3) && quiet(c));
    return 0;
}
static int disabled_loop(void) {
    int a=make_ep(),b=make_ep(),f=eventfd(1,0);
    CHECK(a>=0 && b>=0 && f>=0 && !add(b,f,EPOLLIN,8));
    CHECK(!add(a,b,EPOLLIN|EPOLLONESHOT,1) && pick(a,0,EPOLLIN,1));
    CHECK(add(b,a,EPOLLIN,2)==-1 && errno==ELOOP);
    return 0;
}
static int competing(void) {
    int p[2],a=make_ep(),b=make_ep();
    CHECK(a>=0 && b>=0 && !pipe(p));
    for(int i=0;i<48;i++) {
        pid_t c=fork();
        if(!c) {
            char x;
            if(read(p[0],&x,1)!=1) _exit(2);
            int r=add(b,a,EPOLLIN,2);
            _exit(!r?0:r==-1 && errno==ELOOP?1:2);
        }
        CHECK(c>0 && write(p[1],"g",1)==1);
        int r=add(a,b,EPOLLIN,1),err=errno,st=-1;
        CHECK(waitpid(c,&st,0)==c && WIFEXITED(st));
        CHECK((!r && WEXITSTATUS(st)==1) || (r==-1 && err==ELOOP && WEXITSTATUS(st)==0));
        CHECK(!(!r?del(a,b):del(b,a)));
    }
    return 0;
}
static int diamond(void) {
    int a=make_ep(),b=make_ep(),c=make_ep(),d=make_ep(),f=eventfd(0,EFD_NONBLOCK);
    CHECK(a>=0 && b>=0 && c>=0 && d>=0 && f>=0);
    CHECK(!add(a,b,EPOLLIN,1) && !add(a,c,EPOLLIN,2) && !add(b,d,EPOLLIN,3));
    CHECK(!add(c,d,EPOLLIN,4) && !add(d,f,EPOLLIN|EPOLLET,5));
    CHECK(quiet(a) && send_one(f));
    struct epoll_event ev[2]={{0}};
    CHECK(epoll_wait(a,ev,2,0)==2 && ev[0].events==1 && ev[1].events==1);
    CHECK((ev[0].data.u64==1 && ev[1].data.u64==2) || (ev[0].data.u64==2 && ev[1].data.u64==1));
    CHECK(pick(b,0,EPOLLIN,3) && pick(c,0,EPOLLIN,4) && pick(d,0,EPOLLIN,5));
    CHECK(quiet(a) && quiet(b) && quiet(c) && quiet(d));
    return 0;
}
static int deferred(int mode) {
    int a=make_ep(),b=make_ep(),d=make_ep(),f=eventfd(0,EFD_NONBLOCK);
    CHECK(a>=0 && b>=0 && d>=0 && f>=0);
    CHECK(!add(a,b,EPOLLIN,1) && !add(b,d,EPOLLIN,2));
    if(mode==2) CHECK(send_one(f)); else CHECK(!add(d,f,EPOLLIN|EPOLLET,3));
    pid_t child=fork();
    if(!child) {
        usleep(80000);
        _exit(mode==2 ? add(d,f,EPOLLIN|EPOLLET,3)!=0 : !send_one(f));
    }
    CHECK(child>0);
    if(mode==1) {
        struct pollfd p={a,EPOLLIN,0};
        CHECK(poll(&p,1,1000)==1 && p.revents==EPOLLIN);
    } else CHECK(pick(a,1000,EPOLLIN,1));
    int actual=mask(mode==2?d:f,EPOLLIN);
    CHECK(joined(child) && actual==EPOLLIN);
    CHECK(pick(b,0,EPOLLIN,2) && pick(d,0,EPOLLIN,3) && quiet(a));
    return 0;
}
static int woke(void) {return deferred(0);}
static int polled(void) {return deferred(1);}
static int added(void) {return deferred(2);}
static int other_table(void) {
    int a=make_ep(),b=make_ep(),f=eventfd(0,EFD_NONBLOCK),p[2],r[2];
    CHECK(a>=0 && b>=0 && f>=0 && !pipe(p) && !pipe(r));
    CHECK(!add(a,b,EPOLLIN,1) && !add(b,f,EPOLLIN|EPOLLET,2));
    pid_t c=fork();
    if(!c){
        alarm(10);
        close(p[1]);close(r[0]);
        char x;
        if(read(p[0],&x,1)!=1 || !send_one(f) || write(r[1],"s",1)!=1) _exit(1);
        if(read(p[0],&x,1)!=1 || !pick(b,0,EPOLLIN,2) || write(r[1],"r",1)!=1) _exit(1);
        _exit(0);
    }
    char x;
    CHECK(c>0 && !close(p[0]) && !close(r[1]) && !close(b) && !close(f));
    int early=quiet(a);
    CHECK(write(p[1],"g",1)==1 && read(r[0],&x,1)==1 && x=='s');
    int arrived=pick(a,0,EPOLLIN,1);
    CHECK(write(p[1],"g",1)==1 && read(r[0],&x,1)==1 && x=='r');
    CHECK(joined(c) && early && arrived && quiet(a));
    return 0;
}
static int depth(void) {
    int e[6],f=eventfd(1,EFD_NONBLOCK);
    CHECK(f>=0);
    for(int i=0;i<6;i++) CHECK((e[i]=make_ep())>=0);
    CHECK(!add(e[5],f,EPOLLIN|EPOLLET,6));
    for(int i=4;i>=1;i--) CHECK(!add(e[i],e[i+1],EPOLLIN,i+1));
    CHECK(pick(e[1],0,EPOLLIN,2));
    CHECK(add(e[0],e[1],EPOLLIN,1)==-1 && errno==ELOOP);
    CHECK(!del(e[3],e[4]) && !add(e[0],e[1],EPOLLIN,1));
    CHECK(add(e[3],e[4],EPOLLIN,4)==-1 && errno==ELOOP);
    CHECK(!del(e[0],e[1]) && !add(e[3],e[4],EPOLLIN,4));
    CHECK(pick(e[1],0,EPOLLIN,2) && pick(e[5],0,EPOLLIN,6) && quiet(e[1]));
    return 0;
}
static int filter(void) {
    int a=make_ep(),b=make_ep(),f=eventfd(1,0);
    CHECK(a>=0 && b>=0 && f>=0);
    CHECK(!add(a,b,EPOLLIN,1) && !add(b,f,EPOLLPRI,2));
    CHECK(quiet(a) && quiet(b));
    CHECK(!mod(b,f,EPOLLOUT,3) && pick(a,0,EPOLLIN,1));
    CHECK(pick(b,0,EPOLLOUT,3) && !del(b,f) && quiet(a));
    return 0;
}
static int refresh(void) {
    int a=make_ep(),b=make_ep(),f=eventfd(1,0),g=eventfd(1,0);
    CHECK(a>=0 && b>=0 && f>=0 && g>=0);
    CHECK(!add(a,b,EPOLLIN|EPOLLET,3) && !add(b,f,EPOLLIN,1));
    CHECK(pick(a,0,EPOLLIN,3) && quiet(a));
    CHECK(!add(b,g,EPOLLIN,2) && pick(a,0,EPOLLIN,3) && quiet(a));
    CHECK(!del(b,g) && quiet(a));
    CHECK(!mod(b,f,EPOLLIN,42) && pick(a,0,EPOLLIN,3) && quiet(a));
    CHECK(pick(b,0,EPOLLIN,42));
    return 0;
}
static int recycle(void) {
    int root=make_ep(),f=eventfd(0,EFD_NONBLOCK);
    CHECK(root>=0 && f>=0);
    int bad=0;
    for (int i=0;i<64;i++) {
        int a=make_ep(),b=make_ep();
        CHECK(a>=0 && b>=0 && !add(root,a,EPOLLIN,i+1));
        CHECK(!add(a,b,EPOLLIN|EPOLLET,3) && !add(b,f,EPOLLIN|EPOLLET,4));
        bad+=!quiet(root);
        CHECK(send_one(f) && pick(root,0,EPOLLIN,i+1));
        CHECK(pick(b,0,EPOLLIN,4) && take(f,1));
        bad+=!quiet(root);
        CHECK(!close(a) && !close(b) && quiet(root));
    }
    printf("    reuse incorrect observations=%d/128\n",bad);
    CHECK(bad==0);
    return 0;
}
int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    static const struct {const char *name; int (*run)(void);} tests[]={
        {"empty",empty},{"direct",direct},{"sets",sets},{"level",level},
        {"inner edge",inner_edge},{"inner once",inner_once},{"outer edge",outer_edge},
        {"outer once",outer_once},{"wrong direction",wrong_direction},{"hangup",hangup},
        {"alias",alias},{"self",self},{"cycle2",cycle2},{"cycle3",cycle3},
        {"disabled loop",disabled_loop},{"competing",competing},{"diamond",diamond},
        {"woke",woke},{"polled",polled},{"added",added},{"other table",other_table},
        {"depth",depth},{"filter",filter},{"refresh",refresh},{"recycle",recycle}
    };
    const int count=sizeof tests/sizeof tests[0];
    int failed=0;
    for(int i=0;i<count;i++) {
        pid_t p=fork();
        if(!p) { alarm(90); _exit(tests[i].run()); }
        int ok=joined(p);
        printf("  %s: %s status=%d\n",tests[i].name,ok?"ok":"WRONG",!ok);
        failed+=!ok;
    }
    printf("EPWATCH %s cases=%d failures=%d\n",failed?"FAIL":"PASS",count,failed);
    return failed!=0;
}
