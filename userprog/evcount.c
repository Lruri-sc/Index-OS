/* eventfd counter limits, waiter identity and whole increments. */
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
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { int saved=errno; \
    printf("    line=%d %s errno=%d\n",__LINE__,#x,saved); return 1; } } while(0)
static const uint64_t cap=UINT64_MAX-1;
static int put(int f,uint64_t x) { return write(f,&x,sizeof x); }
static int take(int f,uint64_t want) {
    uint64_t value=0;
    return read(f,&value,8)==8 && value==want;
}
static int ready(int f) {
    struct pollfd x={f,POLLIN|POLLOUT,0};
    return poll(&x,1,0)<0 ? -1 : x.revents;
}
static int reap(pid_t p) {
    int st=-1;
    return p>0 && waitpid(p,&st,0)==p && st==0;
}

static int flags(void) {
    CHECK(eventfd(0,2)==-1 && errno==EINVAL);
    CHECK(eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC|4)==-1 && errno==EINVAL);
    int f=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC|EFD_SEMAPHORE);
    CHECK(f>=0 && fcntl(f,F_GETFD)==FD_CLOEXEC && (fcntl(f,F_GETFL)&O_NONBLOCK));
    CHECK(put(f,2)==8 && take(f,1) && take(f,1) && ready(f)==POLLOUT);
    return 0;
}
static int basic(void) {
    int f=eventfd(UINT32_MAX,EFD_NONBLOCK);
    CHECK(f>=0 && take(f,UINT32_MAX) && ready(f)==POLLOUT);
    CHECK(put(f,0)==8 && ready(f)==POLLOUT);
    uint64_t x=1;
    CHECK(write(f,&x,7)==-1 && errno==EINVAL && ready(f)==POLLOUT);
    CHECK(put(f,UINT64_MAX)==-1 && errno==EINVAL);
    CHECK(put(f,cap)==8 && ready(f)==POLLIN);
    CHECK(put(f,0)==8 && ready(f)==POLLIN);
    CHECK(read(f,&x,7)==-1 && errno==EINVAL && take(f,cap));
    CHECK(read(f,&x,8)==-1 && errno==EAGAIN);
    return 0;
}
static int full(void) {
    int f=eventfd(0,EFD_NONBLOCK);
    CHECK(f>=0 && put(f,cap)==8 && ready(f)==POLLIN);
    CHECK(put(f,1)==-1 && errno==EAGAIN);
    CHECK(ready(f)==POLLIN && take(f,cap) && ready(f)==POLLOUT);
    CHECK(put(f,1)==8 && take(f,1));
    return 0;
}
static int near(void) {
    int f=eventfd(0,EFD_NONBLOCK);
    CHECK(f>=0 && put(f,cap-2)==8 && ready(f)==(POLLIN|POLLOUT));
    CHECK(put(f,3)==-1 && errno==EAGAIN && ready(f)==(POLLIN|POLLOUT));
    CHECK(take(f,cap-2));
    CHECK(put(f,cap-2)==8 && put(f,2)==8 && ready(f)==POLLIN && take(f,cap));
    CHECK(put(f,1)==8 && put(f,cap)==-1 && errno==EAGAIN && take(f,1));
    return 0;
}
static int alias(void) {
    int f=eventfd(0,0),d=dup(f);
    CHECK(f>=0 && d>=0 && !fcntl(d,F_SETFL,O_NONBLOCK));
    CHECK(put(f,cap)==8 && put(f,1)==-1 && errno==EAGAIN);
    CHECK(!close(f) && take(d,cap));
    return 0;
}
static int semaphore(void) {
    int f=eventfd(0,EFD_SEMAPHORE|EFD_NONBLOCK);
    CHECK(f>=0 && put(f,cap)==8 && take(f,1) && ready(f)==(POLLIN|POLLOUT));
    CHECK(put(f,2)==-1 && errno==EAGAIN && ready(f)==(POLLIN|POLLOUT));
    CHECK(put(f,1)==8 && ready(f)==POLLIN && take(f,1));
    return 0;
}
static int edges(void) {
    int f=eventfd(0,EFD_NONBLOCK),ep=epoll_create1(0);
    struct epoll_event ev={.events=EPOLLIN|EPOLLET,.data.u64=0xabcdef1234567890ULL};
    CHECK(ep>=0 && f>=0 && put(f,cap-1)==8 && !epoll_ctl(ep,EPOLL_CTL_ADD,f,&ev));
    CHECK(epoll_wait(ep,&ev,1,0)==1 && ev.data.u64==0xabcdef1234567890ULL);
    int n=put(f,2),er=errno;
    CHECK(epoll_wait(ep,&ev,1,0)==0 && n==-1 && er==EAGAIN);
    CHECK(put(f,1)==8 && epoll_wait(ep,&ev,1,0)==1 && ev.events==EPOLLIN);
    ev.events=EPOLLOUT|EPOLLET;
    CHECK(!epoll_ctl(ep,EPOLL_CTL_MOD,f,&ev) && !epoll_wait(ep,&ev,1,0));
    CHECK(take(f,cap) && epoll_wait(ep,&ev,1,0)==1 && ev.events==EPOLLOUT);
    CHECK(!epoll_wait(ep,&ev,1,0));
    return 0;
}
static int vector_nb(void) {
    int f=eventfd(0,EFD_NONBLOCK);
    uint64_t a=cap-1,b=2;
    struct iovec v[]={{&a,8},{NULL,0},{&b,8}};
    CHECK(f>=0 && writev(f,v,3)==8 && take(f,cap-1));
    CHECK(put(f,cap)==8 && writev(f,v+2,1)==-1 && errno==EAGAIN && take(f,cap));
    return 0;
}
static volatile sig_atomic_t hits;
static void caught(int s) {(void)s; ++hits;}
static int arm(int restart) {
    struct sigaction sa={.sa_handler=caught,.sa_flags=restart?SA_RESTART:0};
    struct itimerval t={{0,0},{0,100000}};
    return sigaction(SIGALRM,&sa,NULL)==0 && setitimer(ITIMER_REAL,&t,NULL)==0;
}
static int interrupt(void) {
    int f=eventfd(0,0);
    CHECK(f>=0 && put(f,cap-1)==8 && arm(0));
    int n=put(f,2),er=errno;
    alarm(0);
    CHECK(n==-1 && er==EINTR && hits==1 && take(f,cap-1));
    return 0;
}
static int partial(void) {
    int f=eventfd(0,0);
    uint64_t a=cap-1,b=2;
    struct iovec v[]={{&a,8},{&b,8}};
    CHECK(f>=0 && arm(1));
    int n=writev(f,v,2);
    alarm(0);
    CHECK(n==8 && hits==1 && take(f,cap-1));
    return 0;
}
static int waited(int restart,int vector) {
    int f=eventfd(0,0),d=dup(f);
    CHECK(f>=0 && d>=0);
    uint64_t a=cap-1,b=2;
    struct iovec v[]={{&a,8},{&b,8}};
    if (!vector) CHECK(put(f,a)==8);
    pid_t c=fork();
    if (!c) {
        usleep(restart?200000:80000);
        _exit(!take(f,a));
    }
    CHECK(c>0);
    if (restart) CHECK(arm(1));
    int n=vector?writev(d,v,2):put(d,b);
    alarm(0);
    CHECK(reap(c) && hits==restart && n==(vector?16:8));
    CHECK(!fcntl(f,F_SETFL,O_NONBLOCK) && take(f,b) && ready(f)==POLLOUT);
    return 0;
}
static int drain(void){return waited(0,0);}
static int restart(void){return waited(1,0);}
static int vector_wait(void){return waited(0,1);}

static int two_steps(void) {
    int f=eventfd(0,EFD_SEMAPHORE);
    CHECK(f>=0 && put(f,cap)==8);
    pid_t c=fork();
    if (!c) {
        usleep(80000);
        if(!take(f,1) || ready(f)!=(POLLIN|POLLOUT)) _exit(1);
        usleep(80000);
        if(ready(f)!=(POLLIN|POLLOUT)) _exit(2);
        _exit(!take(f,1));
    }
    CHECK(c>0);
    int n=put(f,2);
    CHECK(reap(c) && n==8 && ready(f)==POLLIN);
    return 0;
}
struct work { int fd,alias,other; uint64_t increment; };
static void *replace(void *ptr) {
    struct work *p=ptr;
    usleep(80000);
    if (dup2(p->other,p->fd)!=p->fd) return ptr;
    __atomic_store_n(&p->increment,7,__ATOMIC_RELEASE);
    return take(p->alias,cap-1)?NULL:ptr;
}
static int reuse(void) {
    int f=eventfd(0,0);
    struct work w={f,dup(f),eventfd(13,EFD_NONBLOCK),2};
    CHECK(f>=0 && w.alias>=0 && w.other>=0 && put(f,cap-1)==8);
    pthread_t t;
    void *err=NULL;
    CHECK(!pthread_create(&t,NULL,replace,&w));
    int n=write(f,&w.increment,8);
    CHECK(!pthread_join(t,&err) && !err && n==8);
    CHECK(!fcntl(w.alias,F_SETFL,O_NONBLOCK) && take(w.alias,2) && take(f,13));
    return 0;
}
struct mapped {
    int fd,alias,other;
    size_t len;
    void *page;
};
static void *withdraw(void *arg) {
    struct mapped *m=arg;
    usleep(80000);
    int bad=dup2(m->other,m->fd)!=m->fd;
    if (mprotect(m->page,m->len,PROT_NONE)) bad=1;
    if (!take(m->alias,cap-1)) bad=1;
    return bad ? arg : NULL;
}
static int saved(int vector) {
    int f=eventfd(0,0);
    size_t len=sysconf(_SC_PAGESIZE);
    void *page=mmap(0,len,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(f>=0 && page!=MAP_FAILED);
    struct mapped m={f,dup(f),eventfd(13,EFD_NONBLOCK),len,page};
    CHECK(m.alias>=0 && m.other>=0);
    struct iovec *v=page;
    uint64_t a=cap-1,c=3,*second=(uint64_t *)(v+3);
    *second=2;
    v[0]=(struct iovec){&a,8};
    v[1]=(struct iovec){second,8};
    v[2]=(struct iovec){&c,8};
    if (!vector) CHECK(put(f,a)==8);
    pthread_t t;
    void *err=NULL;
    CHECK(!pthread_create(&t,NULL,withdraw,&m));
    int n=vector?writev(f,v,3):write(f,second,8);
    CHECK(!pthread_join(t,&err) && !err && n==(vector?24:8));
    CHECK(!fcntl(m.alias,F_SETFL,O_NONBLOCK) && take(m.alias,vector?5:2) && take(f,13));
    CHECK(!munmap(page,len));
    return 0;
}
static int hidden(void){return saved(0);}
static int hidden_vector(void){return saved(1);}
static int vector_errors(void) {
    int f=eventfd(0,EFD_NONBLOCK);
    uint64_t a=11,b=UINT64_MAX;
    struct iovec v[]={{&a,8},{&b,8}};
    CHECK(f>=0 && writev(f,v,2)==8 && take(f,a));
    v[1].iov_len=7;
    CHECK(writev(f,v,2)==8 && take(f,a));
    CHECK(writev(f,v+1,1)==-1 && errno==EINVAL && ready(f)==POLLOUT);
    return 0;
}
static int sizes(void) {
    uint64_t a[2]={3,9};
    struct iovec v[]={{a,sizeof a},{a,8}};
    int f=eventfd(7,EFD_NONBLOCK);
    CHECK(f>=0 && write(f,a,sizeof a)==-1 && errno==EINVAL);
    CHECK(writev(f,v,2)==-1 && errno==EINVAL && take(f,7));
    CHECK(put(f,13)==8 && read(f,a,sizeof a)==8 && a[0]==13 && a[1]==9);
    return 0;
}
static int empty_piece(void) {
    uint64_t x=5;
    int f=eventfd(0,EFD_NONBLOCK);
    struct iovec v[]={{NULL,0},{&x,8},{NULL,0},{&x,8}};
    CHECK(f>=0 && writev(f,v,4)==-1 && errno==EINVAL && ready(f)==POLLOUT);
    CHECK(writev(f,v,1)==0 && writev(f,v+1,3)==16 && take(f,10));
    return 0;
}
static int empty_list(void) {
    int f=eventfd(9,EFD_NONBLOCK);
    CHECK(f>=0 && writev(f,NULL,0)==0 && readv(f,NULL,0)==0 && take(f,9));
    return 0;
}
static int zero_edge(void) {
    int ep=epoll_create1(0),f=eventfd(0,EFD_NONBLOCK);
    struct epoll_event e={.events=EPOLLET|EPOLLIN};
    CHECK(ep>=0 && f>=0 && !epoll_ctl(ep,EPOLL_CTL_ADD,f,&e));
    CHECK(put(f,0)==8 && epoll_wait(ep,&e,1,0)==0);
    CHECK(put(f,9)==8 && epoll_wait(ep,&e,1,0)==1);
    CHECK(!epoll_wait(ep,&e,1,0) && put(f,0)==8);
    CHECK(epoll_wait(ep,&e,1,0)==1 && e.events==EPOLLIN && !epoll_wait(ep,&e,1,0));
    CHECK(take(f,9));
    return 0;
}
static int split(void) {
    uint64_t x=0x7766554433221100ULL,y=0;
    int f=eventfd(0,EFD_NONBLOCK);
    unsigned char bytes[12];
    memset(bytes,0x88,sizeof bytes);
    struct iovec v[]={{NULL,0},{bytes+1,3},{bytes+5,6}};
    CHECK(f>=0 && put(f,x)==8 && readv(f,v,3)==8);
    CHECK(bytes[0]==0x88 && bytes[4]==0x88 && bytes[10]==0x88 && bytes[11]==0x88);
    memcpy(&y,bytes+1,3);
    memcpy((unsigned char *)&y+3,bytes+5,5);
    CHECK(y==x && ready(f)==POLLOUT);
    CHECK(put(f,x)==8 && readv(f,v,2)==-1 && errno==EINVAL && take(f,x));
    return 0;
}
static int single_token(void) {
    uint64_t x=0,y=42;
    struct iovec v[]={{&x,8},{&y,8}};
    int f=eventfd(2,EFD_NONBLOCK|EFD_SEMAPHORE);
    CHECK(f>=0 && readv(f,v,2)==8 && x==1 && y==42 && take(f,1));
    CHECK(readv(f,v,2)==-1 && errno==EAGAIN);
    return 0;
}
static void *supply(void *arg) {
    struct mapped *m=arg;
    usleep(80000);
    int bad=dup2(m->other,m->fd)!=m->fd;
    if (mprotect(m->page,m->len,PROT_NONE)) bad=1;
    if (put(m->alias,17)!=8) bad=1;
    return bad ? arg : NULL;
}
static int saved_read(void) {
    int f=eventfd(0,0);
    size_t len=sysconf(_SC_PAGESIZE);
    struct iovec *v=mmap(0,len,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(f>=0 && v!=MAP_FAILED);
    struct mapped m={f,dup(f),eventfd(13,EFD_NONBLOCK),len,v};
    CHECK(m.alias>=0 && m.other>=0);
    uint64_t value=0;
    v[0]=(struct iovec){&value,8};
    pthread_t t;
    void *err=NULL;
    CHECK(!pthread_create(&t,NULL,supply,&m));
    int n=readv(f,v,1);
    CHECK(!pthread_join(t,&err) && !err && n==8 && value==17);
    CHECK(ready(m.alias)==POLLOUT && take(f,13));
    CHECK(!munmap(v,len));
    return 0;
}
static int unaligned(void) {
    int f=eventfd(0,EFD_NONBLOCK);
    uint64_t val=0x123456789abcdeffULL,out=0;
    char b[10]={0};
    memcpy(b+1,&val,8);
    CHECK(f>=0 && write(f,b+1,8)==8);
    memset(b+1,0,8);
    CHECK(read(f,b+1,8)==8);
    memcpy(&out,b+1,8);
    CHECK(out==val && b[0]==0 && b[9]==0);
    return 0;
}
static int competing(void) {
    int f=eventfd(0,EFD_NONBLOCK);
    CHECK(f>=0);
    for(int i=0;i<64;i++) {
        CHECK(put(f,cap-1)==8);
        pid_t c=fork();
        if(!c) {
            int n=put(f,1);
            _exit(n==8?0:(n==-1 && errno==EAGAIN?1:2));
        }
        CHECK(c>0);
        int n=put(f,1),er=errno,st=-1;
        CHECK(waitpid(c,&st,0)==c && WIFEXITED(st));
        CHECK((n==8 && WEXITSTATUS(st)==1) || (n==-1 && er==EAGAIN && WEXITSTATUS(st)==0));
        CHECK(take(f,cap));
    }
    return 0;
}
int main(void){
    setvbuf(stdout,NULL,_IONBF,0);
    static const struct { const char *name; int (*fn)(void); } cases[]={
        {"flags",flags},{"basic",basic},{"full",full},{"near",near},{"alias",alias},
        {"semaphore",semaphore},{"edges",edges},{"vector nb",vector_nb},
        {"interrupt",interrupt},{"partial",partial},{"drain",drain},{"restart",restart},
        {"vector wait",vector_wait},{"two steps",two_steps},{"reuse",reuse},
        {"hidden",hidden},{"hidden vector",hidden_vector},{"vector errors",vector_errors},
        {"sizes",sizes},{"empty piece",empty_piece},{"empty list",empty_list},
        {"zero edge",zero_edge},{"split",split},{"single token",single_token},
        {"saved read",saved_read},{"unaligned",unaligned},{"competing",competing}
    };
    int count=sizeof cases/sizeof cases[0],bad=0;
    for(int i=0;i<count;i++) {
        pid_t c=fork();
        if(!c) { alarm(90); _exit(cases[i].fn()); }
        int ok=reap(c);
        printf("  %s: %s status=%d\n",cases[i].name,ok?"ok":"WRONG",!ok);
        bad+=!ok;
    }
    printf("EVCOUNT %s cases=%d failures=%d\n",bad?"FAIL":"PASS",count,bad);
    return bad!=0;
}
