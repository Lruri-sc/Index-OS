/* epoll on arm64: record layout, edge delivery, one-shot rearming and
 * the lifetime of an interest across dup, close, replacement and fork. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <stdlib.h>
#include <sys/un.h>
#include <termios.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { int e_=errno; \
    printf("    line=%d %s errno=%d\n",__LINE__,#c,e_); return 1; } } while (0)
#define REJECT(call,e) do { errno=0; long r_=(call); CHECK(r_==-1 && errno==(e)); } while (0)

static const uint64_t mark=0xa1b2c3d4e5f60718ULL;
static int ctl(int ep,int op,int fd,uint32_t flags,uint64_t data) {
    struct epoll_event ev;
    memset(&ev,0,sizeof ev);
    ev.events=flags;
    ev.data.u64=data;
    return epoll_ctl(ep,op,fd,&ev);
}
static int add(int ep,int fd,uint32_t flags) {
    return ctl(ep,EPOLL_CTL_ADD,fd,flags,mark);
}
static int pick(int ep,int ms,uint32_t bits,uint64_t data) {
    struct epoll_event ev={0};
    int n=epoll_wait(ep,&ev,1,ms);
    if (n!=(bits!=0) || ev.events!=bits || (bits && ev.data.u64!=data)) {
        printf("    n=%d events=%#x data=%016llx want=%#x/%016llx\n",n,ev.events,
               (unsigned long long)ev.data.u64,bits,(unsigned long long)data);
        return 0;
    }
    return 1;
}
static int quiet(int ep) { return pick(ep,0,0,0); }
static int once(int ep) {
    struct epoll_event ev={0};
    return epoll_wait(ep,&ev,1,0);
}
static int reap(pid_t c) {
    int st=-1;
    return c>0 && waitpid(c,&st,0)==c && WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}
static int records(void) {
    int ep=epoll_create1(0);
    CHECK(ep>=0 && sizeof(struct epoll_event)==16 && offsetof(struct epoll_event,data)==8);
    for (int i=0;i<3;++i) {
        int f=eventfd(1,0);
        CHECK(f>=0 && !ctl(ep,EPOLL_CTL_ADD,f,EPOLLIN,mark+i));
    }
    struct epoll_event ev[4];
    memset(ev,0,sizeof ev);
    ev[3].data.u64=mark;
    CHECK(epoll_wait(ep,ev,3,0)==3);
    unsigned found=0;
    for (int i=0;i<3;i++) {
        printf("    slot=%d flags=%x data=%016llx\n",i,ev[i].events,(unsigned long long)ev[i].data.u64);
        CHECK(ev[i].events==EPOLLIN && ev[i].data.u64-mark<3);
        found|=1u<<(ev[i].data.u64-mark);
    }
    CHECK(found==7 && ev[3].events==0 && ev[3].data.u64==mark);
    return 0;
}
static int rotation(void) {
    int ep=epoll_create1(0);
    CHECK(ep>=0);
    for (int i=0;i<3;i++) {
        int f=eventfd(1,0);
        CHECK(f>=0 && !ctl(ep,EPOLL_CTL_ADD,f,EPOLLIN,4+i));
    }
    for (int round=0;round<3;round++) {
        unsigned seen=0;
        for (int i=0;i<3;i++) {
            struct epoll_event ev={0};
            CHECK(epoll_wait(ep,&ev,1,0)==1 && ev.events==EPOLLIN && ev.data.u64-4<3);
            seen|=1u<<(ev.data.u64-4);
        }
        CHECK(seen==7);
    }
    return 0;
}
static int level(void) {
    int p[2],ep=epoll_create1(EPOLL_CLOEXEC);
    char c;
    CHECK(!pipe(p) && ep>=0 && !add(ep,p[0],EPOLLIN) && quiet(ep));
    CHECK(write(p[1],"a",1)==1 && once(ep)==1 && once(ep)==1);
    CHECK(read(p[0],&c,1)==1 && c=='a' && quiet(ep));
    CHECK(!close(p[1]) && once(ep)==1 && once(ep)==1);
    CHECK(!epoll_ctl(ep,EPOLL_CTL_DEL,p[0],NULL) && quiet(ep));
    return 0;
}
static int edge(void) {
    int p[2],q[2],ep=epoll_create1(0);
    char buf[4];
    CHECK(ep>=0 && !pipe(p) && !pipe(q));
    CHECK(write(p[1],"ab",2)==2 && !add(ep,p[0],EPOLLIN|EPOLLET));
    CHECK(once(ep)==1 && quiet(ep));
    CHECK(write(q[1],"x",1)==1 && quiet(ep));
    CHECK(read(p[0],buf,1)==1 && quiet(ep));
    CHECK(write(p[1],"c",1)==1 && pick(ep,0,EPOLLIN,mark) && quiet(ep));
    CHECK(read(p[0],buf,2)==2 && !memcmp(buf,"bc",2));
    CHECK(write(p[1],"d",1)==1 && pick(ep,0,EPOLLIN,mark) && quiet(ep));
    CHECK(!ctl(ep,EPOLL_CTL_MOD,p[0],EPOLLIN|EPOLLET,mark+1));
    CHECK(pick(ep,0,EPOLLIN,mark+1) && pick(ep,100,0,0));
    CHECK(!close(p[1]) && pick(ep,0,EPOLLIN|EPOLLHUP,mark+1) && quiet(ep));
    CHECK(read(p[0],buf,1)==1 && quiet(ep));
    return 0;
}
static int single(uint32_t extra) {
    int p[2],ep=epoll_create1(0);
    uint32_t mode=EPOLLIN|EPOLLONESHOT|extra;
    CHECK(ep>=0 && !pipe(p) && !add(ep,p[0],mode));
    CHECK(write(p[1],"a",1)==1 && once(ep)==1 && quiet(ep));
    CHECK(write(p[1],"b",1)==1 && quiet(ep));
    CHECK(!ctl(ep,EPOLL_CTL_MOD,p[0],mode,mark+1));
    CHECK(pick(ep,0,EPOLLIN,mark+1) && quiet(ep));
    CHECK(!close(p[1]) && quiet(ep));
    CHECK(!ctl(ep,EPOLL_CTL_MOD,p[0],EPOLLONESHOT,mark+2));
    CHECK(pick(ep,0,EPOLLHUP,mark+2) && quiet(ep));
    CHECK(!epoll_ctl(ep,EPOLL_CTL_DEL,p[0],NULL));
    CHECK(!add(ep,p[0],EPOLLIN) && pick(ep,0,EPOLLIN|EPOLLHUP,mark));
    return 0;
}
static int oneshot(void) { return single(0); }
static int combined(void) { return single(EPOLLET); }
static int limit(void) {
    int ep=epoll_create1(0);
    CHECK(ep>=0);
    for (int i=0;i<3;++i) {
        int f=eventfd(1,0);
        CHECK(f>=0 && !ctl(ep,EPOLL_CTL_ADD,f,EPOLLIN|EPOLLET|EPOLLONESHOT,1+i));
    }
    unsigned seen=0;
    for (int i=0;i<3;++i) {
        struct epoll_event out={0};
        CHECK(epoll_wait(ep,&out,1,0)==1 && out.data.u64-1<3);
        seen|=1u<<(out.data.u64-1);
    }
    CHECK(seen==7 && quiet(ep));
    return 0;
}
static int controls(void) {
    int ep=epoll_create1(0),f=eventfd(1,0);
    CHECK(ep>=0 && f>=0);
    REJECT(ctl(ep,EPOLL_CTL_MOD,f,EPOLLIN,1),ENOENT);
    REJECT(epoll_ctl(ep,EPOLL_CTL_DEL,f,NULL),ENOENT);
    CHECK(!add(ep,f,EPOLLIN));
    REJECT(ctl(ep,EPOLL_CTL_ADD,f,EPOLLOUT,1),EEXIST);
    CHECK(pick(ep,0,EPOLLIN,mark));
    CHECK(!ctl(ep,EPOLL_CTL_MOD,f,EPOLLOUT,mark+1) && pick(ep,0,EPOLLOUT,mark+1));
    CHECK(!epoll_ctl(ep,EPOLL_CTL_DEL,f,NULL) && quiet(ep));
    return 0;
}
static int invalid(void) {
    int ep=epoll_create1(0),d=dup(ep),f=eventfd(0,0);
    struct epoll_event out={0};
    CHECK(ep>=0 && d>=0 && f>=0);
    REJECT(add(ep,ep,EPOLLIN),EINVAL);
    REJECT(add(ep,d,EPOLLIN),EINVAL);
    REJECT(add(f,ep,EPOLLIN),EINVAL);
    REJECT(add(ep,-1,EPOLLIN),EBADF);
    REJECT(epoll_wait(f,&out,1,0),EINVAL);
    REJECT(epoll_create1(O_NONBLOCK),EINVAL);
    int reg=open("/bin/epedge",O_RDONLY);
    CHECK(reg>=0);
    REJECT(add(ep,reg,EPOLLIN),EPERM);
    return 0;
}
static int arguments(void) {
    int ep=epoll_create1(0);
    struct epoll_event out;
    CHECK(ep>=0);
    REJECT(epoll_wait(ep,&out,0,0),EINVAL);
    REJECT(epoll_wait(ep,&out,-1,0),EINVAL);
    REJECT(syscall(SYS_epoll_pwait,ep,&out,0x7fffffff,0,0,8),EINVAL);
    uint64_t mask=0;
    REJECT(syscall(SYS_epoll_pwait,ep,&out,1,0,&mask,4),EINVAL);
    REJECT(syscall(SYS_epoll_pwait,ep,&out,1,0,(void *)1,8),14);
    return 0;
}
static int output(void) {
    int ep=epoll_create1(0),f=eventfd(1,0);
    CHECK(ep>=0 && f>=0 && !add(ep,f,EPOLLIN|EPOLLET|EPOLLONESHOT));
    char *p=mmap(NULL,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(p!=MAP_FAILED && !mprotect(p+4096,4096,PROT_READ));
    REJECT(syscall(SYS_epoll_pwait,ep,p+4096-12,1,0,0,8),14);
    CHECK(pick(ep,0,EPOLLIN,mark) && quiet(ep));
    CHECK(!ctl(ep,EPOLL_CTL_MOD,f,EPOLLIN|EPOLLONESHOT,mark));
    REJECT(syscall(SYS_epoll_pwait,ep,p+4096,1,0,0,8),14);
    CHECK(pick(ep,0,EPOLLIN,mark) && quiet(ep));
    return 0;
}
static int unaligned(void) {
    int ep=epoll_create1(0),f=eventfd(1,0);
    CHECK(ep>=0 && f>=0);
    struct epoll_event ev={.events=EPOLLIN,.data.u64=mark};
    unsigned char mem[sizeof(ev)+2]={0};
    memcpy(mem+1,&ev,sizeof ev);
    CHECK(!syscall(SYS_epoll_ctl,ep,EPOLL_CTL_ADD,f,mem+1));
    memset(mem,0,sizeof mem);
    CHECK(syscall(SYS_epoll_pwait,ep,mem+1,1,0,0,8)==1);
    memcpy(&ev,mem+1,sizeof ev);
    CHECK(ev.events==EPOLLIN && ev.data.u64==mark && !mem[0] && !mem[sizeof mem-1]);
    return 0;
}
static int aliases(void) {
    int p[2],ep=epoll_create1(0);
    CHECK(ep>=0 && !pipe(p));
    int d=dup(p[0]);
    CHECK(d>=0 && !add(ep,p[0],EPOLLIN|EPOLLET));
    CHECK(!ctl(ep,EPOLL_CTL_ADD,d,EPOLLIN|EPOLLET,mark+1));
    CHECK(!close(p[0]) && write(p[1],"a",1)==1);
    struct epoll_event ev[2]={{0}};
    CHECK(epoll_wait(ep,ev,2,0)==2 && quiet(ep));
    CHECK((ev[0].data.u64==mark && ev[1].data.u64==mark+1) ||
          (ev[0].data.u64==mark+1 && ev[1].data.u64==mark));
    CHECK(!epoll_ctl(ep,EPOLL_CTL_DEL,d,NULL) && write(p[1],"b",1)==1);
    CHECK(pick(ep,0,EPOLLIN,mark));
    CHECK(!close(d) && quiet(ep));
    return 0;
}
static int replace(void) {
    int p[2],ep=epoll_create1(0);
    CHECK(ep>=0 && !pipe(p) && !add(ep,p[0],EPOLLIN));
    int d=dup(p[0]),f=eventfd(1,0);
    CHECK(d>=0 && f>=0 && dup2(f,p[0])==p[0] && quiet(ep));
    REJECT(epoll_ctl(ep,EPOLL_CTL_DEL,p[0],NULL),ENOENT);
    CHECK(!ctl(ep,EPOLL_CTL_ADD,p[0],EPOLLIN,mark+1));
    CHECK(write(p[1],"x",1)==1);
    struct epoll_event out[2];
    CHECK(epoll_wait(ep,out,2,0)==2);
    CHECK(!close(d) && pick(ep,0,EPOLLIN,mark+1));
    CHECK(!close(f) && pick(ep,0,EPOLLIN,mark+1));
    return 0;
}
static int lifecycle(void) {
    int ep=epoll_create1(0);
    CHECK(ep>=0);
    for (int i=0;i<64;i++) {
        int f=eventfd(1,0);
        CHECK(f>=0 && !add(ep,f,EPOLLIN|EPOLLONESHOT) && !close(f));
        int reuse=eventfd(1,0);
        CHECK(reuse==f && quiet(ep));
        REJECT(epoll_ctl(ep,EPOLL_CTL_DEL,reuse,NULL),ENOENT);
        CHECK(!close(reuse));
    }
    return 0;
}
static int inherited(void) {
    int ep=epoll_create1(0),p[2],go[2];
    CHECK(ep>=0 && !pipe(p) && !pipe(go) && !add(ep,p[0],EPOLLIN));
    pid_t c=fork();
    if (c==0) {
        char b;
        close(go[1]);
        _exit(read(go[0],&b,1)==1 && !close(p[0]) ? 0:2);
    }
    CHECK(c>0 && !close(go[0]) && !close(p[0]));
    int ready=write(p[1],"x",1)==1 && pick(ep,0,EPOLLIN,mark);
    CHECK(write(go[1],"x",1)==1 && !reap(c));
    CHECK(ready && quiet(ep));
    return 0;
}
static int in_flight(void) {
    int ep=epoll_create1(0),sv[2],p[2];
    CHECK(ep>=0 && !socketpair(AF_UNIX,SOCK_STREAM,0,sv) && !pipe(p));
    CHECK(!add(ep,p[0],EPOLLIN|EPOLLET));
    char token='!', control[CMSG_SPACE(sizeof(int))]={0};
    struct iovec io={&token,1};
    struct msghdr msg={.msg_iov=&io,.msg_iovlen=1,.msg_control=control,
                       .msg_controllen=sizeof control};
    struct cmsghdr *c=CMSG_FIRSTHDR(&msg);
    c->cmsg_level=SOL_SOCKET; c->cmsg_type=SCM_RIGHTS;
    c->cmsg_len=CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c),p,sizeof(int));
    CHECK(sendmsg(sv[0],&msg,0)==1 && !close(p[0]));
    int newfd=eventfd(1,0);
    CHECK(newfd==p[0] && quiet(ep));
    CHECK(write(p[1],"a",1)==1 && pick(ep,0,EPOLLIN,mark) && quiet(ep));
    memset(control,0,sizeof control);
    CHECK(recvmsg(sv[1],&msg,0)==1);
    c=CMSG_FIRSTHDR(&msg);
    CHECK(c && c->cmsg_level==SOL_SOCKET && c->cmsg_type==SCM_RIGHTS &&
          c->cmsg_len==CMSG_LEN(sizeof(int)));
    int r=-1;
    memcpy(&r,CMSG_DATA(c),sizeof r);
    CHECK(r>=0 && r!=p[0] && read(r,&token,1)==1 && token=='a');
    CHECK(write(p[1],"b",1)==1 && pick(ep,0,EPOLLIN,mark) && quiet(ep));
    CHECK(!close(r) && quiet(ep));
    return 0;
}
static int from_child(void) {
    int ep=epoll_create1(0),p[2];
    CHECK(ep>=0 && !pipe(p) && !add(ep,p[0],EPOLLIN));
    pid_t c=fork();
    if (c==0) _exit(close(p[0]) || write(p[1],"x",1)!=1);
    CHECK(!reap(c) && once(ep)==1);
    return 0;
}
/* The poller never holds the registered fds in its own table. It must
 * follow the sender's lease, even as the sender closes and reuses the
 * number. A racing wait can see either side of close, never the new file. */
static int across_tables(void) {
    int go[2],done[2],ep=epoll_create1(0);
    CHECK(ep>=0 && !pipe(go) && !pipe(done));
    pid_t c=fork();
    if (!c) {
        close(go[1]); close(done[0]);
        int errors=0;
        for (int i=0;i<64;i++) {
            char ch;
            if (read(go[0],&ch,1)!=1) _exit(2);
            struct epoll_event ev;
            int n=epoll_wait(ep,&ev,1,0);
            errors+=n!=1 || ev.events!=EPOLLIN || ev.data.u64!=mark+i;
            if (write(done[1],"x",1)!=1) _exit(2);
            for (int j=0;j<48;j++) {
                n=epoll_wait(ep,&ev,1,0);
                errors+=n!=0 && (n!=1 || ev.events!=EPOLLIN || ev.data.u64!=mark+i);
            }
            if (read(go[0],&ch,1)!=1) _exit(2);
            errors+=once(ep)!=0;
            if (write(done[1],"x",1)!=1) _exit(2);
        }
        printf("    other table incorrect observations=%d\n",errors);
        _exit(errors!=0);
    }
    CHECK(c>0 && !close(go[0]) && !close(done[1]));
    for (int i=0;i<64;i++) {
        int f=eventfd(1,0);
        char ch;
        CHECK(f>=0 && !ctl(ep,EPOLL_CTL_ADD,f,EPOLLIN,mark+i));
        CHECK(write(go[1],"x",1)==1 && read(done[0],&ch,1)==1);
        CHECK(!close(f));
        int reuse=eventfd(1,0);
        CHECK(reuse==f && write(go[1],"x",1)==1 && read(done[0],&ch,1)==1);
        CHECK(!close(reuse));
    }
    CHECK(!reap(c));
    return 0;
}
static int compete(void) {
    int ep=epoll_create1(0),f=eventfd(1,0),start[2],done[2];
    CHECK(ep>=0 && f>=0 && !pipe(start) && !pipe(done) && !add(ep,f,EPOLLIN));
    pid_t c=fork();
    if (c==0) {
        char ch;
        close(start[1]);
        close(done[0]);
        while (read(start[0],&ch,1)==1) {
            ch=(char)once(ep);
            if (write(done[1],&ch,1)!=1) _exit(2);
        }
        _exit(0);
    }
    CHECK(c>0 && !close(start[0]) && !close(done[1]));
    int wrong=0;
    for (int i=0;i<48;i++) {
        char other=0;
        CHECK(!ctl(ep,EPOLL_CTL_MOD,f,EPOLLIN|(i%2 ? EPOLLONESHOT:EPOLLET),mark+i));
        CHECK(write(start[1],"x",1)==1);
        int here=once(ep);
        CHECK(read(done[0],&other,1)==1);
        wrong+=here+other!=1 || !quiet(ep);
    }
    CHECK(!close(start[1]) && !reap(c));
    printf("    shared interest incorrect rounds=%d/48\n",wrong);
    CHECK(!wrong);
    return 0;
}
static int counters(void) {
    int ep=epoll_create1(0),f=eventfd(0,EFD_SEMAPHORE|EFD_NONBLOCK);
    uint64_t v=2;
    CHECK(ep>=0 && f>=0 && !add(ep,f,EPOLLIN|EPOLLET));
    CHECK(write(f,&v,8)==8 && once(ep)==1 && quiet(ep));
    CHECK(read(f,&v,8)==8 && v==1 && quiet(ep));
    CHECK(write(f,&v,8)==8 && pick(ep,0,EPOLLIN,mark) && quiet(ep));
    CHECK(read(f,&v,8)==8 && read(f,&v,8)==8 && write(f,&v,8)==8);
    CHECK(pick(ep,0,EPOLLIN,mark) && quiet(ep));
    return 0;
}
static int clocks(void) {
    int ep=epoll_create1(0),f=timerfd_create(CLOCK_MONOTONIC,TFD_NONBLOCK);
    CHECK(ep>=0 && f>=0 && !add(ep,f,EPOLLIN|EPOLLET));
    struct itimerspec t={{0,0},{0,20000000}};
    for (int i=0;i<2;i++) {
        uint64_t ticks=0;
        CHECK(!timerfd_settime(f,0,&t,NULL));
        struct pollfd poller={f,POLLIN,0};
        CHECK(poll(&poller,1,2000)==1);
        CHECK(pick(ep,0,EPOLLIN,mark) && quiet(ep));
        CHECK(read(f,&ticks,8)==8 && ticks==1);
    }
    return 0;
}
static int signals(void) {
    sigset_t s;
    sigemptyset(&s); sigaddset(&s,SIGUSR1);
    CHECK(!sigprocmask(SIG_BLOCK,&s,NULL));
    int ep=epoll_create1(0),f=signalfd(-1,&s,SFD_NONBLOCK);
    CHECK(ep>=0 && f>=0 && !add(ep,f,EPOLLIN|EPOLLET));
    for (int i=0;i<2;i++) {
        struct signalfd_siginfo si;
        CHECK(!kill(getpid(),SIGUSR1) && once(ep)==1 && quiet(ep));
        CHECK(read(f,&si,sizeof si)==sizeof si && si.ssi_signo==SIGUSR1);
    }
    return 0;
}
static int notices(void) {
    char path[80],buf[512];
    snprintf(path,sizeof path,"/tmp/epedge-%d",(int)getpid());
    int ep=epoll_create1(0),f=inotify_init1(IN_NONBLOCK);
    CHECK(ep>=0 && f>=0 && inotify_add_watch(f,"/tmp",IN_CREATE|IN_DELETE)>=0);
    CHECK(!add(ep,f,EPOLLIN|EPOLLET));
    int fd=open(path,O_RDWR|O_CREAT|O_EXCL,0600);
    CHECK(fd>=0 && !close(fd) && !unlink(path));
    CHECK(once(ep)==1 && quiet(ep));
    while (read(f,buf,sizeof buf)>0) {}
    CHECK(errno==EAGAIN);
    fd=open(path,O_RDWR|O_CREAT|O_EXCL,0600);
    CHECK(fd>=0 && !close(fd) && !unlink(path));
    CHECK(pick(ep,0,EPOLLIN,mark) && quiet(ep));
    return 0;
}
static int stream(int reader,int writer) {
    int ep=epoll_create1(0);
    char buf[4];
    CHECK(ep>=0 && !add(ep,reader,EPOLLIN|EPOLLRDHUP|EPOLLET));
    CHECK(write(writer,"ab",2)==2 && pick(ep,2000,EPOLLIN,mark) && quiet(ep));
    CHECK(recv(reader,buf,1,MSG_PEEK)==1 && buf[0]=='a' && quiet(ep));
    CHECK(read(reader,buf,1)==1 && buf[0]=='a' && quiet(ep));
    CHECK(write(writer,"c",1)==1 && pick(ep,2000,EPOLLIN,mark));
    CHECK(read(reader,buf,2)==2 && !memcmp(buf,"bc",2));
    CHECK(write(writer,"d",1)==1 && pick(ep,2000,EPOLLIN,mark));
    CHECK(read(reader,buf,1)==1 && buf[0]=='d');
    CHECK(!shutdown(writer,SHUT_WR));
    CHECK(pick(ep,2000,EPOLLIN|EPOLLRDHUP,mark) && quiet(ep));
    return 0;
}
static int local(void) {
    int p[2];
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,p));
    return stream(p[0],p[1]);
}
static int loop(int type,struct sockaddr_in *a) {
    *a=(struct sockaddr_in){.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    int s=socket(AF_INET,type,0);
    socklen_t len=sizeof *a;
    if (s<0 || bind(s,(struct sockaddr *)a,sizeof *a) ||
        (type==SOCK_STREAM && listen(s,4)) || getsockname(s,(struct sockaddr *)a,&len)) return -1;
    return s;
}
static int tcp(void) {
    struct sockaddr_in a;
    int s=loop(SOCK_STREAM,&a),w=socket(AF_INET,SOCK_STREAM,0);
    CHECK(s>=0 && w>=0 && !connect(w,(struct sockaddr *)&a,sizeof a));
    struct pollfd pf={s,POLLIN,0};
    CHECK(poll(&pf,1,5000)==1);
    int r=accept(s,NULL,NULL);
    CHECK(r>=0 && !close(s));
    return stream(r,w);
}
static int datagram(void) {
    struct sockaddr_in a;
    int r=loop(SOCK_DGRAM,&a),w=socket(AF_INET,SOCK_DGRAM,0),ep=epoll_create1(0);
    CHECK(ep>=0 && r>=0 && w>=0 && !add(ep,r,EPOLLIN|EPOLLET));
    for (int i=0;i<2;i++) {
        char b;
        CHECK(sendto(w,"z",1,0,(struct sockaddr *)&a,sizeof a)==1);
        CHECK(pick(ep,2000,EPOLLIN,mark) && quiet(ep));
        CHECK(recv(r,&b,1,0)==1 && b=='z');
    }
    return 0;
}
static int write_edge(void) {
    int ep=epoll_create1(0),p[2];
    CHECK(ep>=0 && !pipe2(p,O_NONBLOCK) && !add(ep,p[1],EPOLLOUT|EPOLLET));
    CHECK(once(ep)==1 && quiet(ep));
    static char bytes[4096];
    while (write(p[1],bytes,sizeof bytes)>0) {}
    CHECK(errno==EAGAIN && read(p[0],bytes,sizeof bytes)==sizeof bytes);
    CHECK(pick(ep,0,EPOLLOUT,mark) && quiet(ep));
    CHECK(!close(p[0]) && pick(ep,0,EPOLLOUT|EPOLLERR,mark) && quiet(ep));
    return 0;
}
static int wake(void) {
    int p[2],ep=epoll_create1(0);
    CHECK(ep>=0 && !pipe(p) && !add(ep,p[0],EPOLLIN|EPOLLET));
    CHECK(write(p[1],"a",1)==1 && once(ep)==1);
    pid_t c=fork();
    if (c==0) {
        usleep(20000);
        _exit(write(p[1],"b",1)!=1);
    }
    CHECK(c>0);
    struct epoll_event ev={0};
    int n=epoll_wait(ep,&ev,1,2000);
    int ok=!reap(c);
    char s[2];
    CHECK(ok && n==1 && ev.events==EPOLLIN && ev.data.u64==mark && quiet(ep));
    CHECK(read(p[0],s,2)==2 && !memcmp(s,"ab",2));
    return 0;
}
static int partial(void) {
    int ep=epoll_create1(0);
    CHECK(ep>=0);
    for (uint64_t i=0;i<2;i++) {
        int f=eventfd(1,0);
        CHECK(f>=0 && !ctl(ep,EPOLL_CTL_ADD,f,EPOLLIN|EPOLLONESHOT,mark+i));
    }
    char *p=mmap(NULL,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(p!=MAP_FAILED && !mprotect(p+4096,4096,PROT_READ));
    struct epoll_event *end=(void *)(p+4096-sizeof(*end));
    CHECK(syscall(SYS_epoll_pwait,ep,end,2,0,0,8)==1);
    CHECK(end->events==EPOLLIN && end->data.u64-mark<2);
    CHECK(pick(ep,0,EPOLLIN,mark+1-(end->data.u64-mark)) && quiet(ep));
    return 0;
}
static volatile sig_atomic_t caught;
static void report(int s) { if (s==SIGUSR2) ++caught; }
static int temporary_mask(void) {
    struct sigaction a={.sa_handler=report};
    sigset_t block,empty,after;
    sigemptyset(&empty); block=empty; sigaddset(&block,SIGUSR2);
    CHECK(!sigaction(SIGUSR2,&a,NULL) && !sigprocmask(SIG_BLOCK,&block,NULL));
    int ep=epoll_create1(0);
    struct epoll_event ev;
    CHECK(ep>=0 && !kill(getpid(),SIGUSR2) && quiet(ep) && !caught);
    REJECT(epoll_pwait(ep,&ev,1,2000,&empty),EINTR);
    CHECK(caught==1 && !sigprocmask(SIG_SETMASK,NULL,&after) && sigismember(&after,SIGUSR2)==1);
    return 0;
}
static int relay(void) {
    int m=posix_openpt(O_RDWR|O_NOCTTY),ep=epoll_create1(0);
    CHECK(m>=0 && ep>=0 && !grantpt(m) && !unlockpt(m));
    int f=open(ptsname(m),O_RDWR|O_NOCTTY);
    struct termios t;
    CHECK(f>=0 && !tcgetattr(f,&t));
    cfmakeraw(&t);
    t.c_cc[VMIN]=1; t.c_cc[VTIME]=0;
    CHECK(!tcsetattr(f,TCSANOW,&t) && !add(ep,f,EPOLLIN|EPOLLET));
    CHECK(!ctl(ep,EPOLL_CTL_ADD,m,EPOLLIN|EPOLLET,mark+1));
    for (int i=0;i<2;i++) {
        char b;
        CHECK(write(m,"x",1)==1 && pick(ep,2000,EPOLLIN,mark) && quiet(ep));
        CHECK(read(f,&b,1)==1 && b=='x');
        CHECK(write(f,"y",1)==1 && pick(ep,2000,EPOLLIN,mark+1) && quiet(ep));
        CHECK(read(m,&b,1)==1 && b=='y');
    }
    return 0;
}
/* An address for lo, as `ip addr add IP/BITS dev lo` gives it one. (Nobody can bind to what is not his.) */
static int lo_has(int family,const char *ip,int bits) {
    struct { struct nlmsghdr n; struct ifaddrmsg a; struct rtattr r; unsigned char ip[16]; } q;
    struct { struct nlmsghdr n; struct nlmsgerr e; char more[200]; } a;
    memset(&q,0,sizeof q);
    q.n=(struct nlmsghdr){.nlmsg_type=RTM_NEWADDR,.nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK|NLM_F_CREATE|NLM_F_EXCL,.nlmsg_seq=1};
    q.a=(struct ifaddrmsg){.ifa_family=family,.ifa_prefixlen=bits,.ifa_flags=IFA_F_NODAD,.ifa_index=1};
    q.r.rta_type=IFA_LOCAL;
    q.r.rta_len=RTA_LENGTH(family==AF_INET?4:16);
    q.n.nlmsg_len=NLMSG_LENGTH(sizeof q.a)+q.r.rta_len;
    inet_pton(family,ip,q.ip);
    int s=socket(AF_NETLINK,SOCK_RAW,NETLINK_ROUTE);
    int ok=s>=0 && send(s,&q,q.n.nlmsg_len,0)==(ssize_t)q.n.nlmsg_len && recv(s,&a,sizeof a,0)>=(ssize_t)NLMSG_LENGTH(4)
        && a.n.nlmsg_type==NLMSG_ERROR && (!a.e.error || a.e.error==-EEXIST);
    close(s);
    return ok;
}
static int native6(void) {
    CHECK(lo_has(AF_INET6,"fec0::100:0:0:1",128));
    struct sockaddr_in6 a={.sin6_family=AF_INET6,.sin6_port=htons(18080)};
    int ls=socket(AF_INET6,SOCK_STREAM,0),w=socket(AF_INET6,SOCK_STREAM,0);
    CHECK(ls>=0 && w>=0 && inet_pton(AF_INET6,"fec0::100:0:0:1",&a.sin6_addr)==1);
    CHECK(!bind(ls,(struct sockaddr *)&a,sizeof a) && !listen(ls,4));
    CHECK(!connect(w,(struct sockaddr *)&a,sizeof a));
    int r=accept(ls,NULL,NULL),ep=epoll_create1(0);
    CHECK(r>=0 && ep>=0 && !add(ep,r,EPOLLIN|EPOLLET));
    for (int i=0;i<2;i++) {
        char b;
        CHECK(write(w,"z",1)==1 && pick(ep,2000,EPOLLIN,mark) && quiet(ep));
        CHECK(read(r,&b,1)==1 && b=='z');
    }
    return 0;
}
static int listener(int family) {
    int ls,ep=epoll_create1(0);
    struct sockaddr_un u={.sun_family=AF_UNIX};
    struct sockaddr_in a;
    struct sockaddr *addr;
    socklen_t size;
    if (family==AF_UNIX) {
        ls=socket(AF_UNIX,SOCK_STREAM,0);
        snprintf(u.sun_path,sizeof u.sun_path,"/tmp/eplist-%d",(int)getpid());
        addr=(struct sockaddr *)&u; size=sizeof u;
        CHECK(ls>=0 && !bind(ls,addr,size) && !listen(ls,4));
    } else {
        ls=loop(SOCK_STREAM,&a);
        addr=(struct sockaddr *)&a; size=sizeof a;
    }
    CHECK(ls>=0 && ep>=0 && !add(ep,ls,EPOLLIN|EPOLLET) && quiet(ep));
    for (int i=0;i<2;i++) {
        int w=socket(family,SOCK_STREAM,0);
        CHECK(w>=0 && !connect(w,addr,size));
        CHECK(pick(ep,2000,EPOLLIN,mark) && quiet(ep));
        int r=accept(ls,NULL,NULL);
        CHECK(r>=0 && !close(r) && !close(w));
    }
    CHECK(quiet(ep));
    if (family==AF_UNIX) unlink(u.sun_path);
    return 0;
}
static int unix_accept(void) { return listener(AF_UNIX); }
static int tcp_accept(void) { return listener(AF_INET); }
int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    static const struct {const char *name; int (*run)(void);} tests[]={
        {"records",records},{"rotation",rotation},{"level",level},{"edge",edge},
        {"oneshot",oneshot},{"combined",combined},{"limit",limit},{"controls",controls},
        {"invalid",invalid},{"arguments",arguments},{"output",output},
        {"aliases",aliases},{"replace",replace},{"lifecycle",lifecycle},
        {"inherited",inherited},{"from child",from_child},{"in flight",in_flight},{"compete",compete},{"other table",across_tables},
        {"counters",counters},{"clocks",clocks},{"signals",signals},{"notices",notices},
        {"local",local},{"tcp",tcp},{"datagram",datagram},{"write edge",write_edge},
        {"wake",wake},{"unaligned",unaligned},{"partial",partial},{"mask",temporary_mask},
        {"pty",relay},{"native6",native6},{"unix accept",unix_accept},{"tcp accept",tcp_accept}
    };
    int failures=0,ran=0;
    for (unsigned i=0;i<sizeof tests/sizeof tests[0];i++) {
        pid_t c=fork();
        if (!c) { alarm(90); _exit(tests[i].run()); }
        int status=reap(c);
        printf("  %s: %s status=%d\n",tests[i].name,status?"WRONG":"ok",status);
        failures+=status!=0;
        ++ran;
    }
    printf("EPEDGE %s cases=%d failures=%d\n",failures?"FAIL":"PASS",ran,failures);
    return failures!=0;
}
