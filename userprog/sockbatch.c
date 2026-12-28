/* sendmmsg / recvmmsg, and what a datagram socket has to say besides data:
 * the error of a datagram nobody took, an association that ends, shutdown().
 * At the end, accept() on what does not listen.
 * Each case runs in its own process under its own alarm (see msgio.c). musl
 * turns sendmmsg into a loop of sendmsg, so both calls are made raw.
 * Success marker: SOCKBATCH PASS. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(t) do { if (!(t)) { \
    printf("    WRONG line=%d errno=%d\n",__LINE__,errno); return 1; } } while (0)
#define IS(got,want) do { errno=0; long g_=(got), w_=(want); if (g_!=w_) { \
    printf("    WRONG line=%d got=%ld want=%ld errno=%d\n",__LINE__,g_,w_,errno); return 1; } } while (0)
#define FAILS(call,e) do { errno=0; long r_=(call); if (r_!=-1 || errno!=(e)) { \
    printf("    WRONG line=%d rc=%ld errno=%d want=%d\n",__LINE__,r_,errno,(e)); return 1; } } while (0)
/* `t` is a duration in ms: at least `lo`, and under `hi`. */
#define TOOK(t,lo,hi) do { long t_=(t); if (t_<(lo) || t_>=(hi)) { \
    printf("    WRONG line=%d took=%ld not in [%d,%d)\n",__LINE__,t_,(lo),(hi)); return 1; } } while (0)

static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC,&t);
    return t.tv_sec*1000LL+t.tv_nsec/1000000;
}
static void nap(int ms) {
    struct timespec t={ms/1000,ms%1000*1000000L};
    while (nanosleep(&t,&t) && errno==EINTR) {}
}
static int reap(pid_t c) {
    int st=-1;
    return c<=0 || waitpid(c,&st,0)!=c || !WIFEXITED(st) || WEXITSTATUS(st);
}
/* In a child: its father has gone to sleep in his call. (Index looks at every poller again at a
 * tick, and on one CPU the tick that ends this nap always finds him awake: hence the yield.) */
static void until_asleep(void) {
    char path[32], b[512];
    snprintf(path,sizeof path,"/proc/%d/stat",(int)getppid());
    for (int i=0;i<5000;i++) {
        int fd=open(path,O_RDONLY);
        long n=read(fd,b,sizeof b-1);
        close(fd);
        b[n>0 ? n : 0]=0;
        char *p=strrchr(b,')');
        if (p && p[1]==' ' && p[2]=='S') return;
        if (i&1) nap(2);
        else sched_yield();
    }
    _exit(9);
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
static int so_error(int fd) {
    int e=-1;
    socklen_t l=sizeof e;
    return getsockopt(fd,SOL_SOCKET,SO_ERROR,&e,&l) ? -errno : e;
}
static int polled(int fd,int events) {
    struct pollfd p={fd,(short)events,0};
    return poll(&p,1,0)<0 ? -errno : p.revents;
}

/* ---- the error of a datagram that found nobody ---- */
static int udp(struct sockaddr_in *at) { /* a socket on a loopback port of its own */
    *at=(struct sockaddr_in){.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    socklen_t l=sizeof *at;
    int s=socket(AF_INET,SOCK_DGRAM,0);
    return s>=0 && !bind(s,(void *)at,l) && !getsockname(s,(void *)at,&l) ? s : -1;
}
static int nobody(struct sockaddr_in *at) { /* an address where nobody is any more */
    int s=udp(at);
    return s<0 ? -1 : close(s);
}
static int alone(struct sockaddr_in *gone) { /* a socket connected to such an address */
    int s=socket(AF_INET,SOCK_DGRAM,0);
    return s>=0 && !nobody(gone) && !connect(s,(void *)gone,sizeof *gone) ? s : -1;
}
static int e_send(void) { /* the send goes out; the next call hears of it, once */
    struct sockaddr_in gone;
    int s=alone(&gone);
    CHECK(s>=0);
    IS(send(s,"one",3,0),3);
    FAILS(send(s,"two",3,0),ECONNREFUSED);
    IS(send(s,"three",5,0),5); /* (that one was not sent; this one is) */
    FAILS(write(s,"four",4),ECONNREFUSED);
    IS(so_error(s),0);
    return 0;
}
static int e_recv(void) {
    struct sockaddr_in gone;
    char b[8];
    int s=alone(&gone);
    CHECK(s>=0);
    IS(send(s,"x",1,0),1);
    FAILS(recv(s,b,sizeof b,0),ECONNREFUSED);
    FAILS(recv(s,b,sizeof b,MSG_DONTWAIT),EAGAIN);
    IS(send(s,"x",1,0),1);
    FAILS(read(s,b,sizeof b),ECONNREFUSED);
    return 0;
}
static int e_asleep(void) { /* a receiver already waiting is woken with it */
    struct sockaddr_in gone;
    char b[8];
    int s=alone(&gone);
    CHECK(s>=0);
    pid_t c=fork();
    if (!c) { nap(60); _exit(send(s,"x",1,0)!=1); }
    int64_t t=now_ms();
    FAILS(recv(s,b,sizeof b,0),ECONNREFUSED);
    TOOK(now_ms()-t,40,1000);
    CHECK(!reap(c));
    return 0;
}
static int e_poll(void) { /* POLLERR until it is taken; an edge for epoll each time */
    struct sockaddr_in gone;
    int s=alone(&gone), ep=epoll_create1(0);
    struct epoll_event ev={.events=EPOLLIN|EPOLLET}, got;
    CHECK(s>=0 && ep>=0 && !epoll_ctl(ep,EPOLL_CTL_ADD,s,&ev));
    IS(epoll_wait(ep,&got,1,0),0);
    IS(polled(s,POLLIN|POLLOUT),POLLOUT);
    IS(send(s,"x",1,0),1);
    IS(polled(s,POLLIN|POLLOUT),POLLOUT|POLLERR);
    IS(polled(s,0),POLLERR);
    IS(epoll_wait(ep,&got,1,0),1);
    IS(got.events,EPOLLERR);
    IS(epoll_wait(ep,&got,1,0),0);
    IS(so_error(s),ECONNREFUSED);
    IS(so_error(s),0);
    IS(polled(s,POLLIN|POLLOUT),POLLOUT);
    IS(send(s,"x",1,0),1);
    IS(epoll_wait(ep,&got,1,1000),1);
    IS(got.events,EPOLLERR);
    return 0;
}
static int e_unconnected(void) { /* only a socket connected to just that address is told */
    struct sockaddr_in gone, other, mine;
    char b[8];
    int s=udp(&mine), o=udp(&other);
    CHECK(s>=0 && o>=0 && !nobody(&gone));
    for (int i=0;i<3;i++) IS(sendto(s,"x",1,0,(void *)&gone,sizeof gone),1);
    IS(so_error(s),0);
    FAILS(recv(s,b,sizeof b,MSG_DONTWAIT),EAGAIN);
    CHECK(!connect(s,(void *)&other,sizeof other));
    IS(sendto(s,"x",1,0,(void *)&gone,sizeof gone),1);
    IS(send(s,"y",1,0),1);
    IS(recv(o,b,sizeof b,0),1);
    IS(b[0],'y');
    return 0;
}
static int e_full(void) { /* a receiver without room loses it, and nobody is told */
    static char b[1400];
    struct sockaddr_in at;
    int r=udp(&at), s=socket(AF_INET,SOCK_DGRAM,0);
    CHECK(r>=0 && s>=0 && !connect(s,(void *)&at,sizeof at));
    for (int i=0;i<200;i++) IS(send(s,b,sizeof b,0),sizeof b);
    IS(so_error(s),0);
    int n=0;
    while (recv(r,b,sizeof b,MSG_DONTWAIT)==sizeof b) n++;
    CHECK(errno==EAGAIN && n>0 && n<200);
    return 0;
}
static int e_first(void) { /* before the data that is there */
    struct sockaddr_in a, b;
    char c[8];
    int s=udp(&a), r=udp(&b);
    CHECK(s>=0 && r>=0 && !connect(s,(void *)&b,sizeof b));
    IS(sendto(r,"data",4,0,(void *)&a,sizeof a),4);
    CHECK(!close(r));
    IS(send(s,"x",1,0),1);
    IS(polled(s,POLLIN|POLLOUT),POLLIN|POLLOUT|POLLERR);
    FAILS(recv(s,c,sizeof c,0),ECONNREFUSED);
    IS(recv(s,c,sizeof c,0),4);
    return 0;
}
static int e_v6(void) { /* the same through an IPv6 socket; a native address: only whether it is anyone's */
    int s=socket(AF_INET6,SOCK_DGRAM,0);
    struct sockaddr_in gone;
    char b[8];
    CHECK(s>=0 && !nobody(&gone));
    struct sockaddr_in6 to={.sin6_family=AF_INET6,.sin6_port=gone.sin_port,.sin6_addr=IN6ADDR_LOOPBACK_INIT};
    CHECK(!connect(s,(void *)&to,sizeof to));
    IS(send(s,"x",1,0),1);
    FAILS(recv(s,b,sizeof b,0),ECONNREFUSED);
    int n=socket(AF_INET6,SOCK_DGRAM,0), o=socket(AF_INET6,SOCK_DGRAM,0);
    CHECK(n>=0 && o>=0 && inet_pton(AF_INET6,"fd00::77",&to.sin6_addr)==1);
    FAILS(sendto(n,"x",1,0,(void *)&to,sizeof to),ENETUNREACH);
    CHECK(lo_has(AF_INET6,"fd00::77",128));
    to.sin6_port=htons(5071);
    CHECK(!bind(o,(void *)&to,sizeof to));
    IS(sendto(n,"x",1,0,(void *)&to,sizeof to),1);
    IS(recv(o,b,sizeof b,MSG_DONTWAIT),1);
    to.sin6_port=htons(5072);
    IS(sendto(n,"x",1,0,(void *)&to,sizeof to),1);
    IS(so_error(n),0);
    return 0;
}

/* ---- the end of an association, and of a direction ---- */
static const struct sockaddr none={.sa_family=AF_UNSPEC};
static int c_dissolve(void) {
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(5061),.sin_addr.s_addr=htonl(INADDR_LOOPBACK)}, b, x;
    socklen_t l=sizeof x;
    char c[8];
    int s=socket(AF_INET,SOCK_DGRAM,0), r=udp(&b), other=socket(AF_INET,SOCK_DGRAM,0);
    CHECK(s>=0 && r>=0 && other>=0 && !bind(s,(void *)&a,sizeof a) && !connect(s,(void *)&b,sizeof b));
    IS(sendto(other,"no",2,0,(void *)&a,sizeof a),2); /* (not from its peer) */
    FAILS(recv(s,c,sizeof c,MSG_DONTWAIT),EAGAIN);
    IS(connect(s,&none,sizeof none),0);
    FAILS(send(s,"x",1,0),EDESTADDRREQ);
    FAILS(getpeername(s,(void *)&x,&l),ENOTCONN);
    CHECK(!getsockname(s,(void *)&x,&l) && x.sin_port==a.sin_port && x.sin_addr.s_addr==a.sin_addr.s_addr);
    IS(sendto(other,"yes",3,0,(void *)&a,sizeof a),3);
    IS(recv(s,c,sizeof c,0),3);
    IS(connect(s,&none,sizeof none),0); /* nothing to end: fine too */
    return 0;
}
static int c_source(void) { /* how getaddrinfo learns the address it would send from */
    struct sockaddr_in x, lo={.sin_family=AF_INET,.sin_port=htons(9),.sin_addr.s_addr=htonl(INADDR_LOOPBACK)}, out=lo;
    socklen_t l=sizeof x;
    int s=socket(AF_INET,SOCK_DGRAM,0);
    CHECK(s>=0 && lo_has(AF_INET,"10.9.8.7",24) && inet_pton(AF_INET,"10.9.8.2",&out.sin_addr)==1);
    CHECK(!connect(s,(void *)&lo,sizeof lo) && !getsockname(s,(void *)&x,&l));
    IS(ntohl(x.sin_addr.s_addr),INADDR_LOOPBACK);
    CHECK(x.sin_port);
    CHECK(!connect(s,&none,sizeof none) && !getsockname(s,(void *)&x,&l));
    IS(x.sin_addr.s_addr,0);
    IS(x.sin_port,0); /* (it was not bind() that chose one) */
    CHECK(!connect(s,(void *)&out,sizeof out) && !getsockname(s,(void *)&x,&l));
    IS(ntohl(x.sin_addr.s_addr)>>24,10);
    CHECK(x.sin_port);
    return 0;
}
static int c_unix(void) {
    struct sockaddr_un at={.sun_family=AF_UNIX,.sun_path="/tmp/sockbatch.rx"};
    char c[8];
    unlink(at.sun_path);
    int r=socket(AF_UNIX,SOCK_DGRAM,0), s=socket(AF_UNIX,SOCK_DGRAM,0), st=socket(AF_UNIX,SOCK_STREAM,0);
    CHECK(r>=0 && s>=0 && st>=0 && !bind(r,(void *)&at,sizeof at) && !connect(s,(void *)&at,sizeof at));
    IS(send(s,"x",1,0),1);
    IS(connect(s,&none,sizeof none),0);
    FAILS(send(s,"y",1,0),ENOTCONN);
    IS(recv(r,c,sizeof c,MSG_DONTWAIT),1);
    IS(sendto(s,"z",1,0,(void *)&at,sizeof at),1);
    CHECK(connect(st,&none,sizeof none)==-1);
    return 0;
}
static int c_shut_rd(void) { /* wakes a receiver, with a peer or without */
    struct sockaddr_in a;
    char c[8];
    int s=udp(&a);
    CHECK(s>=0);
    pid_t k=fork();
    if (!k) { nap(60); _exit(!(shutdown(s,SHUT_RD)==-1 && errno==ENOTCONN)); }
    int64_t t=now_ms();
    IS(recv(s,c,sizeof c,0),0);
    TOOK(now_ms()-t,40,1000);
    CHECK(!reap(k));
    IS(polled(s,POLLIN|POLLRDHUP|POLLOUT),POLLIN|POLLRDHUP|POLLOUT);
    FAILS(recv(s,c,sizeof c,MSG_DONTWAIT),EAGAIN);
    IS(sendto(s,"late",4,0,(void *)&a,sizeof a),4); /* what still comes is read */
    IS(recv(s,c,sizeof c,0),4);
    IS(recv(s,c,sizeof c,0),0);
    return 0;
}
static volatile sig_atomic_t hits;
static void on_signal(int s) { (void)s; hits++; }
static void catch(int s,int flags) {
    struct sigaction a={.sa_handler=on_signal,.sa_flags=flags};
    sigaction(s,&a,NULL);
}
static int c_shut_wr(void) { /* EPIPE, and no signal: it is a datagram */
    struct sockaddr_in a, b;
    char c[8];
    int s=udp(&a), r=udp(&b);
    catch(SIGPIPE,0);
    CHECK(s>=0 && r>=0 && !connect(s,(void *)&b,sizeof b));
    IS(shutdown(s,SHUT_WR),0);
    FAILS(send(s,"x",1,0),EPIPE);
    FAILS(sendto(s,"x",1,0,(void *)&b,sizeof b),EPIPE);
    IS(hits,0);
    IS(sendto(r,"in",2,0,(void *)&a,sizeof a),2);
    IS(recv(s,c,sizeof c,0),2);
    IS(shutdown(s,SHUT_RD),0);
    IS(polled(s,POLLIN),POLLIN|POLLHUP);
    return 0;
}

/* ---- several messages in a call ---- */
#define MANY 64
static struct mmsghdr mm[MANY];
static struct iovec mv[MANY];
static char mb[MANY][256];
static void headers(int n,size_t size) { /* one buffer each */
    memset(mm,0,sizeof mm);
    for (int i=0;i<n;i++) {
        mv[i]=(struct iovec){mb[i],size};
        mm[i].msg_hdr.msg_iov=&mv[i];
        mm[i].msg_hdr.msg_iovlen=1;
        mm[i].msg_len=777;
    }
}
static void texts(int n,char first) { /* "a", "bb", "ccc", ... */
    headers(n,0);
    for (int i=0;i<n;i++) { memset(mb[i],first+i,i+1); mv[i].iov_len=i+1; }
}
static long smm(int fd,struct mmsghdr *m,unsigned n,int flags) { return syscall(SYS_sendmmsg,fd,m,n,flags); }
static long rmm(int fd,struct mmsghdr *m,unsigned n,int flags,struct timespec *t) {
    return syscall(SYS_recvmmsg,fd,m,n,flags,t);
}
static int m_send(void) { /* each to an address of its own */
    struct sockaddr_in at[3], me;
    int r[3], s=udp(&me);
    char b[8];
    CHECK(s>=0);
    texts(3,'a');
    for (int i=0;i<3;i++) {
        CHECK((r[i]=udp(&at[i]))>=0);
        mm[i].msg_hdr.msg_name=&at[i];
        mm[i].msg_hdr.msg_namelen=sizeof at[i];
    }
    IS(smm(s,mm,3,0),3);
    for (int i=0;i<3;i++) {
        IS(mm[i].msg_len,i+1);
        IS(recv(r[i],b,sizeof b,MSG_DONTWAIT),i+1);
        IS(b[i],'a'+i);
    }
    IS(mm[3].msg_len,0);
    IS(smm(s,mm,0,0),0);
    return 0;
}
static int m_recv(void) { /* what is there, each with its own address, length and flags */
    struct sockaddr_in at, me, who[8];
    int r=udp(&at), s=udp(&me);
    CHECK(r>=0 && s>=0 && !connect(s,(void *)&at,sizeof at));
    texts(5,'k');
    IS(smm(s,mm,5,0),5);
    headers(8,3);
    for (int i=0;i<8;i++) { mm[i].msg_hdr.msg_name=&who[i]; mm[i].msg_hdr.msg_namelen=sizeof who[i]; }
    IS(rmm(r,mm,8,MSG_DONTWAIT,NULL),5);
    for (int i=0;i<5;i++) {
        IS(mm[i].msg_len,i<3?i+1:3);
        IS(mm[i].msg_hdr.msg_flags,i<3?0:MSG_TRUNC);
        IS(mb[i][0],'k'+i);
        IS(who[i].sin_port,me.sin_port);
        IS(mm[i].msg_hdr.msg_namelen,sizeof who[i]);
    }
    IS(mm[5].msg_len,777);
    FAILS(rmm(r,mm,8,MSG_DONTWAIT,NULL),EAGAIN);
    IS(rmm(r,mm,0,0,NULL),0);
    return 0;
}
static int m_args(void) {
    struct sockaddr_in at;
    struct timespec t={0,1000000000}, minus={-1,0};
    int r=udp(&at), p[2];
    CHECK(r>=0 && !pipe(p) && !connect(r,(void *)&at,sizeof at)); /* (to itself) */
    texts(3,'a');
    FAILS(smm(-1,mm,1,0),EBADF);
    FAILS(rmm(-1,mm,1,0,NULL),EBADF);
    FAILS(smm(p[1],mm,1,0),ENOTSOCK);
    FAILS(rmm(p[0],mm,0,0,NULL),ENOTSOCK);
    FAILS(smm(r,mm,1,(int)0x80000000),EINVAL); /* MSG_CMSG_COMPAT */
    FAILS(rmm(-1,mm,1,0,(void *)8),EFAULT); /* the timeout before the descriptor */
    FAILS(rmm(-1,mm,1,0,&t),EINVAL);
    FAILS(rmm(-1,mm,1,0,&minus),EINVAL);
    FAILS(smm(r,(void *)8,2,0),EFAULT);
    mm[1].msg_hdr.msg_iov=(void *)8; /* the second is bad: the first has gone */
    IS(smm(r,mm,3,0),1);
    IS(mm[0].msg_len,1);
    IS(mm[1].msg_len,777);
    headers(2,8);
    IS(rmm(r,mm,2,MSG_DONTWAIT,NULL),1);
    IS(mm[0].msg_len,1);
    FAILS(rmm(r,(void *)8,2,MSG_DONTWAIT,NULL),EFAULT);
    return 0;
}
static int m_later(void) { /* an error after the first is the next call's */
    struct sockaddr_in gone, at, me;
    int s=alone(&gone);
    CHECK(s>=0);
    texts(3,'a');
    IS(smm(s,mm,3,0),1); /* the first meets nobody, the second hears of it */
    IS(mm[1].msg_len,777);
    IS(send(s,"x",1,0),1);
    headers(3,8);
    FAILS(rmm(s,mm,3,0,NULL),ECONNREFUSED);
    /* received one, then a header that cannot be read */
    int r=udp(&at), t=udp(&me);
    CHECK(r>=0 && t>=0 && !connect(t,(void *)&at,sizeof at));
    texts(3,'a');
    IS(smm(t,mm,3,0),3);
    headers(3,8);
    mm[1].msg_hdr.msg_iov=(void *)8;
    IS(rmm(r,mm,3,0,NULL),1);
    IS(so_error(r),EFAULT);
    headers(3,8);
    IS(rmm(r,mm,3,MSG_DONTWAIT,NULL),2);
    IS(mm[0].msg_len,2);
    return 0;
}
static int feed(int fd,const struct sockaddr_in *to,int n,int first,int gap) { /* "0", "1", ... from a child */
    pid_t c=fork();
    if (c) return c;
    int s=socket(AF_INET,SOCK_DGRAM,0);
    (void)fd;
    nap(first);
    for (int i=0;i<n;i++) {
        char d='0'+i;
        if (i) nap(gap);
        if (sendto(s,&d,1,0,(void *)to,sizeof *to)!=1) _exit(1);
    }
    _exit(0);
}
static int m_wait(void) { /* blocks until all have come */
    struct sockaddr_in at;
    int r=udp(&at);
    CHECK(r>=0);
    headers(4,8);
    int64_t t=now_ms();
    pid_t c=feed(r,&at,4,40,40);
    IS(rmm(r,mm,4,0,NULL),4);
    TOOK(now_ms()-t,140,3000);
    for (int i=0;i<4;i++) { IS(mm[i].msg_len,1); IS(mb[i][0],'0'+i); }
    CHECK(!reap(c));
    return 0;
}
static int m_forone(void) { /* MSG_WAITFORONE: waits for one, takes what else there is */
    struct sockaddr_in at;
    int r=udp(&at);
    CHECK(r>=0);
    headers(4,8);
    pid_t c=feed(r,&at,2,60,400);
    int64_t t=now_ms();
    IS(rmm(r,mm,4,MSG_WAITFORONE,NULL),1);
    TOOK(now_ms()-t,40,350);
    IS(rmm(r,mm,4,MSG_WAITFORONE,NULL),1);
    IS(mb[0][0],'1');
    CHECK(!reap(c));
    return 0;
}
static long left_ms(const struct timespec *t) { return t->tv_sec*1000+t->tv_nsec/1000000; }
static int m_timeout(void) { /* looked at after each message, and what is left written back */
    struct sockaddr_in at;
    struct timespec t={0,0};
    int r=udp(&at);
    CHECK(r>=0);
    IS(sendto(r,"a",1,0,(void *)&at,sizeof at),1);
    IS(sendto(r,"b",1,0,(void *)&at,sizeof at),1);
    headers(8,8);
    IS(rmm(r,mm,8,0,&t),1); /* no time at all: one */
    CHECK(!t.tv_sec && !t.tv_nsec);
    t=(struct timespec){5,0};
    IS(rmm(r,mm,1,0,&t),1); /* done early: the rest of the time */
    TOOK(left_ms(&t),3000,5000);
    t=(struct timespec){0,250000000};
    pid_t c=feed(r,&at,8,60,60);
    long n=rmm(r,mm,8,0,&t);
    printf("    %ld in 250 ms, left %ld ns\n",n,(long)t.tv_nsec);
    CHECK(n>=2 && n<=6 && !t.tv_sec && !t.tv_nsec);
    CHECK(!reap(c));
    t=(struct timespec){0,250000000};
    FAILS(rmm(-1,mm,1,0,&t),EBADF);
    IS(t.tv_nsec,250000000); /* (untouched by an error) */
    return 0;
}
static int m_late(void) { /* it does not end the wait for the first; that one then ends the call */
    struct sockaddr_in at;
    struct timespec t={0,50000000};
    int r=udp(&at);
    CHECK(r>=0);
    headers(4,8);
    pid_t c=feed(r,&at,2,200,1500);
    int64_t t0=now_ms();
    IS(rmm(r,mm,4,0,&t),1);
    TOOK(now_ms()-t0,180,1400);
    CHECK(!t.tv_sec && !t.tv_nsec && !reap(c));
    return 0;
}
/* One SIGUSR1 to the caller, once it sleeps in the call it goes on to make. (After a fixed time
 * it may come before the call, when the host lets the caller wait; then nothing ends the call.) */
static pid_t signals(void) {
    pid_t c=fork();
    if (!c) { nap(30); until_asleep(); _exit(kill(getppid(),SIGUSR1)!=0); }
    return c;
}
/* Two datagrams and a SIGUSR1, which comes first or last: each once the caller sleeps (again). */
static pid_t feeds_and_signals(const struct sockaddr_in *to,int first) {
    pid_t c=fork();
    if (c) return c;
    int s=socket(AF_INET,SOCK_DGRAM,0), bad=0;
    for (int i=0;i<3;i++) {
        nap(30);
        until_asleep();
        bad|= i==(first ? 0 : 2) ? kill(getppid(),SIGUSR1)!=0 : sendto(s,"x",1,0,(void *)to,sizeof *to)!=1;
    }
    _exit(bad);
}
static int m_signal(void) { /* nothing yet: EINTR or a restart; otherwise what there is */
    struct sockaddr_in at;
    int r=udp(&at);
    CHECK(r>=0);
    headers(4,8);
    catch(SIGUSR1,0);
    pid_t c=signals();
    FAILS(rmm(r,mm,4,0,NULL),EINTR);
    CHECK(!reap(c) && hits==1);
    for (int restart=0;restart<2;restart++) {
        catch(SIGUSR1,restart?SA_RESTART:0);
        c=feeds_and_signals(&at,0);
        struct timespec t={5,0};
        headers(4,8);
        IS(rmm(r,mm,4,0,&t),2);
        IS(mm[1].msg_len,1);
        TOOK(left_ms(&t),4000,4990); /* as of the last message */
        CHECK(!reap(c) && hits==2+restart);
    }
    c=feeds_and_signals(&at,1);
    IS(rmm(r,mm,2,0,NULL),2); /* SA_RESTART, nothing yet: it goes on waiting */
    CHECK(!reap(c) && hits==4);
    return 0;
}
static int m_rcvtimeo(void) { /* SO_RCVTIMEO is for each message */
    struct sockaddr_in at;
    struct timeval v={0,150000};
    int r=udp(&at);
    CHECK(r>=0 && !setsockopt(r,SOL_SOCKET,SO_RCVTIMEO,&v,sizeof v));
    headers(6,8);
    int64_t t=now_ms();
    FAILS(rmm(r,mm,6,0,NULL),EAGAIN);
    TOOK(now_ms()-t,150,1000);
    pid_t c=feed(r,&at,4,80,80);
    t=now_ms();
    IS(rmm(r,mm,6,0,NULL),4);
    TOOK(now_ms()-t,460,2000);
    CHECK(!reap(c));
    return 0;
}
static unsigned char pattern(size_t i) { return (unsigned char)(i*7+(i>>8)*13+1); }
static int tcp_pair(int sv[2]) {
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    socklen_t l=sizeof a;
    int ls=socket(AF_INET,SOCK_STREAM,0);
    if (ls<0 || bind(ls,(void *)&a,l) || listen(ls,1) || getsockname(ls,(void *)&a,&l)) return -1;
    sv[0]=socket(AF_INET,SOCK_STREAM,0);
    if (connect(sv[0],(void *)&a,l)) return -1;
    sv[1]=accept(ls,NULL,NULL);
    close(ls);
    return sv[1]<0 ? -1 : 0;
}
static int m_stream(int tcp) { /* longer than the queue: each sleeps and goes on where it was */
    enum { N=6, SIZE=30000 };
    static unsigned char out[N*SIZE], in[4096];
    int sv[2];
    CHECK(!(tcp ? tcp_pair(sv) : socketpair(AF_UNIX,SOCK_STREAM,0,sv)));
    for (size_t i=0;i<sizeof out;i++) out[i]=pattern(i);
    pid_t c=fork();
    if (!c) {
        size_t at=0;
        long n;
        close(sv[0]);
        while ((n=read(sv[1],in,sizeof in))>0) {
            for (long i=0;i<n;i++) if (in[i]!=pattern(at+i)) _exit(2);
            at+=n;
            nap(1);
        }
        _exit(n!=0 || at!=sizeof out);
    }
    close(sv[1]);
    memset(mm,0,sizeof mm);
    for (int i=0;i<N;i++) {
        mv[i]=(struct iovec){out+i*SIZE,SIZE};
        mm[i].msg_hdr.msg_iov=&mv[i];
        mm[i].msg_hdr.msg_iovlen=1;
    }
    IS(smm(sv[0],mm,N,0),N);
    for (int i=0;i<N;i++) IS(mm[i].msg_len,SIZE);
    close(sv[0]);
    CHECK(!reap(c));
    return 0;
}
static int m_partly(int tcp) { /* the one that did not fit whole counts, and is the last */
    static char big[400000];
    int sv[2];
    CHECK(!(tcp ? tcp_pair(sv) : socketpair(AF_UNIX,SOCK_STREAM,0,sv)));
    if (tcp) CHECK(!setsockopt(sv[0],SOL_SOCKET,SO_SNDBUF,&(int){20000},sizeof(int))); /* (left alone it grows until all of it has room) */
    headers(3,10);
    mv[1]=(struct iovec){big,sizeof big};
    IS(smm(sv[0],mm,3,MSG_DONTWAIT),2);
    IS(mm[0].msg_len,10);
    CHECK(mm[1].msg_len>0 && mm[1].msg_len<sizeof big);
    IS(mm[2].msg_len,777);
    return 0;
}
static int m_partsig(void) { /* a handler while the second message is under way */
    static char big[400000], in[65536];
    int sv[2];
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,sv));
    catch(SIGUSR1,SA_RESTART);
    headers(3,10);
    mv[1]=(struct iovec){big,sizeof big};
    pid_t c=signals();
    IS(smm(sv[0],mm,3,0),2);
    CHECK(hits==1 && !reap(c));
    CHECK(mm[1].msg_len>0 && mm[1].msg_len<sizeof big);
    size_t got=0;
    long n;
    while ((n=recv(sv[1],in,sizeof in,MSG_DONTWAIT))>0) got+=n;
    IS(got,10+mm[1].msg_len);
    return 0;
}
static int m_waitall(int tcp) { /* each message filled, by a writer that takes its time */
    int sv[2];
    CHECK(!(tcp ? tcp_pair(sv) : socketpair(AF_UNIX,SOCK_STREAM,0,sv)));
    pid_t c=fork();
    if (!c) {
        for (int i=0;i<25;i++) { char d='a'+i; nap(4); if (write(sv[0],&d,1)!=1) _exit(1); }
        _exit(0);
    }
    close(sv[0]);
    headers(3,10);
    IS(rmm(sv[1],mm,3,MSG_WAITALL,NULL),3);
    IS(mm[0].msg_len,10);
    IS(mm[1].msg_len,10);
    IS(mm[2].msg_len,5); /* then the writer was gone */
    CHECK(mb[0][0]=='a' && mb[1][0]=='k' && mb[2][4]=='y' && !reap(c));
    return 0;
}
static int m_rights(void) { /* descriptors with the second of two */
    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(int))]; } out, in[2];
    int sv[2], p[2], fd;
    char b;
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,sv) && !pipe(p));
    texts(2,'a');
    memset(&out,0,sizeof out);
    out.h=(struct cmsghdr){.cmsg_len=CMSG_LEN(sizeof fd),.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_RIGHTS};
    memcpy(CMSG_DATA(&out.h),&p[1],sizeof fd);
    mm[1].msg_hdr.msg_control=&out;
    mm[1].msg_hdr.msg_controllen=sizeof out;
    IS(smm(sv[0],mm,2,0),2);
    headers(2,1);
    mv[1].iov_len=8;
    for (int i=0;i<2;i++) { mm[i].msg_hdr.msg_control=&in[i]; mm[i].msg_hdr.msg_controllen=sizeof in[i]; }
    IS(rmm(sv[1],mm,2,0,NULL),2);
    IS(mm[0].msg_hdr.msg_controllen,0);
    IS(mm[1].msg_hdr.msg_controllen,sizeof in[1]);
    memcpy(&fd,CMSG_DATA(&in[1].h),sizeof fd);
    CHECK(fd!=p[1] && write(fd,"!",1)==1 && read(p[0],&b,1)==1 && b=='!');
    return 0;
}
static int m_unix(void) { /* unix datagrams: a full queue makes the sender wait inside the call */
    struct sockaddr_un at={.sun_family=AF_UNIX,.sun_path="/tmp/sockbatch.mm"};
    static struct mmsghdr m[200];
    static struct iovec v[200];
    static char d[200][200];
    unlink(at.sun_path);
    int r=socket(AF_UNIX,SOCK_DGRAM,0), s=socket(AF_UNIX,SOCK_DGRAM,0);
    CHECK(r>=0 && s>=0 && !bind(r,(void *)&at,sizeof at) && !connect(s,(void *)&at,sizeof at));
    pid_t c=fork();
    if (!c) {
        char b[256];
        nap(50);
        for (int i=0;i<200;i++) if (recv(r,b,sizeof b,0)!=200 || (unsigned char)b[0]!=i) _exit(1);
        _exit(0);
    }
    for (int i=0;i<200;i++) {
        d[i][0]=(char)i;
        v[i]=(struct iovec){d[i],200};
        m[i].msg_hdr=(struct msghdr){.msg_iov=&v[i],.msg_iovlen=1};
    }
    IS(smm(s,m,200,0),200);
    IS(m[199].msg_len,200);
    CHECK(!reap(c));
    return 0;
}
static int m_most(void) { /* no more than 1024 in one sendmmsg */
    struct sockaddr_in at;
    int r=udp(&at), s=socket(AF_INET,SOCK_DGRAM,0);
    struct mmsghdr *m=mmap(NULL,1500*sizeof *m,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(r>=0 && s>=0 && m!=MAP_FAILED && !connect(s,(void *)&at,sizeof at));
    CHECK(!setsockopt(r,SOL_SOCKET,SO_RCVBUFFORCE,&(int){1<<20},sizeof(int))); /* (each takes the room of a small packet) */
    IS(smm(s,m,1500,0),1024);
    IS(rmm(r,m,1024,MSG_DONTWAIT,NULL),1024);
    FAILS(rmm(r,m,1,MSG_DONTWAIT,NULL),EAGAIN);
    return 0;
}
static int m_killed(void) { /* a receiver that dies in the call lets go of its socket */
    struct sockaddr_in at, again;
    int r=udp(&at);
    CHECK(r>=0);
    pid_t c=fork();
    if (!c) { headers(4,8); rmm(r,mm,4,0,NULL); _exit(1); }
    IS(sendto(r,"x",1,0,(void *)&at,sizeof at),1);
    nap(60);
    CHECK(!kill(c,SIGKILL) && waitpid(c,NULL,0)==c && !close(r));
    nap(60);
    again=at;
    r=socket(AF_INET,SOCK_DGRAM,0);
    IS(bind(r,(void *)&again,sizeof again),0); /* EADDRINUSE while something holds it */
    return 0;
}
static int m_netlink(void) { /* the answers that are there, and no waiting for more */
    int s=socket(AF_NETLINK,SOCK_RAW,NETLINK_ROUTE);
    struct { struct nlmsghdr h; struct rtgenmsg g; } q={
        .h={.nlmsg_len=sizeof q,.nlmsg_type=RTM_GETLINK,.nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP,.nlmsg_seq=7}};
    static char b[4][8192];
    CHECK(s>=0);
    headers(4,0);
    for (int i=0;i<4;i++) mv[i]=(struct iovec){b[i],sizeof b[i]};
    IS(send(s,&q,sizeof q,0),sizeof q);
    long n=rmm(s,mm,4,MSG_WAITFORONE,NULL);
    CHECK(n>=1 && n<=3 && mm[0].msg_len>=sizeof(struct nlmsghdr));
    IS(((struct nlmsghdr *)b[0])->nlmsg_type,RTM_NEWLINK);
    return 0;
}

/* ---- waiting for what can or cannot come ---- */
static int w_inotify(void) { /* a blocking read never says "try again" */
    char b[4096];
    int i=inotify_init();
    CHECK(i>=0 && (!mkdir("/tmp/sockbatch.d",0755) || errno==EEXIST));
    CHECK(inotify_add_watch(i,"/tmp/sockbatch.d",IN_CREATE|IN_DELETE)>=0);
    pid_t c=fork();
    if (!c) {
        int64_t end=now_ms()+1500;
        while (now_ms()<end) {
            close(open("/tmp/sockbatch.d/f",O_CREAT|O_WRONLY,0644));
            unlink("/tmp/sockbatch.d/f");
        }
        close(open("/tmp/sockbatch.d/last",O_CREAT|O_WRONLY,0644));
        _exit(unlink("/tmp/sockbatch.d/last"));
    }
    for (int last=0;!last;) {
        ssize_t n=read(i,b,sizeof b);
        CHECK(n>=(ssize_t)sizeof(struct inotify_event));
        for (char *q=b;q<b+n;) {
            struct inotify_event *e=(void *)q;
            last |= (e->mask&IN_Q_OVERFLOW)!=0 || (e->len && !strcmp(e->name,"last"));
            q+=sizeof *e+e->len;
        }
    }
    CHECK(!reap(c));
    return 0;
}
static int w_lost(void) { /* events that found the queue full: the reader is told, at that point */
    union { struct inotify_event e; char b[32]; } u; /* one event with a short name */
    char name[40];
    int i=inotify_init1(IN_NONBLOCK), seen=0, lost=0;
    struct pollfd p={.fd=i,.events=POLLIN};
    CHECK(i>=0 && (!mkdir("/tmp/sockbatch.e",0755) || errno==EEXIST));
    CHECK(inotify_add_watch(i,"/tmp/sockbatch.e",IN_CREATE)>=0);
    for (int k=0;k<101;k++) {
        if (k==100) { /* (the last one after everything has been read) */
            while (poll(&p,1,0)==1) {
                CHECK(read(i,u.b,sizeof u)>=(ssize_t)sizeof u.e && !lost);
                if ((lost=!!(u.e.mask&IN_Q_OVERFLOW))) CHECK(u.e.wd==-1 && !u.e.len);
                else CHECK(u.e.mask==IN_CREATE && atoi(u.e.name)==seen++);
            }
            FAILS(read(i,u.b,sizeof u),EAGAIN);
            CHECK(lost==(seen<100));
        }
        snprintf(name,sizeof name,"/tmp/sockbatch.e/%d",k);
        int f=open(name,O_CREAT|O_WRONLY,0644);
        CHECK(f>=0 && !close(f) && !unlink(name));
    }
    CHECK(read(i,u.b,sizeof u)==sizeof u && u.e.mask==IN_CREATE && !strcmp(u.e.name,"100"));
    FAILS(read(i,u.b,sizeof u.e),EAGAIN);
    return 0;
}
static int a_other(void) {
    int p[2], f=open("/tmp",O_RDONLY|O_DIRECTORY);
    CHECK(!pipe(p) && f>=0);
    FAILS(accept(-1,NULL,NULL),EBADF);
    FAILS(accept(p[0],NULL,NULL),ENOTSOCK);
    FAILS(accept(f,NULL,NULL),ENOTSOCK);
    return 0;
}
static int a_dgram(void) {
    struct sockaddr_in at;
    int u=udp(&at), x=socket(AF_UNIX,SOCK_DGRAM,0), n=socket(AF_NETLINK,SOCK_RAW,NETLINK_ROUTE);
    CHECK(u>=0 && x>=0 && n>=0);
    FAILS(accept(n,NULL,NULL),EOPNOTSUPP);
    FAILS(accept(x,NULL,NULL),EOPNOTSUPP);
    FAILS(accept(u,NULL,NULL),EOPNOTSUPP);
    return 0;
}
static int a_stream(int tcp) { /* new, with an address, connected */
    struct sockaddr_un un={.sun_family=AF_UNIX,.sun_path="/tmp/sockbatch.ac"};
    struct sockaddr_in in={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    int s=socket(tcp?AF_INET:AF_UNIX,SOCK_STREAM,0), sv[2];
    unlink(un.sun_path);
    CHECK(s>=0);
    FAILS(accept4(s,NULL,NULL,SOCK_NONBLOCK),EINVAL);
    FAILS(accept4(s,NULL,NULL,1),EINVAL);
    FAILS(accept(s,NULL,NULL),EINVAL);
    CHECK(!bind(s,tcp?(void *)&in:(void *)&un,tcp?sizeof in:sizeof un));
    FAILS(accept(s,NULL,NULL),EINVAL);
    CHECK(!(tcp ? tcp_pair(sv) : socketpair(AF_UNIX,SOCK_STREAM,0,sv)));
    FAILS(accept(sv[0],NULL,NULL),EINVAL);
    FAILS(accept(sv[1],NULL,NULL),EINVAL);
    return 0;
}

static int total, bad;
static const struct { const char *name; int (*fn)(void); int (*on)(int tcp); } cases[] = {
#define ONE(f) {#f,f,NULL}
#define BOTH(f) {#f,NULL,f} /* unix, then TCP */
    ONE(e_send), ONE(e_recv), ONE(e_asleep), ONE(e_poll), ONE(e_unconnected), ONE(e_full), ONE(e_first), ONE(e_v6),
    ONE(c_dissolve), ONE(c_source), ONE(c_unix), ONE(c_shut_rd), ONE(c_shut_wr),
    ONE(m_send), ONE(m_recv), ONE(m_args), ONE(m_later), ONE(m_wait), ONE(m_forone), ONE(m_timeout), ONE(m_late),
    ONE(m_signal), ONE(m_rcvtimeo), BOTH(m_stream), BOTH(m_partly), ONE(m_partsig), BOTH(m_waitall), ONE(m_rights),
    ONE(m_unix), ONE(m_most), ONE(m_killed), ONE(m_netlink), ONE(w_inotify), ONE(w_lost),
    ONE(a_other), ONE(a_dgram), BOTH(a_stream), /* last: these used to take the CPU with them */
};
static void run(unsigned k,int arg) {
    pid_t c=fork();
    if (!c) { alarm(20); _exit(cases[k].fn ? cases[k].fn() : cases[k].on(arg)); }
    int st=-1;
    int ok=c>0 && waitpid(c,&st,0)==c && WIFEXITED(st) && !WEXITSTATUS(st);
    printf("  %s%s %s status=%x\n",cases[k].name,cases[k].fn?"":arg?" tcp":" unix",ok?"ok":"WRONG",st);
    total++; bad+=!ok;
}
int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    for (unsigned k=0;k<sizeof cases/sizeof *cases;k++) {
        run(k,0);
        if (cases[k].on) run(k,1);
    }
    printf("SOCKBATCH %s cases=%d failures=%d\n",bad?"FAIL":"PASS",total,bad);
    return !!bad;
}
