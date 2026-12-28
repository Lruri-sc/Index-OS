/* The network behind the socket calls: many sockets, ports that are kept and shared, connections
 * that end in every way, datagrams larger than a packet, buffers, options, errors that come later,
 * both families, a loopback that loses things. The answers are those of Linux 6.12.
 *   railgun [part of a name]                                       Marker: RAILGUN PASS */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <linux/errqueue.h>
#include <linux/icmp.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/veth.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(t) do { errno=0; if (!(t)) { printf("    WRONG line=%d %s (errno %d)\n",__LINE__,#t,errno); bad=1; } } while (0)
#define IS(got,want) do { errno=0; long g_=(long)(got), e_=errno, w_=(long)(want); if (g_!=w_) { \
    printf("    WRONG line=%d %s: %ld, not %ld (errno %ld)\n",__LINE__,#got,g_,w_,e_); bad=1; } } while (0)
#define FAILS(call,e) do { errno=0; long r_=(long)(call), n_=errno; if (r_!=-1 || n_!=(e)) { \
    printf("    WRONG line=%d %s: %ld errno %ld, not %d\n",__LINE__,#call,r_,n_,(e)); bad=1; } } while (0)
#define SAYS(got,want) do { const char *g_=(got); if (strcmp(g_,want)) { \
    printf("    WRONG line=%d %s: \"%s\", not \"%s\"\n",__LINE__,#got,g_,want); bad=1; } } while (0)
static int bad;
static char big[1<<20], in[1<<20]; /* big: a pattern without a short period */

static long now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec*1000L+t.tv_nsec/1000000; }
static void nap(int ms) { struct timespec t={ms/1000,ms%1000*1000000L}; while (nanosleep(&t,&t) && errno==EINTR) {} }

typedef struct { union { struct sockaddr a; struct sockaddr_in v4; struct sockaddr_in6 v6; }; socklen_t n; } Name;
static Name at(const char *ip,int port) {
    Name n={0};
    if (strchr(ip,':')) { n.v6.sin6_family=AF_INET6; n.v6.sin6_port=htons(port); inet_pton(AF_INET6,ip,&n.v6.sin6_addr); n.n=sizeof n.v6; }
    else { n.v4.sin_family=AF_INET; n.v4.sin_port=htons(port); inet_pton(AF_INET,ip,&n.v4.sin_addr); n.n=sizeof n.v4; }
    return n;
}
static int port(Name n) { return ntohs(n.v4.sin_port); }
static const char *ip(Name n) { static char b[4][64]; static int k; k=(k+1)%4; if (!inet_ntop(n.a.sa_family,n.a.sa_family==AF_INET6?(void *)&n.v6.sin6_addr:(void *)&n.v4.sin_addr,b[k],64)) strcpy(b[k],"(none)"); return b[k]; }
static Name mine(int s) { Name n={0}; n.n=sizeof n.v6; if (getsockname(s,&n.a,&n.n)) n.a.sa_family=0; return n; }
static Name theirs(int s) { Name n={0}; n.n=sizeof n.v6; if (getpeername(s,&n.a,&n.n)) n.a.sa_family=0; return n; }
static int sk(int type,const char *for_ip) { return socket(strchr(for_ip,':')?AF_INET6:AF_INET,type,0); }
static int set(int s,int level,int name,int v) { return setsockopt(s,level,name,&v,sizeof v); }
static int get(int s,int level,int name) { int v=0; socklen_t n=sizeof v; return getsockopt(s,level,name,&v,&n)?-errno:v; }
static int binds(int s,const char *ip,int port) { Name n=at(ip,port); return bind(s,&n.a,n.n); }
static int calls(int s,const char *ip,int port) { Name n=at(ip,port); return connect(s,&n.a,n.n); }
static long to(int s,const char *ip,int port,const void *b,size_t n) { Name a=at(ip,port); return sendto(s,b,n,0,&a.a,a.n); }
static int server(const char *ip,int backlog) { int s=sk(SOCK_STREAM,ip); return s>=0 && !binds(s,ip,0) && !listen(s,backlog)?s:-1; }
static int hears(const char *ip) { int s=sk(SOCK_DGRAM,ip); return s>=0 && !binds(s,ip,0)?s:-1; }
static void pair(int *c,int *s) { /* a connection within the machine */
    int l=server("127.0.0.1",1);
    *c=sk(SOCK_STREAM,"127.0.0.1");
    if (l<0 || calls(*c,"127.0.0.1",port(mine(l))) || (*s=accept(l,0,0))<0) { printf("    no pair: errno %d\n",errno); _exit(3); }
    close(l);
}
static int polled(int s,int what,int ms) { struct pollfd p={s,(short)what,0}; return poll(&p,1,ms)<0?-errno:p.revents; }
static long fill(int s) { long all=0, r; while ((r=send(s,big+all%4096,65536,MSG_DONTWAIT|MSG_NOSIGNAL))>0) all+=r; return all; }
static long drain(int s,long *wrong) { long all=0, r; while ((r=recv(s,in,sizeof in,0))>0) { for (long i=0;i<r;i++) *wrong+=in[i]!=big[(all+i)%4096]; all+=r; } return r<0?-errno:all; }
/* What /proc/net/tcp has for the connection between two ports; -1: nothing. */
static int state(int here,int there) {
    char l[256]; int found=-1; FILE *f=fopen("/proc/net/tcp","r");
    while (f && fgets(l,sizeof l,f)) { unsigned h,t,s; if (sscanf(l," %*d: %*x:%x %*x:%x %x",&h,&t,&s)==3 && (int)h==here && (int)t==there) found=s; }
    if (f) fclose(f);
    return found;
}
static int comes(int here,int there,int want) { int s=-9; for (long end=now()+5000; now()<end && (s=state(here,there))!=want; nap(5)) {} return s; }

/* ---- links --------------------------------------------------------------------------------- */
struct Msg { struct nlmsghdr n; char b[1000]; };
static void begin(struct Msg *m,int type,int flags,const void *head,size_t n) {
    memset(m,0,sizeof *m);
    m->n=(struct nlmsghdr){.nlmsg_len=NLMSG_LENGTH(n),.nlmsg_type=type,.nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK|flags,.nlmsg_seq=1};
    memcpy(NLMSG_DATA(&m->n),head,n);
}
static struct rtattr *attr(struct Msg *m,int type,const void *d,size_t n) {
    struct rtattr *a=(void *)((char *)m+NLMSG_ALIGN(m->n.nlmsg_len));
    a->rta_type=type; a->rta_len=RTA_LENGTH(n);
    if (n && d) memcpy(RTA_DATA(a),d,n);
    m->n.nlmsg_len=NLMSG_ALIGN(m->n.nlmsg_len)+RTA_ALIGN(a->rta_len);
    return a;
}
static void ends(struct Msg *m,struct rtattr *a) { a->rta_len=(char *)m+NLMSG_ALIGN(m->n.nlmsg_len)-(char *)a; }
static int done(struct Msg *m) { /* 0, -errno */
    struct { struct nlmsghdr n; struct nlmsgerr e; char more[1100]; } a;
    int s=socket(AF_NETLINK,SOCK_RAW,NETLINK_ROUTE);
    long r=send(s,m,m->n.nlmsg_len,0);
    if (r>0) r=recv(s,&a,sizeof a,0);
    close(s);
    return r<(long)NLMSG_LENGTH(4) || a.n.nlmsg_type!=NLMSG_ERROR?-1000:a.e.error;
}
static int link_of(const char *name) { struct ifreq_ { char name[16]; int index; char more[20]; } q={0}; strcpy(q.name,name); int s=socket(AF_INET,SOCK_DGRAM,0), r=ioctl(s,0x8933 /*SIOCGIFINDEX*/,&q); close(s); return r?-errno:q.index; }
static int make_pair(const char *a,const char *b,pid_t there) { /* ip link add A type veth peer name B netns THERE */
    struct Msg m; struct ifinfomsg i={0};
    begin(&m,RTM_NEWLINK,NLM_F_CREATE|NLM_F_EXCL,&i,sizeof i);
    attr(&m,IFLA_IFNAME,a,strlen(a)+1);
    struct rtattr *info=attr(&m,IFLA_LINKINFO,0,0);
    attr(&m,IFLA_INFO_KIND,"veth",4);
    struct rtattr *data=attr(&m,IFLA_INFO_DATA,0,0), *peer=attr(&m,VETH_INFO_PEER,&i,sizeof i);
    attr(&m,IFLA_IFNAME,b,strlen(b)+1);
    attr(&m,IFLA_NET_NS_PID,&there,4);
    ends(&m,peer); ends(&m,data); ends(&m,info);
    return done(&m);
}
static int has(const char *link,const char *ip,int bits) { /* ip addr add IP/BITS dev LINK */
    struct Msg m; struct ifaddrmsg a={.ifa_family=AF_INET,.ifa_prefixlen=bits,.ifa_index=link_of(link)}; struct in_addr v;
    inet_pton(AF_INET,ip,&v);
    begin(&m,RTM_NEWADDR,NLM_F_CREATE|NLM_F_EXCL,&a,sizeof a);
    attr(&m,IFA_LOCAL,&v,4);
    return done(&m);
}
static int turn(const char *link,int up,int mtu) { /* ip link set LINK up|down [mtu MTU] */
    struct Msg m; struct ifinfomsg i={.ifi_index=link_of(link),.ifi_flags=up?1:0,.ifi_change=1};
    begin(&m,RTM_NEWLINK,0,&i,sizeof i);
    if (mtu) attr(&m,IFLA_MTU,&mtu,4);
    return done(&m);
}
/* A second machine: a process in a network of its own at the other end of a pair. We are 10.77.0.1
 * on "ra" (in a network of our own as well), it is 10.77.0.2 on "rb" and runs f. */
static pid_t neighbour(void (*f)(void)) {
    int there[2], go[2];
    char x;
    CHECK(!unshare(CLONE_NEWNET) && !pipe(there) && !pipe(go));
    fflush(stdout);
    pid_t p=fork();
    if (!p) {
        alarm(60);
        CHECK(!unshare(CLONE_NEWNET));
        if (write(there[1],"x",1)!=1 || read(go[0],&x,1)!=1) _exit(4);
        IS(has("rb","10.77.0.2",24),0); IS(turn("rb",1,0),0);
        f();
        fflush(stdout);
        _exit(bad);
    }
    if (read(there[0],&x,1)!=1) _exit(4);
    IS(make_pair("ra","rb",p),0); IS(has("ra","10.77.0.1",24),0); IS(turn("ra",1,0),0);
    if (write(go[1],"x",1)!=1) _exit(4);
    close(there[0]); close(there[1]); close(go[0]); close(go[1]);
    return p;
}
static int ended(pid_t p) { int st=-1; waitpid(p,&st,0); return st; }

/* ---- the cases ------------------------------------------------------------------------------- */
static void many(void) { /* 490 at the same time */
    int full[2], go[2];
    char b;
    CHECK(!pipe(full) && !pipe(go));
    for (int k=0;k<10;k++) if (!fork()) {
        int l=server("127.0.0.1",4), c[24], s[24], p=port(mine(l));
        alarm(80);
        close(go[1]);
        for (int i=0;i<24;i++) { CHECK((c[i]=sk(SOCK_STREAM,"127.0.0.1"))>=0 && !calls(c[i],"127.0.0.1",p)); CHECK((s[i]=accept(l,0,0))>=0); }
        b=(char)bad;
        if (write(full[1],&b,1)!=1 || read(go[0],&b,1)) _exit(4);
        for (int i=0;i<24;i++) { b=(char)(k*24+i); IS(send(i%2?c[i]:s[i],&b,1,0),1); }
        for (int i=0;i<24;i++) { IS(recv(i%2?s[i]:c[i],&b,1,0),1); IS((unsigned char)b,k*24+i); }
        fflush(stdout);
        _exit(bad);
    }
    for (int k=0;k<10;k++) { IS(read(full[0],&b,1),1); IS(b,0); }
    close(go[0]); close(go[1]);
    for (int k=0;k<10;k++) IS(ended(-1),0);
}

enum { A=1 /*SO_REUSEADDR*/, P=2 /*SO_REUSEPORT*/, V=4 /*IPV6_V6ONLY*/, L=8 /*it listens*/ };
static int with(int type,const char *ip,int how) { int s=sk(type,ip); if (how&A) set(s,SOL_SOCKET,SO_REUSEADDR,1); if (how&P) set(s,SOL_SOCKET,SO_REUSEPORT,1); if (how&V) set(s,IPPROTO_IPV6,IPV6_V6ONLY,1); return s; }
static void ports(void) { /* who may have a port that somebody has */
    static const struct { const char *one; int how1; const char *two; int how2; int udp, tcp; } t[]={
        {"127.0.0.1",0,"127.0.0.1",0,98,98}, {"127.0.0.1",0,"127.0.0.2",0,0,0}, {"0.0.0.0",0,"127.0.0.1",0,98,98},
        {"127.0.0.1",A,"127.0.0.1",A,0,0}, {"127.0.0.1",A,"127.0.0.1",0,98,98}, {"127.0.0.1",0,"127.0.0.1",A,98,98},
        {"0.0.0.0",A,"127.0.0.1",A,0,0}, {"127.0.0.1",A|L,"127.0.0.1",A,0,98}, {"0.0.0.0",A|L,"127.0.0.1",A,0,98},
        {"127.0.0.1",P,"127.0.0.1",P,0,0}, {"127.0.0.1",P|L,"127.0.0.1",P,0,0}, {"127.0.0.1",P,"127.0.0.1",A,98,98},
        {"::",0,"0.0.0.0",0,98,98}, {"::",0,"127.0.0.1",0,98,98}, {"::",V,"0.0.0.0",0,0,0}, {"0.0.0.0",0,"::",0,98,98},
        {"0.0.0.0",0,"::",V,0,0}, {"::1",0,"127.0.0.1",0,0,0}, {"::1",0,"0.0.0.0",0,0,0}, {"::1",0,"::",0,98,98},
        {"::1",0,"::",V,98,98}, {"::ffff:127.0.0.1",0,"127.0.0.1",0,98,98}, {"127.0.0.1",0,"::ffff:127.0.0.1",0,98,98},
    };
    for (unsigned k=0;k<sizeof t/sizeof *t;k++) for (int type=SOCK_STREAM;type<=SOCK_DGRAM;type++) {
        int a=with(type,t[k].one,t[k].how1), b=with(type,t[k].two,t[k].how2);
        CHECK(!binds(a,t[k].one,0));
        if (type==SOCK_STREAM && t[k].how1&L) CHECK(!listen(a,1));
        errno=0;
        int e=binds(b,t[k].two,port(mine(a)))?errno:0, want=type==SOCK_STREAM?t[k].tcp:t[k].udp;
        if (e!=want) { printf("    WRONG %s: %s %d, then %s %d: %d, not %d\n",type==SOCK_STREAM?"TCP":"UDP",t[k].one,t[k].how1,t[k].two,t[k].how2,e,want); bad=1; }
        close(a); close(b);
    }
    /* two that share an address: only one of them can listen */
    int a=with(SOCK_STREAM,"127.0.0.1",A), b=with(SOCK_STREAM,"127.0.0.1",A), u;
    CHECK(!binds(a,"127.0.0.1",0) && !binds(b,"127.0.0.1",port(mine(a))));
    CHECK(!listen(a,1)); FAILS(listen(b,1),EADDRINUSE);
    /* TCP's ports are not UDP's */
    CHECK((u=sk(SOCK_DGRAM,"127.0.0.1"))>=0 && !binds(u,"127.0.0.1",port(mine(a))));
    /* a port is shared only among sockets of one user */
    int s=with(SOCK_DGRAM,"127.0.0.1",P);
    CHECK(!binds(s,"127.0.0.1",0));
    if (!fork()) { bad=0; CHECK(!setuid(1000)); int o=with(SOCK_DGRAM,"127.0.0.1",P); FAILS(binds(o,"127.0.0.1",port(mine(s))),EADDRINUSE); _exit(bad); }
    IS(ended(-1),0);
    /* and one that nobody has asked for lies where Linux gives them out */
    for (int i=0;i<20;i++) { int x=hears("127.0.0.1"), p=port(mine(x)); if (p<32768 || p>60999) { printf("    WRONG port %d\n",p); bad=1; } close(x); }
}

static void ways_to_end(void) { /* what /proc/net/tcp says of a connection until it is forgotten */
    int l=server("127.0.0.1",4), lp=port(mine(l)), c=with(SOCK_STREAM,"127.0.0.1",A), s=-1, b;
    char x;
    CHECK(!calls(c,"127.0.0.1",lp) && (s=accept(l,0,0))>=0);
    int cp=port(mine(c));
    IS(state(cp,lp),1); IS(state(lp,cp),1);
    close(c);
    IS(comes(cp,lp,5),5); IS(comes(lp,cp,8),8);         /* FIN_WAIT2, CLOSE_WAIT */
    IS(recv(s,&x,1,0),0);
    IS(send(s,"x",1,MSG_NOSIGNAL),1);                   /* nobody is there any more: */
    IS(comes(lp,cp,-1),-1); IS(comes(cp,lp,-1),-1);     /* a reset ends it at both ends */
    FAILS(send(s,"x",1,MSG_NOSIGNAL),EPIPE);
    close(s);
    /* in the usual order */
    c=with(SOCK_STREAM,"127.0.0.1",A);
    CHECK(!calls(c,"127.0.0.1",lp) && (s=accept(l,0,0))>=0);
    cp=port(mine(c));
    close(c); IS(recv(s,&x,1,0),0); close(s);
    IS(comes(cp,lp,6),6); IS(state(lp,cp),-1);          /* whoever closes first waits (TIME_WAIT) */
    b=sk(SOCK_STREAM,"127.0.0.1");
    FAILS(binds(b,"127.0.0.1",cp),EADDRINUSE);
    set(b,SOL_SOCKET,SO_REUSEADDR,1);
    IS(binds(b,"127.0.0.1",cp),0);                      /* the same two ends once more, at once */
    IS(calls(b,"127.0.0.1",lp),0);
    CHECK((s=accept(l,0,0))>=0);
    IS(send(b,"y",1,0),1); IS(recv(s,&x,1,0),1); IS(x,'y');
    IS(state(cp,lp),1);
    int o=with(SOCK_STREAM,"127.0.0.1",A);              /* but not while they are there */
    CHECK(!binds(o,"127.0.0.1",cp)); FAILS(calls(o,"127.0.0.1",lp),EADDRNOTAVAIL);
}

static void resets(void) {
    int c, s;
    struct linger at_once={1,0};
    char x[8];
    pair(&c,&s);
    int cp=port(mine(c)), sp=port(mine(s));
    CHECK(!setsockopt(c,SOL_SOCKET,SO_LINGER,&at_once,sizeof at_once));
    close(c);
    IS(polled(s,POLLIN|POLLRDHUP,3000),POLLIN|POLLRDHUP|POLLERR|POLLHUP);
    FAILS(recv(s,x,8,0),ECONNRESET); IS(recv(s,x,8,0),0); FAILS(send(s,"x",1,MSG_NOSIGNAL),EPIPE);
    IS(state(cp,sp),-1); IS(state(sp,cp),-1);
    /* closed with something unread: the other end learns that it was not read; what had come stays */
    pair(&c,&s);
    IS(send(c,"lost",4,0),4); IS(polled(s,POLLIN,3000),POLLIN);
    IS(send(s,"kept",4,0),4); IS(polled(c,POLLIN,3000),POLLIN);
    close(s);
    CHECK(polled(c,0,3000)&POLLERR);
    IS(recv(c,x,8,0),4); FAILS(recv(c,x,8,0),ECONNRESET); IS(recv(c,x,8,0),0);
}

static void lingers(void) { /* SO_LINGER: close() waits until everything has arrived, or as long as it says */
    int c, s;
    long t, all, wrong=0;
    struct linger one={1,1}, long_={1,20};
    pair(&c,&s);
    CHECK(!setsockopt(c,SOL_SOCKET,SO_LINGER,&long_,sizeof long_));
    IS(send(c,big,100,0),100);
    t=now(); IS(close(c),0); t=now()-t;
    if (t>800) { printf("    WRONG nothing to wait for: %ld ms\n",t); bad=1; }
    close(s);
    pair(&c,&s);
    all=fill(c);
    CHECK(all>65536 && !setsockopt(c,SOL_SOCKET,SO_LINGER,&one,sizeof one));
    t=now(); IS(close(c),0); t=now()-t;
    if (t<900 || t>4000) { printf("    WRONG one second: %ld ms\n",t); bad=1; }
    IS(drain(s,&wrong),all); IS(wrong,0);                /* it goes on without us */
    close(s);
    pair(&c,&s);
    all=fill(c);
    int gone[2];
    char x;
    CHECK(!pipe(gone));
    if (!fork()) { close(c); if (write(gone[1],"x",1)!=1) _exit(4); alarm(30); nap(500); long w=0, n=drain(s,&w); _exit(n!=all || w); }
    IS(read(gone[0],&x,1),1);                            /* (ours is the last one from now on) */
    close(gone[0]); close(gone[1]); close(s);
    CHECK(!setsockopt(c,SOL_SOCKET,SO_LINGER,&long_,sizeof long_));
    t=now(); IS(close(c),0); t=now()-t;
    if (t<400 || t>8000) { printf("    WRONG until it has been read: %ld ms\n",t); bad=1; }
    IS(ended(-1),0);
}

static void half(void) { /* one direction is over, the other goes on */
    int c, s;
    long all=0, wrong=0;
    char x;
    pair(&c,&s);
    IS(send(c,"q",1,0),1); CHECK(!shutdown(c,SHUT_WR)); FAILS(send(c,"r",1,MSG_NOSIGNAL),EPIPE);
    if (!fork()) {
        close(c); alarm(30);
        IS(recv(s,&x,1,0),1); IS(recv(s,&x,1,0),0);
        for (int i=0;i<20;i++) { IS(send(s,big,32768,0),32768); nap(20); }
        fflush(stdout);
        _exit(bad);
    }
    close(s);
    IS(polled(c,POLLOUT|POLLHUP,0),POLLOUT);
    all=drain(c,&wrong);
    IS(all,20*32768); IS(wrong,0);
    IS(ended(-1),0);
    IS(polled(c,POLLIN|POLLRDHUP,1000),POLLIN|POLLRDHUP|POLLHUP);
}

static void large(void) { /* a datagram is what was sent at once, up to 65507 bytes */
    static const int sizes[]={0,1,1472,1473,9000,32768,65507};
    for (int v6=0;v6<2;v6++) {
        const char *me=v6?"::1":"127.0.0.1";
        int r=hears(me), s=sk(SOCK_DGRAM,me), p=port(mine(r));
        for (unsigned k=0;k<sizeof sizes/sizeof *sizes;k++) {
            Name from={0}; from.n=sizeof from.v6;
            memset(in,1,70000);
            IS(to(s,me,p,big+k,sizes[k]),sizes[k]);
            IS(polled(r,POLLIN,3000)&POLLIN,POLLIN);
            IS(recvfrom(r,in,sizeof in,0,&from.a,&from.n),sizes[k]);
            IS(memcmp(in,big+k,sizes[k]),0); IS(in[sizes[k]],1);
            SAYS(ip(from),me); IS(port(from),port(mine(s)));
        }
        if (v6) { IS(to(s,me,p,big,65527),65527); IS(recv(r,in,sizeof in,0),65527); IS(memcmp(in,big,65527),0); }
        FAILS(to(s,me,p,big,v6?65528:65508),EMSGSIZE);
        IS(to(s,me,p,big,40000),40000);
        IS(recv(r,in,10,MSG_PEEK|MSG_TRUNC),40000); IS(recv(r,in,10,0),10); IS(polled(r,POLLIN,0),0);
        /* one datagram in several calls */
        Name n=at(me,p);
        IS(sendto(s,"ab",2,MSG_MORE,&n.a,n.n),2); IS(sendto(s,"cd",2,MSG_MORE,&n.a,n.n),2); IS(polled(r,POLLIN,50),0);
        IS(sendto(s,"e",1,0,&n.a,n.n),1); IS(recv(r,in,10,0),5); IS(memcmp(in,"abcde",5),0);
    }
}

static void echo(void) { /* [the neighbour] datagrams: how long it was, and whether it was whole; then a stream */
    int r=sk(SOCK_DGRAM,"0.0.0.0"), l=with(SOCK_STREAM,"0.0.0.0",A);
    CHECK(!binds(r,"0.0.0.0",5000) && !binds(l,"0.0.0.0",5000) && !listen(l,4));
    for (int k=0;k<5;k++) {
        Name n={0}; n.n=sizeof n.v6;
        int a[2];
        a[0]=(int)recvfrom(r,in,sizeof in,0,&n.a,&n.n); a[1]=a[0]<0?-1:memcmp(in,big,a[0]);
        IS(sendto(r,a,sizeof a,0,&n.a,n.n),sizeof a);
    }
    int s=accept(l,0,0);
    long wrong=0, n=drain(s,&wrong);
    IS(wrong,0); IS(send(s,&n,sizeof n,0),sizeof n);
}
static long asks(int s,int n) { /* send so much to the neighbour. -1: it has not come whole */
    int a[2]={0,0};
    for (long end=now()+10000;;) { /* (it may not have opened its socket yet) */
        long r=send(s,big,n,0);
        if (r!=n) { if (r<0 && errno==ECONNREFUSED && now()<end) { nap(10); continue; } return -2; }
        if (recv(s,a,sizeof a,0)==sizeof a) return a[1]?-1:a[0];
        if (errno!=ECONNREFUSED || now()>end) return -3;
        nap(10);
    }
}
static void pieces(void) { /* between two machines, on links of 1500 bytes and less */
    pid_t p=neighbour(echo);
    int s=sk(SOCK_DGRAM,"10.77.0.2");
    struct timeval t={10,0};
    long n=0, sent=0;
    CHECK(!calls(s,"10.77.0.2",5000) && !setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t));
    SAYS(ip(mine(s)),"10.77.0.1");
    IS(get(s,IPPROTO_IP,IP_MTU),1500);
    IS(asks(s,1472),1472); IS(asks(s,8000),8000); IS(asks(s,65507),65507);
    CHECK(!set(s,IPPROTO_IP,IP_MTU_DISCOVER,IP_PMTUDISC_DO));
    FAILS(send(s,big,1473,0),EMSGSIZE); IS(asks(s,1472),1472);
    CHECK(!set(s,IPPROTO_IP,IP_MTU_DISCOVER,IP_PMTUDISC_WANT));
    IS(turn("ra",1,600),0);
    IS(get(s,IPPROTO_IP,IP_MTU),600); IS(asks(s,5000),5000);
    IS(turn("ra",1,1500),0);
    int c=sk(SOCK_STREAM,"10.77.0.2");
    IS(calls(c,"10.77.0.2",5000),0);
    IS(get(c,IPPROTO_TCP,TCP_MAXSEG),1448);
    for (int k=0;k<40;k++) sent+=send(c,big,32768,0);
    CHECK(!shutdown(c,SHUT_WR)); IS(recv(c,&n,sizeof n,MSG_WAITALL),sizeof n); IS(n,sent); IS(sent,40*32768);
    IS(ended(p),0);
}

static void quiet(void) { alarm(60); int l=server("0.0.0.0",4); (void)l; int r=sk(SOCK_STREAM,"0.0.0.0"); CHECK(!binds(r,"0.0.0.0",5001) && !listen(r,4)); int s=accept(r,0,0); IS(recv(s,in,1,0),1); IS(turn("rb",0,0),0); pause(); }
static void nobody_answers(void) { /* the other machine is gone in the middle of a connection */
    pid_t p=neighbour(quiet);
    int c=-1;
    for (long end=now()+10000; now()<end; nap(20)) { c=sk(SOCK_STREAM,"10.77.0.2"); if (!calls(c,"10.77.0.2",5001)) break; close(c); }
    CHECK(!set(c,IPPROTO_TCP,TCP_USER_TIMEOUT,1000)); IS(get(c,IPPROTO_TCP,TCP_USER_TIMEOUT),1000);
    IS(send(c,"x",1,0),1); nap(300);
    IS(send(c,big,3000,0),3000);
    long t=now();
    CHECK(polled(c,0,20000)&POLLERR);
    t=now()-t;
    if (t<700 || t>10000) { printf("    WRONG given up after %ld ms\n",t); bad=1; }
    int e=get(c,SOL_SOCKET,SO_ERROR);
    if (e!=ETIMEDOUT && e!=EHOSTUNREACH) { printf("    WRONG error %d\n",e); bad=1; }
    kill(p,SIGKILL); ended(p);
}

static uint16_t sum(const void *b,int n) { const uint16_t *w=b; uint32_t s=0; for (;n>1;n-=2) s+=*w++; if (n) s+=*(const uint8_t *)w; while (s>>16) s=(s&0xffff)+(s>>16); return (uint16_t)~s; }
static void ping(void) {
    struct { struct icmphdr h; char d[40]; } q={.h={.type=ICMP_ECHO,.un.echo={htons(1),htons(7)}}}, a;
    int s=socket(AF_INET,SOCK_DGRAM,IPPROTO_ICMP);
    struct timeval t={0,100000};
    memcpy(q.d,big,40);
    CHECK(s>=0);
    IS(to(s,"127.0.0.1",0,&q,sizeof q),sizeof q); IS(polled(s,POLLIN,3000)&POLLIN,POLLIN);
    IS(recv(s,&a,sizeof a,0),sizeof a);                  /* without an IP header; the number is the socket's own */
    IS(a.h.type,ICMP_ECHOREPLY); IS(ntohs(a.h.un.echo.sequence),7); IS(ntohs(a.h.un.echo.id),port(mine(s))); IS(memcmp(a.d,q.d,40),0); IS(sum(&a,sizeof a),0);
    CHECK(!setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t)); FAILS(recv(s,&a,sizeof a,0),EAGAIN);
    FAILS(to(s,"127.0.0.1",0,&q,4),EINVAL); q.h.type=ICMP_TIMESTAMP; FAILS(to(s,"127.0.0.1",0,&q,sizeof q),EINVAL);
    /* raw: everything of the protocol, with its IP header; our own question as well */
    struct { unsigned char ip[20]; struct icmphdr h; char d[40]; } r;
    int w=socket(AF_INET,SOCK_RAW,IPPROTO_ICMP);
    q.h=(struct icmphdr){.type=ICMP_ECHO,.un.echo={htons(77),htons(1)}}; q.h.checksum=sum(&q,sizeof q);
    IS(to(w,"127.0.0.1",0,&q,sizeof q),sizeof q);
    for (int k=0;k<2;k++) { IS(polled(w,POLLIN,3000)&POLLIN,POLLIN); IS(recv(w,&r,sizeof r,0),sizeof r); IS(r.ip[0],0x45); IS(r.ip[9],1); IS(sum(r.ip,20),0); IS(r.h.type,k?ICMP_ECHOREPLY:ICMP_ECHO); IS(ntohs(r.h.un.echo.id),77); }
    uint32_t not_=1u<<ICMP_ECHO;
    CHECK(!setsockopt(w,SOL_RAW,ICMP_FILTER,&not_,4));
    IS(to(w,"127.0.0.1",0,&q,sizeof q),sizeof q); IS(polled(w,POLLIN,3000)&POLLIN,POLLIN); IS(recv(w,&r,sizeof r,0),sizeof r); IS(r.h.type,ICMP_ECHOREPLY); IS(polled(w,POLLIN,50),0);
    /* IPv6 */
    struct { uint8_t type, code; uint16_t check, id, seq; char d[8]; } q6={.type=128,.seq=htons(3),.d="sixsix"}, a6;
    int v=socket(AF_INET6,SOCK_DGRAM,IPPROTO_ICMPV6);
    CHECK(v>=0);
    IS(to(v,"::1",0,&q6,sizeof q6),sizeof q6); IS(polled(v,POLLIN,3000)&POLLIN,POLLIN); IS(recv(v,&a6,sizeof a6,0),sizeof a6); IS(a6.type,129); IS(ntohs(a6.seq),3); SAYS(a6.d,"sixsix");
}
static void raw(void) { /* a protocol of one's own */
    struct { unsigned char ip[20]; char d[4]; } m;
    int s=socket(AF_INET,SOCK_RAW,253), r=socket(AF_INET,SOCK_RAW,253), o=socket(AF_INET,SOCK_RAW,254);
    CHECK(s>=0 && r>=0 && o>=0 && !set(s,IPPROTO_IP,IP_TTL,9) && !set(s,IPPROTO_IP,IP_TOS,0x10));
    IS(to(s,"127.0.0.3",0,"abcd",4),4); IS(polled(r,POLLIN,3000)&POLLIN,POLLIN); IS(recv(r,&m,sizeof m,0),24);
    IS(m.ip[0],0x45); IS(m.ip[1],0x10); IS(m.ip[8],9); IS(m.ip[9],253); IS(memcmp(m.ip+12,"\x7f\0\0\1\x7f\0\0\3",8),0); IS(memcmp(m.d,"abcd",4),0); IS(sum(m.ip,20),0);
    IS(polled(o,POLLIN,0),0);
    /* with a header of one's own: what is left out is filled in */
    struct { unsigned char ip[20]; char d[4]; } h={{0x45,0,0,0,0,0,0,0,33,254,0,0,0,0,0,0,127,0,0,1},{'w','x','y','z'}};
    CHECK(!set(s,IPPROTO_IP,IP_HDRINCL,1));
    IS(to(s,"127.0.0.1",0,&h,sizeof h),sizeof h); IS(polled(o,POLLIN,3000)&POLLIN,POLLIN); IS(recv(o,&m,sizeof m,0),24);
    IS(m.ip[8],33); IS(memcmp(m.ip+12,"\x7f\0\0\1\x7f\0\0\1",8),0); IS(m.ip[2]<<8|m.ip[3],24); IS(sum(m.ip,20),0); IS(memcmp(m.d,"wxyz",4),0);
}

static void buffers(void) { /* they are read as twice what was asked for, between two limits */
    int t=sk(SOCK_STREAM,"127.0.0.1"), u=sk(SOCK_DGRAM,"127.0.0.1");
    IS(get(t,SOL_SOCKET,SO_RCVBUF),131072); IS(get(t,SOL_SOCKET,SO_SNDBUF),16384); IS(get(u,SOL_SOCKET,SO_RCVBUF),212992); IS(get(u,SOL_SOCKET,SO_SNDBUF),212992);
    CHECK(!set(u,SOL_SOCKET,SO_RCVBUF,5000)); IS(get(u,SOL_SOCKET,SO_RCVBUF),10000); CHECK(!set(u,SOL_SOCKET,SO_RCVBUF,1)); IS(get(u,SOL_SOCKET,SO_RCVBUF),2304);
    CHECK(!set(u,SOL_SOCKET,SO_RCVBUF,1<<24)); IS(get(u,SOL_SOCKET,SO_RCVBUF),425984); CHECK(!set(u,SOL_SOCKET,SO_SNDBUF,1)); IS(get(u,SOL_SOCKET,SO_SNDBUF),4608);
    CHECK(!set(u,SOL_SOCKET,SO_RCVBUFFORCE,1<<20)); IS(get(u,SOL_SOCKET,SO_RCVBUF),1<<21);
    /* a receiver's is full: the rest is dropped, and nobody is told */
    int r=hears("127.0.0.1"), n=0;
    CHECK(!set(r,SOL_SOCKET,SO_RCVBUF,8192));
    for (int i=0;i<100;i++) IS(to(u,"127.0.0.1",port(mine(r)),big,1000),1000);
    while (recv(r,in,2000,MSG_DONTWAIT)==1000) n++;
    if (n<4 || n>16) { printf("    WRONG %d of 100 had room in 16384 bytes\n",n); bad=1; }
    /* how much waits */
    int c, s, v=-1;
    pair(&c,&s);
    IS(send(c,big,700,0),700); IS(polled(s,POLLIN,3000)&POLLIN,POLLIN); CHECK(!ioctl(s,FIONREAD,&v)); IS(v,700); CHECK(!ioctl(c,TIOCOUTQ,&v)); IS(v,0);
    IS(to(u,"127.0.0.1",port(mine(r)),big,33),33); IS(to(u,"127.0.0.1",port(mine(r)),big,44),44); CHECK(!ioctl(r,FIONREAD,&v)); IS(v,33);
    FAILS(ioctl(server("127.0.0.1",1),FIONREAD,&v),EINVAL);
}
static void options(void) {
    int t=sk(SOCK_STREAM,"127.0.0.1"), u=sk(SOCK_DGRAM,"127.0.0.1"), c=1, s;
    IS(get(t,IPPROTO_TCP,TCP_NODELAY),0); CHECK(!set(t,IPPROTO_TCP,TCP_NODELAY,1)); IS(get(t,IPPROTO_TCP,TCP_NODELAY),1);
    IS(get(t,IPPROTO_TCP,TCP_KEEPIDLE),7200); IS(get(t,IPPROTO_TCP,TCP_KEEPINTVL),75); IS(get(t,IPPROTO_TCP,TCP_KEEPCNT),9);
    FAILS(set(t,IPPROTO_TCP,TCP_KEEPIDLE,0),EINVAL); FAILS(set(t,IPPROTO_TCP,TCP_KEEPIDLE,32768),EINVAL); CHECK(!set(t,IPPROTO_TCP,TCP_KEEPIDLE,100)); IS(get(t,IPPROTO_TCP,TCP_KEEPIDLE),100);
    FAILS(set(t,IPPROTO_TCP,TCP_KEEPCNT,128),EINVAL); FAILS(set(t,IPPROTO_TCP,TCP_SYNCNT,0),EINVAL); IS(get(t,IPPROTO_TCP,TCP_SYNCNT),6);
    IS(get(t,IPPROTO_TCP,TCP_MAXSEG),536); FAILS(set(t,IPPROTO_TCP,TCP_MAXSEG,40),EINVAL); CHECK(!set(t,IPPROTO_TCP,TCP_MAXSEG,1000)); IS(get(t,IPPROTO_TCP,TCP_MAXSEG),1000);
    FAILS(set(t,IPPROTO_TCP,TCP_USER_TIMEOUT,-1),EINVAL); FAILS(set(t,IPPROTO_TCP,999,1),ENOPROTOOPT); IS(get(t,IPPROTO_TCP,999),-ENOPROTOOPT);
    FAILS(set(t,SOL_SOCKET,999,1),ENOPROTOOPT); FAILS(set(t,77,1,1),ENOPROTOOPT); FAILS(setsockopt(t,SOL_SOCKET,SO_KEEPALIVE,&c,2),EINVAL); FAILS(setsockopt(t,SOL_SOCKET,SO_KEEPALIVE,(void *)8,4),EFAULT);
    CHECK(!set(t,SOL_SOCKET,SO_KEEPALIVE,7)); IS(get(t,SOL_SOCKET,SO_KEEPALIVE),1);
    IS(get(u,IPPROTO_IP,IP_TTL),64); FAILS(set(u,IPPROTO_IP,IP_TTL,0),EINVAL); FAILS(set(u,IPPROTO_IP,IP_TTL,256),EINVAL); CHECK(!set(u,IPPROTO_IP,IP_TTL,5)); IS(get(u,IPPROTO_IP,IP_TTL),5); CHECK(!set(u,IPPROTO_IP,IP_TTL,-1)); IS(get(u,IPPROTO_IP,IP_TTL),64);
    CHECK(!set(t,IPPROTO_IP,IP_TOS,0x1f)); IS(get(t,IPPROTO_IP,IP_TOS),0x1c); CHECK(!set(u,IPPROTO_IP,IP_TOS,0x1f)); IS(get(u,IPPROTO_IP,IP_TOS),0x1f);
    unsigned char one=9; socklen_t n=1; /* a single byte is enough for these */
    CHECK(!setsockopt(u,IPPROTO_IP,IP_TTL,&one,1)); one=0; CHECK(!getsockopt(u,IPPROTO_IP,IP_TTL,&one,&n)); IS(one,9); IS(n,1);
    IS(get(u,IPPROTO_IPV6,IPV6_V6ONLY),-ENOPROTOOPT); IS(get(u,SOL_SOCKET,SO_LINGER),0);
    pair(&c,&s);
    struct tcp_info i={0}; n=sizeof i;
    CHECK(!getsockopt(c,IPPROTO_TCP,TCP_INFO,&i,&n)); IS(i.tcpi_state,1); IS(i.tcpi_options&7,7); IS(i.tcpi_snd_wscale,7); IS(i.tcpi_rcv_wscale,7); IS(i.tcpi_snd_mss,get(c,IPPROTO_TCP,TCP_MAXSEG)); CHECK(i.tcpi_snd_cwnd>=10); IS(i.tcpi_retransmits,0);
    char name[16]={0}; n=16; CHECK(!getsockopt(c,IPPROTO_TCP,TCP_CONGESTION,name,&n)); CHECK(name[0]);
    /* a listener's are its children's */
    int l=with(SOCK_STREAM,"127.0.0.1",A); CHECK(!set(l,IPPROTO_TCP,TCP_NODELAY,1) && !set(l,SOL_SOCKET,SO_KEEPALIVE,1) && !set(l,SOL_SOCKET,SO_RCVBUF,30000) && !binds(l,"127.0.0.1",0) && !listen(l,1) && !calls(t,"127.0.0.1",port(mine(l))));
    s=accept(l,0,0); IS(get(s,IPPROTO_TCP,TCP_NODELAY),1); IS(get(s,SOL_SOCKET,SO_KEEPALIVE),1); IS(get(s,SOL_SOCKET,SO_RCVBUF),60000);
    IS(get(s,IPPROTO_TCP,TCP_MAXSEG),988); /* (the other end takes 1000 with their timestamps) */
}
static void holds(void) { /* TCP_CORK, MSG_MORE: a small piece waits for more, a fifth of a second at most */
    int c, s;
    pair(&c,&s);
    CHECK(!set(c,IPPROTO_TCP,TCP_CORK,1)); IS(send(c,"abc",3,0),3); IS(polled(s,POLLIN,60),0);
    CHECK(!set(c,IPPROTO_TCP,TCP_CORK,0)); IS(polled(s,POLLIN,150)&POLLIN,POLLIN); IS(recv(s,in,9,0),3);
    IS(send(c,"de",2,MSG_MORE),2); IS(polled(s,POLLIN,60),0); IS(send(c,"f",1,0),1); IS(polled(s,POLLIN,150)&POLLIN,POLLIN); IS(recv(s,in,9,0),3); IS(memcmp(in,"def",3),0);
    IS(send(c,"g",1,MSG_MORE),1); IS(polled(s,POLLIN,3000)&POLLIN,POLLIN); IS(recv(s,in,9,0),1);
}

static void later(void) { /* a datagram that nobody took comes back: IP_RECVERR */
    int s=sk(SOCK_DGRAM,"127.0.0.1"), gone=hears("127.0.0.1"), p=port(mine(gone));
    union { char b[300]; struct cmsghdr align; } room;
    Name n={0};
    struct iovec v={in,100};
    struct msghdr m={.msg_name=&n.a,.msg_namelen=sizeof n.v6,.msg_iov=&v,.msg_iovlen=1,.msg_control=room.b,.msg_controllen=sizeof room.b};
    close(gone);
    CHECK(!set(s,IPPROTO_IP,IP_RECVERR,1));
    FAILS(recvmsg(s,&m,MSG_ERRQUEUE|MSG_DONTWAIT),EAGAIN);
    IS(to(s,"127.0.0.1",p,"back",4),4);
    CHECK(polled(s,0,3000)&POLLERR);
    m.msg_controllen=sizeof room.b; m.msg_namelen=sizeof n.v6;
    IS(recvmsg(s,&m,MSG_ERRQUEUE),4); IS(memcmp(in,"back",4),0); IS(m.msg_flags,MSG_ERRQUEUE); SAYS(ip(n),"127.0.0.1"); IS(port(n),p);
    struct cmsghdr *h=CMSG_FIRSTHDR(&m);
    CHECK(h && h->cmsg_level==IPPROTO_IP && h->cmsg_type==IP_RECVERR && h->cmsg_len==CMSG_LEN(sizeof(struct sock_extended_err)+sizeof(struct sockaddr_in)));
    if (h) {
        struct sock_extended_err *e=(void *)CMSG_DATA(h);
        struct sockaddr_in *o=(void *)(e+1);
        IS(e->ee_errno,ECONNREFUSED); IS(e->ee_origin,SO_EE_ORIGIN_ICMP); IS(e->ee_type,3); IS(e->ee_code,3); IS(o->sin_family,AF_INET); IS(ntohl(o->sin_addr.s_addr),INADDR_LOOPBACK);
    }
    IS(get(s,SOL_SOCKET,SO_ERROR),0);                    /* it was the only one */
    IS(polled(s,0,0),0);
    IS(to(s,"127.0.0.1",p,"back",4),4); CHECK(polled(s,0,3000)&POLLERR);
    FAILS(to(s,"127.0.0.1",p,"more",4),ECONNREFUSED);    /* a send is told first */
}
static struct cmsghdr *note(struct msghdr *m,int level,int type) { for (struct cmsghdr *h=CMSG_FIRSTHDR(m);h;h=CMSG_NXTHDR(m,h)) if (h->cmsg_level==level && h->cmsg_type==type) return h; return 0; }
static void notes(void) { /* what else is known of a datagram */
    int r=sk(SOCK_DGRAM,"0.0.0.0"), s=sk(SOCK_DGRAM,"0.0.0.0"), p;
    union { char b[300]; struct cmsghdr align; } room;
    struct iovec v={in,100};
    struct msghdr m={.msg_iov=&v,.msg_iovlen=1};
    struct cmsghdr *h;
    CHECK(!binds(r,"0.0.0.0",0)); p=port(mine(r));
    CHECK(!set(r,IPPROTO_IP,IP_PKTINFO,1) && !set(r,IPPROTO_IP,IP_RECVTTL,1) && !set(r,IPPROTO_IP,IP_RECVTOS,1) && !set(r,SOL_SOCKET,SO_TIMESTAMP,1) && !set(s,IPPROTO_IP,IP_TTL,7) && !set(s,IPPROTO_IP,IP_TOS,8));
    IS(to(s,"127.0.0.5",p,"x",1),1);
    m.msg_control=room.b; m.msg_controllen=sizeof room.b;
    IS(recvmsg(r,&m,0),1); IS(m.msg_flags,0);
    CHECK(h=note(&m,IPPROTO_IP,IP_PKTINFO)); if (h) { struct in_pktinfo i; memcpy(&i,CMSG_DATA(h),sizeof i); IS(i.ipi_ifindex,1); IS(ntohl(i.ipi_addr.s_addr),0x7f000005); IS(ntohl(i.ipi_spec_dst.s_addr),0x7f000005); }
    CHECK(h=note(&m,IPPROTO_IP,IP_TTL)); if (h) IS(*(int *)CMSG_DATA(h),7);
    CHECK(h=note(&m,IPPROTO_IP,IP_TOS)); if (h) IS(*CMSG_DATA(h),8);
    CHECK(h=note(&m,SOL_SOCKET,SCM_TIMESTAMP)); if (h) { struct timeval a, b; memcpy(&a,CMSG_DATA(h),sizeof a); gettimeofday(&b,0); CHECK(b.tv_sec-a.tv_sec>=0 && b.tv_sec-a.tv_sec<=5); }
    /* said for one datagram alone: from where, and how far */
    struct in_pktinfo from={0}; inet_pton(AF_INET,"127.0.0.8",&from.ipi_spec_dst);
    Name dest=at("127.0.0.1",p), n={0};
    memset(&room,0,sizeof room);
    m=(struct msghdr){.msg_name=&dest.a,.msg_namelen=dest.n,.msg_iov=&v,.msg_iovlen=1,.msg_control=room.b,.msg_controllen=CMSG_SPACE(sizeof from)+CMSG_SPACE(4)};
    h=CMSG_FIRSTHDR(&m); h->cmsg_level=IPPROTO_IP; h->cmsg_type=IP_PKTINFO; h->cmsg_len=CMSG_LEN(sizeof from); memcpy(CMSG_DATA(h),&from,sizeof from);
    h=CMSG_NXTHDR(&m,h); h->cmsg_level=IPPROTO_IP; h->cmsg_type=IP_TTL; h->cmsg_len=CMSG_LEN(4); *(int *)CMSG_DATA(h)=33;
    v.iov_len=2; IS(sendmsg(s,&m,0),2); v.iov_len=100;
    m=(struct msghdr){.msg_name=&n.a,.msg_namelen=sizeof n.v6,.msg_iov=&v,.msg_iovlen=1,.msg_control=room.b,.msg_controllen=sizeof room.b};
    IS(recvmsg(r,&m,0),2); SAYS(ip(n),"127.0.0.8"); CHECK(h=note(&m,IPPROTO_IP,IP_TTL)); if (h) IS(*(int *)CMSG_DATA(h),33);
    /* no room for them */
    IS(to(s,"127.0.0.1",p,"x",1),1); m.msg_controllen=8; m.msg_flags=0; IS(recvmsg(r,&m,0),1); IS(m.msg_flags,MSG_CTRUNC);
}

static void six(void) { /* one socket for both families, or not */
    int l=server("::",4), c=sk(SOCK_STREAM,"127.0.0.1"), d=sk(SOCK_STREAM,"::1"), s=-1, p=port(mine(l));
    CHECK(!calls(c,"127.0.0.1",p) && (s=accept(l,0,0))>=0); SAYS(ip(theirs(s)),"::ffff:127.0.0.1"); SAYS(ip(mine(s)),"::ffff:127.0.0.1"); close(s);
    CHECK(!calls(d,"::1",p) && (s=accept(l,0,0))>=0); SAYS(ip(theirs(s)),"::1"); IS(port(theirs(s)),port(mine(d)));
    IS(send(d,big,50000,0),50000); IS(recv(s,in,50000,MSG_WAITALL),50000); IS(memcmp(in,big,50000),0);
    FAILS(set(l,IPPROTO_IPV6,IPV6_V6ONLY,1),EINVAL); /* it has a port */
    int o=with(SOCK_STREAM,"::",V), f=sk(SOCK_STREAM,"127.0.0.1");
    CHECK(!binds(o,"::",0) && !listen(o,1)); IS(get(o,IPPROTO_IPV6,IPV6_V6ONLY),1); FAILS(calls(f,"127.0.0.1",port(mine(o))),ECONNREFUSED);
    int u=sk(SOCK_DGRAM,"::1"), r=hears("127.0.0.1");
    Name n={0}; n.n=sizeof n.v6;
    IS(to(u,"::ffff:127.0.0.1",port(mine(r)),"m",1),1); IS(recvfrom(r,in,9,0,&n.a,&n.n),1); SAYS(ip(n),"127.0.0.1"); IS(n.n,sizeof n.v4);
    int both=hears("::"); n.n=sizeof n.v6;
    IS(to(r,"127.0.0.1",port(mine(both)),"4",1),1); IS(recvfrom(both,in,9,0,&n.a,&n.n),1); SAYS(ip(n),"::ffff:127.0.0.1"); IS(port(n),port(mine(r)));
}
static void shares(void) { /* SO_REUSEPORT: each of them gets some, and each caller always the same one */
    int l[2]={with(SOCK_STREAM,"127.0.0.1",P),with(SOCK_STREAM,"127.0.0.1",P)}, got[2]={0,0}, p;
    CHECK(!binds(l[0],"127.0.0.1",0)); p=port(mine(l[0]));
    CHECK(!binds(l[1],"127.0.0.1",p) && !listen(l[0],64) && !listen(l[1],64));
    for (int i=0;i<48;i++) { int c=sk(SOCK_STREAM,"127.0.0.1"); CHECK(!calls(c,"127.0.0.1",p)); close(c); }
    for (int k=0;k<2;k++) while (polled(l[k],POLLIN,0)&POLLIN) { close(accept(l[k],0,0)); got[k]++; }
    IS(got[0]+got[1],48);
    if (got[0]<6 || got[1]<6) { printf("    WRONG %d and %d\n",got[0],got[1]); bad=1; }
    int u[2]={with(SOCK_DGRAM,"127.0.0.1",P),with(SOCK_DGRAM,"127.0.0.1",P)}, s=hears("127.0.0.1"), n[2]={0,0};
    CHECK(!binds(u[0],"127.0.0.1",0) && !binds(u[1],"127.0.0.1",port(mine(u[0]))));
    for (int i=0;i<20;i++) IS(to(s,"127.0.0.1",port(mine(u[0])),"x",1),1);
    for (int k=0;k<2;k++) while (recv(u[k],in,9,MSG_DONTWAIT)==1) n[k]++;
    IS(n[0]+n[1],20); IS(n[0]*n[1],0);
}
static void queue(void) { /* listen(1): two may wait to be accepted, the next one is let in when there is room */
    int l=server("127.0.0.1",1), p=port(mine(l)), c[3];
    for (int i=0;i<2;i++) CHECK((c[i]=sk(SOCK_STREAM,"127.0.0.1"))>=0 && !calls(c[i],"127.0.0.1",p));
    c[2]=socket(AF_INET,SOCK_STREAM|SOCK_NONBLOCK,0); FAILS(calls(c[2],"127.0.0.1",p),EINPROGRESS); IS(polled(c[2],POLLOUT,400),0);
    IS(state(port(mine(c[2])),p),2); FAILS(calls(c[2],"127.0.0.1",p),EALREADY);
    int s=accept(l,0,0);
    IS(port(theirs(s)),port(mine(c[0])));
    IS(polled(c[2],POLLOUT,8000),POLLOUT); IS(get(c[2],SOL_SOCKET,SO_ERROR),0); IS(calls(c[2],"127.0.0.1",p),0); FAILS(calls(c[2],"127.0.0.1",p),EISCONN);
    for (int i=1;i<3;i++) { s=accept(l,0,0); IS(port(theirs(s)),port(mine(c[i]))); }
}
static void groups(void) { /* multicast, by the loopback */
    int s=sk(SOCK_DGRAM,"127.0.0.1"), a=with(SOCK_DGRAM,"0.0.0.0",A), b=with(SOCK_DGRAM,"0.0.0.0",A);
    struct ip_mreqn m={.imr_ifindex=1}, o={.imr_ifindex=1};
    struct in_addr lo={htonl(INADDR_LOOPBACK)};
    Name from={0}; from.n=sizeof from.v6;
    CHECK(!binds(a,"0.0.0.0",0)); int p=port(mine(a));
    CHECK(!binds(b,"239.1.2.3",p));
    inet_pton(AF_INET,"239.1.2.3",&m.imr_multiaddr); inet_pton(AF_INET,"10.1.1.1",&o.imr_multiaddr);
    FAILS(setsockopt(a,IPPROTO_IP,IP_DROP_MEMBERSHIP,&m,sizeof m),EADDRNOTAVAIL); FAILS(setsockopt(a,IPPROTO_IP,IP_ADD_MEMBERSHIP,&o,sizeof o),EINVAL);
    IS(setsockopt(a,IPPROTO_IP,IP_ADD_MEMBERSHIP,&m,sizeof m),0); FAILS(setsockopt(a,IPPROTO_IP,IP_ADD_MEMBERSHIP,&m,sizeof m),EADDRINUSE);
    CHECK(!setsockopt(s,IPPROTO_IP,IP_MULTICAST_IF,&lo,sizeof lo));
    IS(to(s,"239.1.2.3",p,"g",1),1);
    IS(polled(a,POLLIN,3000)&POLLIN,POLLIN); IS(recvfrom(a,in,9,0,&from.a,&from.n),1); SAYS(ip(from),"127.0.0.1"); IS(recv(b,in,9,MSG_DONTWAIT),1);
    /* (what leaves by the loopback comes back by it: that has nothing to do with the next one) */
    CHECK(!set(s,IPPROTO_IP,IP_MULTICAST_LOOP,0)); IS(to(s,"239.1.2.3",p,"g",1),1); IS(polled(a,POLLIN,3000)&POLLIN,POLLIN); IS(recv(a,in,9,0),1); IS(recv(b,in,9,MSG_DONTWAIT),1);
    IS(to(s,"239.9.9.9",p,"g",1),1); IS(polled(a,POLLIN,50),0);  /* a group that nobody is in */
    CHECK(!setsockopt(a,IPPROTO_IP,IP_DROP_MEMBERSHIP,&m,sizeof m)); IS(to(s,"239.1.2.3",p,"g",1),1); IS(polled(a,POLLIN,50),0);
    FAILS(calls(sk(SOCK_STREAM,"127.0.0.1"),"239.1.2.3",p),ENETUNREACH);
    /* everybody in the net: only who says that they mean it */
    FAILS(to(s,"127.255.255.255",p,"b",1),EACCES); CHECK(!set(s,SOL_SOCKET,SO_BROADCAST,1)); IS(to(s,"127.255.255.255",p,"b",1),1); IS(polled(a,POLLIN,3000)&POLLIN,POLLIN); IS(recv(a,in,9,0),1);
}
static void hears_too(void) { /* [the neighbour] sends back what it hears in the group and what is for everybody */
    int r=with(SOCK_DGRAM,"0.0.0.0",A);
    struct ip_mreqn m={.imr_address={inet_addr("10.77.0.2")},.imr_multiaddr={inet_addr("239.1.2.3")}};
    Name n={0};
    CHECK(!binds(r,"0.0.0.0",5000) && !setsockopt(r,IPPROTO_IP,IP_ADD_MEMBERSHIP,&m,sizeof m));
    IS(to(r,"10.77.0.1",5002,"!",1),1);
    for (;;) { n.n=sizeof n.v6; long k=recvfrom(r,in,99,0,&n.a,&n.n); if (k<1 || in[0]=='.') break; IS(sendto(r,in,k,0,&n.a,n.n),k); }
}
static int both(int s,int a,const char *ip,const char *what) { /* who hears it: 1 the neighbour, 2 a socket of this machine */
    int r=0;
    IS(to(s,ip,5000,what,1),1);
    if (polled(s,POLLIN,300)&POLLIN) { in[0]=0; recv(s,in,9,0); r|=in[0]==*what?1:8; }
    if (polled(a,POLLIN,0)&POLLIN) { in[0]=0; recv(a,in,9,0); r|=in[0]==*what?2:16; }
    return r;
}
static void far_groups(void) { /* and by a link with somebody at the other end */
    pid_t p=neighbour(hears_too);
    int s=sk(SOCK_DGRAM,"10.77.0.1"), a=with(SOCK_DGRAM,"0.0.0.0",A);
    struct ip_mreqn m={.imr_address={inet_addr("10.77.0.1")},.imr_multiaddr={inet_addr("239.1.2.3")}};
    CHECK(!binds(s,"10.77.0.1",5002) && !binds(a,"0.0.0.0",5000));
    IS(recv(s,in,9,0),1);                                /* (it is there) */
    CHECK(!setsockopt(s,IPPROTO_IP,IP_MULTICAST_IF,&m,sizeof m));
    IS(both(s,a,"239.1.2.3","1"),1);                     /* we are not in the group */
    CHECK(!setsockopt(a,IPPROTO_IP,IP_ADD_MEMBERSHIP,&m,sizeof m));
    IS(both(s,a,"239.1.2.3","2"),3);
    CHECK(!set(s,IPPROTO_IP,IP_MULTICAST_LOOP,0)); IS(both(s,a,"239.1.2.3","3"),1);
    CHECK(!set(s,IPPROTO_IP,IP_MULTICAST_LOOP,1) && !set(s,IPPROTO_IP,IP_MULTICAST_TTL,0)); IS(both(s,a,"239.1.2.3","4"),2);
    CHECK(!set(s,IPPROTO_IP,IP_MULTICAST_TTL,1)); IS(both(s,a,"239.9.9.9","5"),0);
    CHECK(!setsockopt(a,IPPROTO_IP,IP_DROP_MEMBERSHIP,&m,sizeof m)); IS(both(s,a,"239.1.2.3","6"),1);
    FAILS(to(s,"10.77.0.255",5000,"x",1),EACCES); FAILS(to(s,"255.255.255.255",5000,"x",1),EACCES);
    CHECK(!set(s,SOL_SOCKET,SO_BROADCAST,1)); IS(both(s,a,"10.77.0.255","7"),3); IS(both(s,a,"255.255.255.255","8"),3);
    IS(to(s,"10.77.0.2",5000,".",1),1);
    IS(ended(p),0);
}
static void rights(void) { /* what an ordinary user may not do */
    CHECK(!setgid(1000) && !setuid(1000));
    int t=sk(SOCK_STREAM,"127.0.0.1"), u=sk(SOCK_DGRAM,"127.0.0.1");
    FAILS(socket(AF_INET,SOCK_RAW,IPPROTO_ICMP),EPERM); FAILS(socket(AF_INET,SOCK_RAW,253),EPERM); FAILS(binds(t,"127.0.0.1",80),EACCES);
    FAILS(set(t,SOL_SOCKET,SO_MARK,1),EPERM); FAILS(set(t,SOL_SOCKET,SO_PRIORITY,7),EPERM); CHECK(!set(t,SOL_SOCKET,SO_PRIORITY,6)); IS(get(t,SOL_SOCKET,SO_PRIORITY),6);
    FAILS(set(u,SOL_SOCKET,SO_RCVBUFFORCE,1<<20),EPERM); FAILS(set(t,IPPROTO_IP,IP_TRANSPARENT,1),EPERM);
    CHECK(!setsockopt(t,SOL_SOCKET,SO_BINDTODEVICE,"lo",3)); FAILS(setsockopt(t,SOL_SOCKET,SO_BINDTODEVICE,"lo",3),EPERM); /* once */
    FAILS(setsockopt(u,SOL_SOCKET,SO_BINDTODEVICE,"nowhere",8),ENODEV);
}
static void rough(void) { /* a loopback that loses, doubles and delays: a stream arrives as it was sent */
    if (prctl(0x49444e54,30,30,30,1)) { printf("    (this kernel cannot lose things on purpose)\n"); return; }
    int l=with(SOCK_STREAM,"127.0.0.1",A), c=sk(SOCK_STREAM,"127.0.0.1"), s=-1;
    long wrong=0;
    CHECK(!set(l,IPPROTO_TCP,TCP_MAXSEG,1000) && !set(c,IPPROTO_TCP,TCP_MAXSEG,1000) && !binds(l,"127.0.0.1",0) && !listen(l,1));
    CHECK(!calls(c,"127.0.0.1",port(mine(l))) && (s=accept(l,0,0))>=0);
    if (!fork()) { close(s); alarm(50); for (int i=0;i<128;i++) IS(send(c,big,8192,0),8192); fflush(stdout); _exit(bad); }
    close(c);
    IS(drain(s,&wrong),1<<20); IS(wrong,0);
    IS(ended(-1),0);
    struct tcp_info i={0}; socklen_t n=sizeof i;
    CHECK(!getsockopt(s,IPPROTO_TCP,TCP_INFO,&i,&n));
    CHECK(!prctl(0x49444e54,0,0,0,1));
}

static const struct { const char *name; void (*f)(void); } all[]={
    {"many",many}, {"ports",ports}, {"ways to end",ways_to_end}, {"resets",resets}, {"close() that waits",lingers}, {"half closed",half}, {"large datagrams",large},
    {"in pieces",pieces}, {"nobody answers",nobody_answers}, {"ping",ping}, {"raw",raw}, {"buffers",buffers}, {"options",options}, {"held back",holds}, {"comes back",later},
    {"notes",notes}, {"both families",six}, {"a port shared",shares}, {"the queue",queue}, {"groups",groups}, {"groups on a link",far_groups}, {"rights",rights}, {"rough",rough},
};
int main(int c,char **v) {
    int wrong=0, ran=0;
    unsigned x=1;
    setvbuf(stdout,0,_IOLBF,0);
    for (unsigned i=0;i<sizeof big;i++) { if (i<4096) { x=x*1103515245+12345; big[i]=(char)(x>>16); } else big[i]=big[i%4096]; }
    for (unsigned k=0;k<sizeof all/sizeof *all;k++) {
        if (c>1 && !strstr(all[k].name,v[1])) continue;
        fflush(stdout);
        long t=now();
        pid_t pid=fork();
        if (!pid) { alarm(100); all[k].f(); fflush(stdout); _exit(bad); }
        int st=0;
        waitpid(pid,&st,0);
        if (WIFSIGNALED(st)) printf("    WRONG ended by signal %d\n",WTERMSIG(st));
        printf("  %-20s %s (%ld ms)\n",all[k].name,st?"WRONG":"ok",now()-t);
        wrong+=!!st; ran++;
    }
    printf("RAILGUN %s cases=%d wrong=%d\n",wrong?"FAIL":"PASS",ran,wrong);
    return wrong!=0;
}
