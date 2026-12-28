/* The names of sockets: what bind and connect take, what accept, getsockname,
 * getpeername and recvfrom give back, and how those calls end. Then the end of
 * a listener, a unix listener whose queue is full, and FIONREAD.
 * Each case runs in its own process under its own alarm (see msgio.c).
 * Success marker: SOCKNAME PASS. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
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
#define TOOK(t,lo,hi) do { long t_=(t); if (t_<(lo) || t_>=(hi)) { \
    printf("    WRONG line=%d took=%ld not in [%d,%d)\n",__LINE__,t_,(lo),(hi)); return 1; } } while (0)

typedef struct { union { struct sockaddr_storage all; struct sockaddr_in in; struct sockaddr_in6 in6;
    struct sockaddr_un un; struct sockaddr_nl nl; }; socklen_t len; } Name;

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

/* ---- names ---- */
static Name v4(const char *ip,int port) {
    Name n;
    memset(&n,0,sizeof n);
    n.in.sin_family=AF_INET;
    n.in.sin_port=htons(port);
    inet_pton(AF_INET,ip,&n.in.sin_addr);
    n.len=sizeof n.in;
    return n;
}
static Name v6(const char *ip,int port) {
    Name n;
    memset(&n,0,sizeof n);
    n.in6.sin6_family=AF_INET6;
    n.in6.sin6_port=htons(port);
    inet_pton(AF_INET6,ip,&n.in6.sin6_addr);
    n.len=sizeof n.in6;
    return n;
}
static Name local(const char *path) { /* with its NUL, as most programs count it */
    Name n;
    memset(&n,0,sizeof n);
    n.un.sun_family=AF_UNIX;
    strcpy(n.un.sun_path,path);
    n.len=offsetof(struct sockaddr_un,sun_path)+strlen(path)+1;
    unlink(path);
    return n;
}
static int port_of(const Name *n) { return ntohs(n->in.sin_port); } /* (sin6_port is in the same place) */
static const char *ip_of(const Name *n) {
    static char s[4][INET6_ADDRSTRLEN];
    static int k;
    char *b=s[k++&3];
    const void *a=n->all.ss_family==AF_INET6 ? (const void *)&n->in6.sin6_addr : (const void *)&n->in.sin_addr;
    return inet_ntop(n->all.ss_family,a,b,sizeof s[0]) ? b : "?";
}
/* The name a call reports; the buffer around it must stay as it was. */
enum { MINE, PEER, TAKE };
static int name_of(int fd,int which,Name *n) {
    unsigned char b[200];
    memset(b,0xa5,sizeof b);
    socklen_t l=sizeof n->all;
    void *a=b;
    int r=which==MINE ? getsockname(fd,a,&l) : which==PEER ? getpeername(fd,a,&l) : accept(fd,a,&l);
    if (r<0) return r;
    if (l>sizeof n->all) return errno=EOVERFLOW,-1;
    for (size_t i=l;i<sizeof b;i++) if (b[i]!=0xa5) return errno=EBADMSG,-1;
    memset(n,0,sizeof *n);
    memcpy(&n->all,b,l);
    n->len=l;
    return r;
}
#define NAMED(fd,which,ip,port) do { Name n_; int r_=name_of(fd,which,&n_); \
    if (r_<0 || strcmp(ip_of(&n_),ip) || port_of(&n_)!=(port) || \
        n_.len!=(strchr(ip,':')?sizeof n_.in6:sizeof n_.in)) { \
        printf("    WRONG line=%d rc=%d errno=%d %s %d len=%u, want %s %d\n",__LINE__,r_,errno, \
               r_<0?"-":ip_of(&n_),r_<0?0:port_of(&n_),(unsigned)n_.len,ip,(int)(port)); return 1; } } while (0)
static int same(const Name *a,const Name *b) { return a->len==b->len && !memcmp(&a->all,&b->all,a->len); }

/* A listener on a free port; its name in *at. */
static int listener(Name *at,int backlog) {
    int s=socket(at->all.ss_family,SOCK_STREAM,0);
    return s>=0 && !bind(s,(void *)&at->all,at->len) && !listen(s,backlog) && !name_of(s,MINE,at) ? s : -1;
}
static int dial(const Name *at) {
    int s=socket(at->all.ss_family,SOCK_STREAM,0);
    return s>=0 && !connect(s,(void *)&at->all,at->len) ? s : -1;
}

static int n_four(void) {
    Name at=v4("127.0.0.1",0), c, from;
    int s=socket(AF_INET,SOCK_STREAM,0);
    CHECK(s>=0);
    NAMED(s,MINE,"0.0.0.0",0);
    FAILS(name_of(s,PEER,&c),ENOTCONN);
    int ls=listener(&at,2);
    CHECK(ls>=0 && port_of(&at));
    NAMED(ls,MINE,"127.0.0.1",port_of(&at));
    FAILS(name_of(ls,PEER,&c),ENOTCONN);
    CHECK(!connect(s,(void *)&at.all,at.len) && !name_of(s,MINE,&c) && port_of(&c));
    NAMED(s,MINE,"127.0.0.1",port_of(&c));
    NAMED(s,PEER,"127.0.0.1",port_of(&at));
    int a=name_of(ls,TAKE,&from);
    CHECK(a>=0 && same(&from,&c));
    NAMED(a,MINE,"127.0.0.1",port_of(&at));
    NAMED(a,PEER,"127.0.0.1",port_of(&c));
    close(s); /* the end that stays still knows whom it talked to */
    nap(50);
    NAMED(a,PEER,"127.0.0.1",port_of(&c));
    return 0;
}
static int n_six(void) {
    Name at=v6("::1",0), c, from;
    int s=socket(AF_INET6,SOCK_STREAM,0), ls=listener(&at,2);
    CHECK(s>=0 && ls>=0 && port_of(&at));
    NAMED(s,MINE,"::",0);
    NAMED(ls,MINE,"::1",port_of(&at));
    CHECK(!connect(s,(void *)&at.all,at.len) && !name_of(s,MINE,&c) && port_of(&c));
    NAMED(s,MINE,"::1",port_of(&c));
    NAMED(s,PEER,"::1",port_of(&at));
    int a=name_of(ls,TAKE,&from);
    CHECK(a>=0 && same(&from,&c));
    NAMED(a,MINE,"::1",port_of(&at));
    NAMED(a,PEER,"::1",port_of(&c));
    char b[4];
    CHECK(write(s,"six",3)==3 && read(a,b,4)==3 && write(a,"ok",2)==2 && read(s,b,4)==2);
    return 0;
}
static int n_mapped(void) { /* IPv4 on AF_INET6 sockets */
    Name any=v6("::",0), c, from;
    int ls=listener(&any,3);
    CHECK(ls>=0);
    const int port=port_of(&any);
    NAMED(ls,MINE,"::",port);
    Name to=v4("127.0.0.1",port);
    int s=dial(&to);
    CHECK(s>=0 && !name_of(s,MINE,&c));
    int a=name_of(ls,TAKE,&from);
    CHECK(a>=0 && from.len==sizeof from.in6 && !strcmp(ip_of(&from),"::ffff:127.0.0.1") && port_of(&from)==port_of(&c));
    NAMED(a,MINE,"::ffff:127.0.0.1",port);
    NAMED(a,PEER,"::ffff:127.0.0.1",port_of(&c));
    to=v6("::ffff:127.0.0.1",port);
    s=dial(&to);
    CHECK(s>=0);
    NAMED(s,MINE,"::ffff:127.0.0.1",(name_of(s,MINE,&c),port_of(&c)));
    NAMED(s,PEER,"::ffff:127.0.0.1",port);
    to=v6("::1",port); /* and the same listener is there under ::1 */
    s=dial(&to);
    CHECK(s>=0 && accept(ls,NULL,NULL)>=0);
    a=accept(ls,NULL,NULL);
    CHECK(a>=0 && !name_of(s,MINE,&c));
    NAMED(a,PEER,"::1",port_of(&c));
    return 0;
}
static int n_udp(void) {
    static const struct { int family; const char *ip, *any; } kind[]={{AF_INET,"127.0.0.1","0.0.0.0"},{AF_INET6,"::1","::"}};
    for (int k=0;k<2;k++) {
        Name at=k?v6("::1",0):v4("127.0.0.1",0), c, from;
        int r=socket(kind[k].family,SOCK_DGRAM,0), s=socket(kind[k].family,SOCK_DGRAM,0);
        char b[8];
        CHECK(r>=0 && s>=0 && !bind(r,(void *)&at.all,at.len) && !name_of(r,MINE,&at));
        NAMED(s,MINE,kind[k].any,0);
        FAILS(name_of(s,PEER,&c),ENOTCONN);
        CHECK(!connect(s,(void *)&at.all,at.len) && !name_of(s,MINE,&c) && port_of(&c));
        NAMED(s,MINE,kind[k].ip,port_of(&c));
        NAMED(s,PEER,kind[k].ip,port_of(&at));
        CHECK(send(s,"x",1,0)==1);
        from.len=sizeof from.all;
        CHECK(recvfrom(r,b,8,0,(void *)&from.all,&from.len)==1 && from.len==c.len);
        CHECK(!strcmp(ip_of(&from),kind[k].ip) && port_of(&from)==port_of(&c));
        CHECK(sendto(r,"back",4,0,(void *)&from.all,from.len)==4 && recv(s,b,8,0)==4);
    }
    return 0;
}
static int n_unix(void) {
    Name at=local("/tmp/sockname.a"), me=local("/tmp/sockname.b"), n;
    int ls=socket(AF_UNIX,SOCK_STREAM,0), s=socket(AF_UNIX,SOCK_STREAM,0), t=socket(AF_UNIX,SOCK_STREAM,0);
    CHECK(ls>=0 && s>=0 && t>=0 && !name_of(s,MINE,&n) && n.len==2 && n.un.sun_family==AF_UNIX);
    FAILS(name_of(s,PEER,&n),ENOTCONN);
    CHECK(!bind(ls,(void *)&at.all,at.len) && !listen(ls,3) && !name_of(ls,MINE,&n) && same(&n,&at));
    CHECK(!bind(s,(void *)&me.all,me.len) && !connect(s,(void *)&at.all,at.len) && !connect(t,(void *)&at.all,at.len));
    CHECK(!name_of(s,PEER,&n) && same(&n,&at));
    int a=name_of(ls,TAKE,&n);
    CHECK(a>=0 && same(&n,&me) && !name_of(a,PEER,&n) && same(&n,&me) && !name_of(a,MINE,&n) && same(&n,&at));
    int b=name_of(ls,TAKE,&n); /* one that has no name */
    CHECK(b>=0 && n.len==2 && n.un.sun_family==AF_UNIX && !name_of(b,PEER,&n) && n.len==2);
    CHECK(!name_of(t,MINE,&n) && n.len==2);
    char x[8];
    CHECK(write(s,"abc",3)==3 && write(t,"abc",3)==3);
    n.len=sizeof n.all; /* a receive on a stream names the sender, if it has a name */
    CHECK(recvfrom(a,x,8,0,(void *)&n.all,&n.len)==3 && same(&n,&me));
    n.len=sizeof n.all;
    CHECK(recvfrom(b,x,8,0,(void *)&n.all,&n.len)==3 && n.len==0);
    close(s);
    CHECK(!name_of(a,PEER,&n) && same(&n,&me));
    int sv[2];
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,sv) && !name_of(sv[0],MINE,&n) && n.len==2 && !name_of(sv[0],PEER,&n) && n.len==2);
    return 0;
}
static int n_length(void) { /* a path up to its NUL, or all of sun_path; an abstract name to its last byte */
    Name n, all;
    int s=socket(AF_UNIX,SOCK_DGRAM,0), t=socket(AF_UNIX,SOCK_DGRAM,0), u=socket(AF_UNIX,SOCK_DGRAM,0);
    Name at=local("/tmp/sockname.l"), want=at;
    memset(at.un.sun_path+strlen(at.un.sun_path)+1,'x',20); /* (what follows the path does not matter) */
    CHECK(s>=0 && t>=0 && u>=0 && !bind(s,(void *)&at.all,sizeof at.un) && !name_of(s,MINE,&n) && same(&n,&want));
    memset(&all,0,sizeof all);
    all.un.sun_family=AF_UNIX;
    memset(all.un.sun_path,'n',sizeof all.un.sun_path);
    memcpy(all.un.sun_path,"/tmp/",5);
    all.len=sizeof all.un;
    CHECK(!bind(t,(void *)&all.all,all.len) && !name_of(t,MINE,&n) && n.len==sizeof all.un+1);
    CHECK(!memcmp(&n.all,&all.all,sizeof all.un));
    memset(&all,0,sizeof all);
    all.un.sun_family=AF_UNIX;
    memcpy(all.un.sun_path,"\0idx\0name\0",10);
    all.len=2+10;
    CHECK(!bind(u,(void *)&all.all,all.len) && !name_of(u,MINE,&n) && same(&n,&all));
    CHECK(sendto(s,"x",1,0,(void *)&all.all,all.len)==1);
    FAILS(sendto(s,"x",1,0,(void *)&all.all,all.len-1),ECONNREFUSED); /* another name */
    return 0;
}
static int n_auto(void) {
    Name n, m;
    int s=socket(AF_UNIX,SOCK_STREAM,0), t=socket(AF_UNIX,SOCK_DGRAM,0);
    sa_family_t f=AF_UNIX;
    CHECK(s>=0 && t>=0 && !bind(s,(void *)&f,2) && !bind(t,(void *)&f,2));
    CHECK(!name_of(s,MINE,&n) && !name_of(t,MINE,&m) && n.len==2+6 && m.len==2+6 && !same(&n,&m) && !n.un.sun_path[0]);
    for (int i=1;i<6;i++) CHECK(strchr("0123456789abcdef",n.un.sun_path[i]));
    IS(bind(s,(void *)&f,2),0); /* once is enough */
    CHECK(!listen(s,1) && !name_of(s,MINE,&m) && same(&n,&m));
    CHECK(dial(&n)>=0 && accept(s,NULL,NULL)>=0);
    return 0;
}
static int n_netlink(void) {
    Name n, want;
    int s=socket(AF_NETLINK,SOCK_RAW,NETLINK_ROUTE), t=socket(AF_NETLINK,SOCK_RAW,NETLINK_ROUTE);
    memset(&want,0,sizeof want);
    want.nl.nl_family=AF_NETLINK;
    want.len=sizeof want.nl;
    CHECK(s>=0 && t>=0 && !name_of(s,MINE,&n) && same(&n,&want) && !name_of(s,PEER,&n) && same(&n,&want));
    CHECK(!bind(s,(void *)&want.all,want.len) && !name_of(s,MINE,&n) && n.nl.nl_pid==(unsigned)getpid());
    want.nl.nl_pid=getpid();
    FAILS(bind(t,(void *)&want.all,want.len),EADDRINUSE);
    IS(bind(s,(void *)&want.all,want.len),0);
    want.nl.nl_pid++;
    FAILS(bind(s,(void *)&want.all,want.len),EINVAL);
    FAILS(bind(t,(void *)&want.all,want.len-1),EINVAL);
    want.nl.nl_pid=0;
    IS(connect(t,(void *)&want.all,want.len),0); /* takes an address of its own */
    CHECK(!name_of(t,MINE,&n) && n.nl.nl_pid && n.nl.nl_pid!=(unsigned)getpid());
    struct { struct nlmsghdr h; struct rtgenmsg g; } ask={{sizeof ask,RTM_GETLINK,NLM_F_REQUEST|NLM_F_DUMP,7,0},{AF_UNSPEC}};
    static union { struct nlmsghdr h; char b[8192]; } a;
    CHECK(send(t,&ask,sizeof ask,0)==sizeof ask);
    int len=recv(t,a.b,sizeof a,0), seen=0;
    CHECK(len>0);
    for (struct nlmsghdr *h=&a.h;NLMSG_OK(h,(unsigned)len);h=NLMSG_NEXT(h,len),seen++)
        CHECK(h->nlmsg_pid==n.nl.nl_pid && h->nlmsg_seq==7); /* the answers are ours */
    CHECK(seen>=2);
    FAILS(shutdown(t,SHUT_RDWR),EOPNOTSUPP);
    return 0;
}
static int n_cut(void) { /* less room than the name takes */
    Name at=v4("127.0.0.1",0);
    unsigned char b[32];
    socklen_t l=5;
    int s=listener(&at,2);
    CHECK(s>=0);
    memset(b,0xa5,sizeof b);
    CHECK(!getsockname(s,(void *)b,&l) && l==16 && !memcmp(b,&at.all,5) && b[5]==0xa5);
    l=0;
    CHECK(!getsockname(s,NULL,&l) && l==16);
    l=-1;
    FAILS(getsockname(s,(void *)b,&l),EINVAL);
    l=16;
    FAILS(getsockname(s,NULL,&l),EFAULT);
    FAILS(getsockname(s,(void *)b,NULL),EFAULT);
    int c=dial(&at);
    CHECK(c>=0);
    memset(b,0xa5,sizeof b);
    l=3;
    Name from;
    CHECK(!name_of(c,MINE,&from)); /* (its port may be any, 0xa5.. too) */
    CHECK(accept(s,(void *)b,&l)>=0 && l==16 && !memcmp(b,&from.all,3) && b[3]==0xa5);
    memset(b,0xa5,sizeof b);
    l=2;
    CHECK(!getpeername(c,(void *)b,&l) && l==16 && b[0]==AF_INET && b[2]==0xa5);
    return 0;
}
static int n_wrong(void) {
    int p[2], f=open("/tmp",O_RDONLY|O_DIRECTORY);
    Name n=v4("127.0.0.1",0);
    CHECK(!pipe(p) && f>=0);
    FAILS(name_of(-1,MINE,&n),EBADF);
    FAILS(name_of(p[0],MINE,&n),ENOTSOCK);
    FAILS(name_of(p[1],PEER,&n),ENOTSOCK);
    n=v4("127.0.0.1",0);
    FAILS(bind(-1,(void *)&n.all,n.len),EBADF);
    FAILS(bind(f,(void *)&n.all,n.len),ENOTSOCK);
    FAILS(bind(f,NULL,16),ENOTSOCK);
    FAILS(connect(f,(void *)&n.all,n.len),ENOTSOCK);
    FAILS(connect(f,NULL,16),EFAULT); /* (connect reads the address first) */
    FAILS(connect(200,(void *)&n.all,n.len),EBADF);
    return 0;
}

/* ---- bind ---- */
static int b_args(int type) {
    Name n=v4("127.0.0.1",0), at;
    int s=socket(AF_INET,type,0), t=socket(AF_INET,type,0);
    CHECK(s>=0 && t>=0);
    FAILS(bind(s,NULL,n.len),EFAULT);
    FAILS(bind(s,(void *)&n.all,15),EINVAL);
    FAILS(bind(s,(void *)&n.all,0),EINVAL);
    FAILS(bind(s,(void *)&n.all,-1),EINVAL);
    FAILS(bind(s,(void *)&n.all,129),EINVAL);
    n.in.sin_family=AF_INET6;
    FAILS(bind(s,(void *)&n.all,n.len),EAFNOSUPPORT);
    n.in.sin_family=AF_UNSPEC;
    FAILS(bind(s,(void *)&n.all,n.len),EAFNOSUPPORT);
    n=v4("8.8.8.8",0);
    FAILS(bind(s,(void *)&n.all,n.len),EADDRNOTAVAIL);
    NAMED(s,MINE,"0.0.0.0",0);
    n=v4("0.0.0.0",0);
    n.in.sin_family=AF_UNSPEC; /* with no address: IPv4's */
    CHECK(!bind(s,(void *)&n.all,sizeof n.all) && !name_of(s,MINE,&at) && port_of(&at));
    NAMED(s,MINE,"0.0.0.0",port_of(&at));
    n=v4("127.0.0.1",0);
    FAILS(bind(s,(void *)&n.all,n.len),EINVAL); /* it has one */
    n=v4("127.0.0.1",port_of(&at));
    FAILS(bind(t,(void *)&n.all,n.len),EADDRINUSE);
    NAMED(t,MINE,"0.0.0.0",0);
    int o=socket(AF_INET,type==SOCK_STREAM?SOCK_DGRAM:SOCK_STREAM,0); /* the ports of the other protocol are others */
    CHECK(o>=0);
    IS(bind(o,(void *)&n.all,n.len),0);
    n=v4("127.0.0.9",0); /* all of 127/8 is this machine */
    CHECK(!bind(t,(void *)&n.all,n.len) && !name_of(t,MINE,&at));
    NAMED(t,MINE,"127.0.0.9",port_of(&at));
    return 0;
}
static int b_tcp(void) { return b_args(SOCK_STREAM); }
static int b_udp(void) { return b_args(SOCK_DGRAM); }
static int b_six(void) {
    Name n=v6("::1",0), at;
    int s=socket(AF_INET6,SOCK_STREAM,0), t=socket(AF_INET6,SOCK_DGRAM,0);
    CHECK(s>=0 && t>=0);
    FAILS(bind(s,(void *)&n.all,23),EINVAL);
    FAILS(bind(s,(void *)&n.all,16),EINVAL);
    Name four=v4("127.0.0.1",0);
    FAILS(bind(s,(void *)&four.all,sizeof four.all),EAFNOSUPPORT);
    n=v6("::ffff:8.8.8.8",0);
    FAILS(bind(s,(void *)&n.all,n.len),EADDRNOTAVAIL);
    n=v6("::1",0);
    CHECK(!bind(s,(void *)&n.all,24) && !name_of(s,MINE,&at)); /* (without the scope: RFC 2133) */
    NAMED(s,MINE,"::1",port_of(&at));
    n=v6("::ffff:127.0.0.1",0);
    CHECK(!bind(t,(void *)&n.all,n.len) && !name_of(t,MINE,&at));
    NAMED(t,MINE,"::ffff:127.0.0.1",port_of(&at));
    return 0;
}
static int b_native(void) { /* port 0 is given a number under a native address, too */
    Name n=v6("fd45::1:2",0), at;
    int s=socket(AF_INET6,SOCK_DGRAM,0), t=socket(AF_INET6,SOCK_DGRAM,0);
    CHECK(s>=0 && t>=0 && !bind(s,(void *)&n.all,n.len) && !name_of(s,MINE,&at) && port_of(&at));
    NAMED(s,MINE,"fd45::1:2",port_of(&at));
    CHECK(sendto(t,"n",1,0,(void *)&at.all,at.len)==1);
    char b[4];
    IS(recv(s,b,4,0),1);
    n=v6("64:ff9b::1.2.3.4",0); /* not an IPv4 address, whatever its end looks like */
    FAILS(bind(t,(void *)&n.all,n.len),EINVAL); /* (it has a port since it sent something) */
    close(t);
    CHECK((t=socket(AF_INET6,SOCK_DGRAM,0))>=0 && !bind(t,(void *)&n.all,n.len) && !name_of(t,MINE,&at) && !strncmp(ip_of(&at),"64:ff9b::",9));
    return 0;
}
static int b_unix(void) {
    Name at=local("/tmp/sockname.u"), n;
    int s=socket(AF_UNIX,SOCK_STREAM,0), t=socket(AF_UNIX,SOCK_STREAM,0);
    CHECK(s>=0 && t>=0);
    FAILS(bind(s,(void *)&at.all,0),EINVAL);
    FAILS(bind(s,(void *)&at.all,1),EINVAL);
    FAILS(bind(s,(void *)&at.all,sizeof at.un+1),EINVAL);
    n=at;
    n.un.sun_family=AF_INET;
    FAILS(bind(s,(void *)&n.all,n.len),EINVAL);
    FAILS(bind(s,NULL,n.len),EFAULT);
    CHECK(!bind(s,(void *)&at.all,at.len));
    FAILS(bind(t,(void *)&at.all,at.len),EADDRINUSE);
    n=local("/tmp/sockname.v");
    FAILS(bind(s,(void *)&n.all,n.len),EINVAL);
    CHECK(!name_of(s,MINE,&n) && same(&n,&at));
    return 0;
}
static int b_low(void) { /* ports under 1024 are the superuser's */
    Name n=v4("127.0.0.1",81);
    int s=socket(AF_INET,SOCK_STREAM,0), t=socket(AF_INET,SOCK_STREAM,0);
    CHECK(s>=0 && t>=0 && !bind(s,(void *)&n.all,n.len));
    CHECK(!setgid(1000) && !setuid(1000));
    n=v4("127.0.0.1",82);
    FAILS(bind(t,(void *)&n.all,n.len),EACCES);
    n=v4("127.0.0.1",1024);
    IS(bind(t,(void *)&n.all,n.len),0);
    return 0;
}
static int b_late(void) { /* not once it is in use */
    Name at=v4("127.0.0.1",0), n=v4("127.0.0.1",0);
    int ls=listener(&at,2), s=ls<0?-1:dial(&at);
    CHECK(s>=0);
    FAILS(bind(s,(void *)&n.all,n.len),EINVAL);
    FAILS(bind(ls,(void *)&n.all,n.len),EINVAL);
    int a=accept(ls,NULL,NULL);
    CHECK(a>=0);
    FAILS(bind(a,(void *)&n.all,n.len),EINVAL);
    return 0;
}

/* ---- connect ---- */
static int c_args(void) {
    Name at=v4("127.0.0.1",0), n;
    int ls=listener(&at,2), s=socket(AF_INET,SOCK_STREAM,0);
    CHECK(ls>=0 && s>=0);
    FAILS(connect(s,(void *)&at.all,1),EINVAL);
    FAILS(connect(s,(void *)&at.all,8),EINVAL);
    FAILS(connect(s,(void *)&at.all,-1),EINVAL);
    FAILS(connect(s,NULL,16),EFAULT);
    n=at;
    n.in.sin_family=AF_UNIX;
    FAILS(connect(s,(void *)&n.all,n.len),EAFNOSUPPORT);
    IS(connect(s,(void *)&at.all,at.len),0); /* none of that has done it harm */
    FAILS(connect(s,(void *)&at.all,at.len),EISCONN);
    FAILS(connect(ls,(void *)&at.all,at.len),EISCONN);
    int x=socket(AF_INET6,SOCK_STREAM,0);
    CHECK(x>=0);
    FAILS(connect(x,(void *)&at.all,sizeof at.all),EAFNOSUPPORT);
    FAILS(connect(x,(void *)&at.all,at.len),EINVAL);
    int u=socket(AF_INET6,SOCK_DGRAM,0); /* only datagrams go from one family to the other */
    CHECK(u>=0);
    IS(connect(u,(void *)&at.all,at.len),0);
    NAMED(u,PEER,"::ffff:127.0.0.1",port_of(&at));
    return 0;
}
static int c_any(void) { /* to no address in particular: to this machine */
    Name at=v4("0.0.0.0",0), to;
    int ls=listener(&at,2);
    CHECK(ls>=0);
    int s=dial(&at);
    CHECK(s>=0);
    NAMED(s,PEER,"127.0.0.1",port_of(&at));
    at=v6("::",0);
    ls=listener(&at,2);
    CHECK(ls>=0);
    s=dial(&at);
    CHECK(s>=0);
    NAMED(s,PEER,"::1",port_of(&at));
    int u=socket(AF_INET,SOCK_DGRAM,0), r=socket(AF_INET,SOCK_DGRAM,0);
    to=v4("0.0.0.0",0);
    CHECK(u>=0 && r>=0 && !bind(r,(void *)&to.all,to.len) && !name_of(r,MINE,&to));
    IS(sendto(u,"x",1,0,(void *)&to.all,to.len),1);
    char b[4];
    IS(recv(r,b,4,MSG_DONTWAIT),1);
    return 0;
}
static int c_undo(void) { /* connect(AF_UNSPEC) on a TCP socket: as new */
    Name a1=v4("127.0.0.1",0), a2=v4("127.0.0.1",0), n;
    int l1=listener(&a1,2), l2=listener(&a2,2), s=l1<0||l2<0?-1:dial(&a1);
    CHECK(s>=0);
    int a=accept(l1,NULL,NULL);
    CHECK(a>=0 && write(a,"old",3)==3);
    memset(&n,0,sizeof n);
    IS(connect(s,(void *)&n.all,sizeof n.in),0);
    FAILS(name_of(s,PEER,&n),ENOTCONN);
    char b[8];
    FAILS(send(s,"x",1,MSG_NOSIGNAL),ECONNRESET); /* (that is left behind, once: Linux tcp_disconnect) */
    FAILS(send(s,"x",1,MSG_NOSIGNAL),EPIPE);
    nap(30);
    FAILS(send(a,"y",1,MSG_NOSIGNAL),ECONNRESET); /* the other end is told */
    IS(connect(s,(void *)&a2.all,a2.len),0);
    a=accept(l2,NULL,NULL);
    CHECK(a>=0 && write(a,"new",3)==3);
    IS(read(s,b,8),3); /* and nothing of the old one is left */
    CHECK(!memcmp(b,"new",3));
    IS(connect(l1,(void *)&n.all,2),0); /* a listener ends that way, too */
    FAILS(accept(l1,NULL,NULL),EINVAL);
    return 0;
}
static int c_from(void) { /* the address it was bound to is the one it comes from */
    Name at=v4("127.0.0.1",0), n=v4("127.0.0.2",0), from;
    int ls=listener(&at,2), s=socket(AF_INET,SOCK_STREAM,0), t;
    CHECK(ls>=0 && s>=0 && !bind(s,(void *)&n.all,n.len) && !connect(s,(void *)&at.all,at.len));
    int a=name_of(ls,TAKE,&from);
    CHECK(a>=0 && !strcmp(ip_of(&from),"127.0.0.2") && !name_of(s,MINE,&n));
    NAMED(s,MINE,"127.0.0.2",port_of(&from));
    char b[4];
    CHECK(write(a,"ab",2)==2 && read(s,b,4)==2 && write(s,"c",1)==1 && read(a,b,4)==1);
    n=v4("127.0.0.7",port_of(&at)); /* and the one dialled is the one that answers */
    close(ls);
    at=v4("0.0.0.0",0);
    CHECK((ls=listener(&at,2))>=0);
    n=v4("127.0.0.7",port_of(&at));
    CHECK((t=dial(&n))>=0 && (a=accept(ls,NULL,NULL))>=0);
    NAMED(t,PEER,"127.0.0.7",port_of(&at));
    NAMED(a,MINE,"127.0.0.7",port_of(&at));
    int r=socket(AF_INET,SOCK_DGRAM,0), u=socket(AF_INET,SOCK_DGRAM,0);
    at=v4("127.0.0.1",0);
    n=v4("127.0.0.3",0);
    CHECK(r>=0 && u>=0 && !bind(r,(void *)&at.all,at.len) && !name_of(r,MINE,&at) && !bind(u,(void *)&n.all,n.len));
    from.len=sizeof from.all;
    CHECK(sendto(u,"x",1,0,(void *)&at.all,at.len)==1 && recvfrom(r,b,4,0,(void *)&from.all,&from.len)==1);
    CHECK(!strcmp(ip_of(&from),"127.0.0.3"));
    return 0;
}
static int c_native(void) {
    Name at=v6("fd45::7",0), n, c;
    int ls=listener(&at,2);
    CHECK(ls>=0 && port_of(&at));
    int s=socket(AF_INET6,SOCK_STREAM,0), u=socket(AF_INET6,SOCK_DGRAM,0);
    n=v6("fd45::8",port_of(&at)); /* nobody has that address */
    FAILS(connect(s,(void *)&n.all,n.len),ENETUNREACH);
    FAILS(connect(u,(void *)&n.all,n.len),ENETUNREACH);
    n=v6("fd45::7",port_of(&at)==4711?4712:4711); /* somebody has, but not that port */
    FAILS(connect(s,(void *)&n.all,n.len),ECONNREFUSED);
    IS(connect(s,(void *)&at.all,at.len),0);
    CHECK(!name_of(s,MINE,&c) && port_of(&c));
    NAMED(s,MINE,"fd45::7",port_of(&c));
    NAMED(s,PEER,"fd45::7",port_of(&at));
    int a=name_of(ls,TAKE,&n);
    CHECK(a>=0 && same(&n,&c));
    NAMED(a,MINE,"fd45::7",port_of(&at));
    FAILS(connect(s,(void *)&at.all,at.len),EISCONN);
    FAILS(bind(s,(void *)&at.all,at.len),EINVAL);
    char b[8];
    CHECK(write(s,"to",2)==2);
    IS(shutdown(s,SHUT_WR),0); /* the other direction goes on */
    CHECK(read(a,b,8)==2 && read(a,b,8)==0 && write(a,"fro",3)==3 && read(s,b,8)==3);
    FAILS(send(s,"x",1,MSG_NOSIGNAL),EPIPE);
    close(s);
    NAMED(a,PEER,"fd45::7",port_of(&c));
    return 0;
}
static int c_unix(void) {
    Name at=local("/tmp/sockname.c"), d=local("/tmp/sockname.d"), n;
    int ls=socket(AF_UNIX,SOCK_STREAM,0), dg=socket(AF_UNIX,SOCK_DGRAM,0), s=socket(AF_UNIX,SOCK_STREAM,0);
    CHECK(ls>=0 && dg>=0 && s>=0 && !bind(ls,(void *)&at.all,at.len) && !bind(dg,(void *)&d.all,d.len));
    FAILS(connect(s,(void *)&at.all,at.len),ECONNREFUSED); /* it does not listen yet */
    CHECK(!listen(ls,2));
    FAILS(connect(s,(void *)&d.all,d.len),EPROTOTYPE);
    FAILS(connect(s,(void *)&at.all,2),EINVAL);
    n=at;
    n.un.sun_family=AF_INET;
    FAILS(connect(s,(void *)&n.all,n.len),EINVAL);
    n.un.sun_family=AF_UNSPEC;
    FAILS(connect(s,(void *)&n.all,n.len),EINVAL);
    FAILS(connect(s,NULL,n.len),EFAULT);
    FAILS(connect(ls,(void *)&at.all,at.len),EINVAL);
    IS(connect(s,(void *)&at.all,at.len),0);
    FAILS(connect(s,(void *)&at.all,at.len),EISCONN);
    FAILS(listen(s,1),EINVAL);
    return 0;
}

/* ---- a unix listener whose queue is full ---- */
static int crowd(Name *at,int *ls) { /* connections until there is no more room: how many */
    int k=0;
    *at=local("/tmp/sockname.q");
    if ((*ls=listener(at,1))<0) return -1;
    for (;;k++) {
        int s=socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK,0);
        if (k>20 || s<0) return -1;
        if (connect(s,(void *)&at->all,at->len)) return errno==EAGAIN ? k : -1;
    }
}
static int q_waits(void) {
    Name at;
    int ls;
    CHECK(crowd(&at,&ls)>=1);
    int64_t t=now_ms();
    pid_t c=fork();
    if (!c) { nap(120); _exit(accept(ls,NULL,NULL)<0); }
    int s=dial(&at);
    CHECK(s>=0);
    TOOK(now_ms()-t,100,2000);
    CHECK(!reap(c));
    return 0;
}
static int q_ends(void) { /* SO_SNDTIMEO, and the end of the listener */
    Name at;
    int ls, s=socket(AF_UNIX,SOCK_STREAM,0);
    struct timeval tv={0,150000};
    CHECK(s>=0 && crowd(&at,&ls)>=1 && !setsockopt(s,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof tv));
    int64_t t=now_ms();
    FAILS(connect(s,(void *)&at.all,at.len),EAGAIN);
    TOOK(now_ms()-t,140,2000);
    pid_t c=fork();
    if (!c) { nap(100); _exit(shutdown(ls,SHUT_RDWR)); }
    t=now_ms();
    s=socket(AF_UNIX,SOCK_STREAM,0);
    FAILS(connect(s,(void *)&at.all,at.len),ECONNREFUSED);
    TOOK(now_ms()-t,80,2000);
    CHECK(!reap(c));
    return 0;
}
static void nothing(int s) { (void)s; }
static int q_signal(void) {
    Name at;
    int ls, s=socket(AF_UNIX,SOCK_STREAM,0);
    struct sigaction sa={.sa_handler=nothing};
    struct itimerval it={{0,0},{0,100000}};
    CHECK(s>=0 && crowd(&at,&ls)>=1 && !sigaction(SIGALRM,&sa,NULL) && !setitimer(ITIMER_REAL,&it,NULL));
    FAILS(connect(s,(void *)&at.all,at.len),EINTR);
    int a=accept(ls,NULL,NULL);
    CHECK(a>=0);
    IS(connect(s,(void *)&at.all,at.len),0); /* it can be done over */
    return 0;
}

/* ---- accept, and the end of a listener ---- */
static Name place(int k) {
    return k==0 ? local("/tmp/sockname.p") : k==1 ? v4("127.0.0.1",0) : v6("fd45::9",0);
}
static int a_wrong(int k) { /* nowhere to put the address: that connection is gone, the next is not */
    Name at=place(k);
    int ls=listener(&at,3), s, t;
    socklen_t l=sizeof at.all, less=-1;
    char b[4];
    CHECK(ls>=0 && (s=dial(&at))>=0);
    FAILS(accept(ls,(void *)8,&l),EFAULT);
    IS(recv(s,b,4,0)<=0,1);
    CHECK((s=dial(&at))>=0);
    FAILS(accept(ls,(void *)b,&less),EINVAL);
    CHECK((t=dial(&at))>=0);
    int a=accept(ls,NULL,(void *)8); /* (nobody asked) */
    CHECK(a>=0 && write(t,"x",1)==1 && read(a,b,4)==1);
    return 0;
}
static int a_flags(int k) {
    Name at=place(k);
    int ls=listener(&at,3);
    CHECK(ls>=0 && dial(&at)>=0 && dial(&at)>=0 && !fcntl(ls,F_SETFL,O_NONBLOCK));
    int a=accept4(ls,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC), b=accept(ls,NULL,NULL);
    CHECK(a>=0 && b>=0);
    IS(fcntl(a,F_GETFD),FD_CLOEXEC);
    IS(fcntl(a,F_GETFL)&O_NONBLOCK,O_NONBLOCK);
    IS(fcntl(b,F_GETFD),0);
    IS(fcntl(b,F_GETFL)&O_NONBLOCK,0);
    FAILS(accept(ls,NULL,NULL),EAGAIN);
    return 0;
}
static int a_most(int k) { /* no descriptor left: the connection waits for one */
    Name at=place(k);
    int ls=listener(&at,3), s=ls<0?-1:dial(&at);
    struct rlimit r, one;
    CHECK(s>=0 && !getrlimit(RLIMIT_NOFILE,&r));
    one=r;
    one.rlim_cur=(rlim_t)s+1;
    CHECK(!setrlimit(RLIMIT_NOFILE,&one));
    FAILS(accept(ls,NULL,NULL),EMFILE);
    CHECK(!setrlimit(RLIMIT_NOFILE,&r) && !fcntl(ls,F_SETFL,O_NONBLOCK));
    int a=accept(ls,NULL,NULL);
    char b[4];
    CHECK(a>=0 && write(s,"x",1)==1 && read(a,b,4)==1);
    return 0;
}
static int a_shut(int k) { /* shutdown() ends the wait in accept(), and those who wait in the queue */
    Name at=place(k);
    int ls=listener(&at,3);
    CHECK(ls>=0);
    pid_t c=fork();
    if (!c) { nap(100); _exit(shutdown(ls,SHUT_RDWR)); }
    int64_t t=now_ms();
    FAILS(accept(ls,NULL,NULL),EINVAL);
    TOOK(now_ms()-t,80,2000);
    CHECK(!reap(c));
    FAILS(accept(ls,NULL,NULL),EINVAL);
    int s=socket(at.all.ss_family,SOCK_STREAM,0);
    FAILS(connect(s,(void *)&at.all,at.len),ECONNREFUSED);
    struct pollfd p={ls,POLLIN,0};
    CHECK(poll(&p,1,0)==1); /* and poll does not wait for it either */
    return 0;
}
static int a_queue(int k) { /* closed with somebody in the queue: they are told */
    Name at=place(k);
    int ls=listener(&at,3), s=ls<0?-1:dial(&at);
    char b[4];
    CHECK(s>=0);
    close(ls);
    int64_t t=now_ms();
    IS(recv(s,b,4,0)<=0,1);
    TOOK(now_ms()-t,0,500);
    return 0;
}

/* ---- FIONREAD and its like ---- */
static int unread(int fd) {
    int n=-1;
    return ioctl(fd,FIONREAD,&n) ? -errno : n;
}
static int i_stream(int k) {
    Name at=place(k);
    int ls=listener(&at,1), s=ls<0?-1:dial(&at), a=s<0?-1:accept(ls,NULL,NULL), n=-1;
    char b[8];
    CHECK(a>=0);
    IS(unread(ls),-EINVAL);
    IS(unread(a),0);
    CHECK(write(s,"12345",5)==5);
    nap(20);
    IS(unread(a),5);
    IS(unread(s),0);
    CHECK(read(a,b,2)==2);
    IS(unread(a),3);
    close(s);
    nap(20);
    IS(unread(a),3);
    FAILS(ioctl(a,FIONREAD,(void *)8),EFAULT);
    if (k==1) {
        CHECK(!ioctl(a,SIOCOUTQ,&n) && n==0 && !ioctl(a,SIOCATMARK,&n) && n==0);
    }
    return 0;
}
static int i_dgram(void) { /* the length of the next datagram */
    for (int k=0;k<3;k++) {
        Name at=place(k), n;
        int r=socket(at.all.ss_family,SOCK_DGRAM,0), s=socket(at.all.ss_family,SOCK_DGRAM,0);
        char b[8];
        CHECK(r>=0 && s>=0 && !bind(r,(void *)&at.all,at.len) && !name_of(r,MINE,&n));
        IS(unread(r),0);
        CHECK(sendto(s,"abc",3,0,(void *)&n.all,n.len)==3 && sendto(s,"abcdefg",7,0,(void *)&n.all,n.len)==7);
        IS(unread(r),3);
        IS(recv(r,b,1,0),1);
        IS(unread(r),7);
        IS(recv(r,b,8,0),7);
        IS(unread(r),0);
    }
    return 0;
}
static int i_other(void) {
    int p[2], f=open("/tmp/sockname.f",O_CREAT|O_TRUNC|O_RDWR,0644), d=open("/tmp",O_RDONLY|O_DIRECTORY);
    CHECK(!pipe(p) && f>=0 && d>=0 && write(p[1],"1234567",7)==7 && write(f,"123456789",9)==9);
    IS(unread(p[0]),7);
    IS(unread(p[1]),7);
    IS(unread(f),0);
    CHECK(lseek(f,4,SEEK_SET)==4);
    IS(unread(f),5);
    CHECK(lseek(f,20,SEEK_SET)==20);
    IS(unread(f),-11);
    IS(unread(d),-ENOTTY);
    IS(unread(open("/dev/null",O_RDONLY)),-ENOTTY);
    IS(unread(250),-EBADF);
    mkdir("/tmp/sockname.w",0755);
    int i=inotify_init1(IN_NONBLOCK);
    CHECK(i>=0 && inotify_add_watch(i,"/tmp/sockname.w",IN_CREATE|IN_DELETE)>=0);
    IS(unread(i),0);
    int g=open("/tmp/sockname.w/file",O_CREAT|O_WRONLY,0644);
    CHECK(g>=0 && !unlink("/tmp/sockname.w/file"));
    char b[400];
    int n=unread(i);
    CHECK(n==2*(int)(sizeof(struct inotify_event)+16));
    IS(read(i,b,sizeof b),n);
    IS(unread(i),0);
    return 0;
}
static int s_kinds(void) { /* shutdown() on what has no connection */
    int t=socket(AF_INET,SOCK_STREAM,0), u=socket(AF_INET,SOCK_DGRAM,0), x=socket(AF_UNIX,SOCK_STREAM,0);
    int i=socket(AF_INET,SOCK_RAW,IPPROTO_ICMP), c=socket(AF_INET,SOCK_RAW|SOCK_CLOEXEC,IPPROTO_ICMP);
    CHECK(t>=0 && u>=0 && x>=0 && i>=0 && c>=0);
    FAILS(shutdown(t,SHUT_RD),ENOTCONN);
    FAILS(shutdown(t,3),EINVAL);
    FAILS(shutdown(u,SHUT_WR),ENOTCONN);
    FAILS(shutdown(i,SHUT_WR),ENOTCONN);
    IS(shutdown(x,SHUT_RDWR),0); /* (a unix socket takes it) */
    IS(fcntl(i,F_GETFD),0);
    IS(fcntl(c,F_GETFD),FD_CLOEXEC);
    return 0;
}

static int total, bad;
static const struct { const char *name; int (*fn)(void); int (*on)(int); } cases[] = {
#define ONE(f) {#f,f,NULL}
#define EACH(f) {#f,NULL,f} /* unix, TCP, and TCP under a native IPv6 address */
    ONE(n_four), ONE(n_six), ONE(n_mapped), ONE(n_udp), ONE(n_unix), ONE(n_length), ONE(n_auto), ONE(n_netlink),
    ONE(n_cut), ONE(n_wrong),
    ONE(b_tcp), ONE(b_udp), ONE(b_six), ONE(b_native), ONE(b_unix), ONE(b_low), ONE(b_late),
    ONE(c_args), ONE(c_any), ONE(c_undo), ONE(c_from), ONE(c_native), ONE(c_unix),
    ONE(q_waits), ONE(q_ends), ONE(q_signal),
    EACH(a_wrong), EACH(a_flags), EACH(a_most), EACH(a_shut), EACH(a_queue),
    EACH(i_stream), ONE(i_dgram), ONE(i_other), ONE(s_kinds),
};
static void run(unsigned k,int arg) {
    static const char *const how[]={" unix"," tcp"," tcp6"};
    pid_t c=fork();
    if (!c) { alarm(20); _exit(cases[k].fn ? cases[k].fn() : cases[k].on(arg)); }
    int st=-1;
    int ok=c>0 && waitpid(c,&st,0)==c && WIFEXITED(st) && !WEXITSTATUS(st);
    printf("  %s%s %s status=%x\n",cases[k].name,cases[k].fn?"":how[arg],ok?"ok":"WRONG",st);
    total++; bad+=!ok;
}
int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    static const char *const mine[]={"fd45::1:2","fd45::7","fd45::9","64:ff9b::1.2.3.4"};
    for (int i=0;i<4;i++) if (!lo_has(AF_INET6,mine[i],128)) { printf("SOCKNAME FAIL no address %s\n",mine[i]); return 1; }
    for (unsigned k=0;k<sizeof cases/sizeof *cases;k++)
        for (int arg=0;arg<(cases[k].fn?1:3);arg++) run(k,arg);
    printf("SOCKNAME %s cases=%d failures=%d\n",bad?"FAIL":"PASS",total,bad);
    return !!bad;
}
