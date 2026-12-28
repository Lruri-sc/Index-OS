/* Integer socket queries. Reuse the socket families from socktimeo,
 * including the native IPv6 test address. Each case owns its descriptors. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(t) do { if (!(t)) { \
    printf("    WRONG line=%d errno=%d\n",__LINE__,errno); return 1; } } while (0)
static const int options[]={SO_TYPE,SO_ACCEPTCONN,SO_DOMAIN,SO_PROTOCOL,SO_ERROR};
static const char *names[]={"type","listen","domain","protocol","error"};
static const int udp[]={SOCK_DGRAM,0,AF_INET,IPPROTO_UDP,0};

static int query(int fd,int opt,void *value,socklen_t *len) {
    return syscall(SYS_getsockopt,fd,SOL_SOCKET,opt,value,len);
}
static int describe(int fd,int type,int listening,int domain,int proto) {
    int actual[5],failed=0;
    const int want[]={type,listening,domain,proto,0};
    for (int i=0;i<5;i++) {
        socklen_t n=sizeof(int);
        actual[i]=-1;
        int rc=query(fd,options[i],&actual[i],&n);
        if (rc || n!=sizeof(int) || actual[i]!=want[i]) {
            printf("    %s rc=%d len=%u got=%d want=%d\n",names[i],rc,n,actual[i],want[i]);
            failed=1;
        }
    }
    return failed;
}
enum family { TCP4, UDP4, TCP6, UDP6, LOCAL, LOCAL_DGRAM, PAIR, PING, RAW,
              PING6, RAW6, ROUTE, ROUTE_DGRAM, USERSOCK };
static int fresh(int which) {
    static const struct { int domain,type,proto,expected; } cases[]={
        {AF_INET,SOCK_STREAM,0,IPPROTO_TCP}, {AF_INET,SOCK_DGRAM,IPPROTO_UDP,IPPROTO_UDP},
        {AF_INET6,SOCK_STREAM,IPPROTO_TCP,IPPROTO_TCP}, {AF_INET6,SOCK_DGRAM,0,IPPROTO_UDP},
        {AF_UNIX,SOCK_STREAM,0,0}, {AF_UNIX,SOCK_DGRAM,0,0}, {AF_UNIX,SOCK_STREAM,0,0},
        {AF_INET,SOCK_DGRAM,IPPROTO_ICMP,IPPROTO_ICMP}, {AF_INET,SOCK_RAW,IPPROTO_ICMP,IPPROTO_ICMP},
        {AF_INET6,SOCK_DGRAM,IPPROTO_ICMPV6,IPPROTO_ICMPV6}, {AF_INET6,SOCK_RAW,IPPROTO_ICMPV6,IPPROTO_ICMPV6},
        {AF_NETLINK,SOCK_RAW,0,0}, {AF_NETLINK,SOCK_DGRAM,0,0}, {AF_NETLINK,SOCK_RAW,2,2}
    };
    int domain=cases[which].domain, type=cases[which].type, fd;
    if (which==PAIR) {
        int pair[2];
        CHECK(!socketpair(domain,type,0,pair));
        fd=pair[0];
    } else fd=socket(domain,type|SOCK_CLOEXEC|SOCK_NONBLOCK,cases[which].proto);
    CHECK(fd>=0);
    int copy=dup(fd);
    CHECK(copy>=0 && !close(fd));
    if (domain==AF_NETLINK) {
        int other=socket(domain,type==SOCK_RAW?SOCK_DGRAM:SOCK_RAW,0);
        CHECK(other>=0);
    }
    return describe(copy,type,0,domain,cases[which].expected);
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

enum server { INET4, UNIX_STREAM, MAPPED6, NATIVE6 };
static int listener(int which) {
    struct sockaddr_in a4={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    struct sockaddr_in6 a6={.sin6_family=AF_INET6};
    struct sockaddr_un un={.sun_family=AF_UNIX,.sun_path="/tmp/sockinfo"};
    int family;
    struct sockaddr *addr;
    socklen_t n;
    if (which==INET4) {
        family=AF_INET; addr=(void *)&a4; n=sizeof a4;
    } else if (which==UNIX_STREAM) {
        family=AF_UNIX; addr=(void *)&un; n=sizeof un;
    } else {
        family=AF_INET6; addr=(void *)&a6; n=sizeof a6;
        a6.sin6_port=htons(which==NATIVE6?18080:18090);
        CHECK(which!=NATIVE6 || lo_has(AF_INET6,"fec0::100:0:0:1",128));
        CHECK(inet_pton(AF_INET6,which==NATIVE6?"fec0::100:0:0:1":"::1",&a6.sin6_addr)==1);
    }
    int s=socket(family,SOCK_STREAM,0), c=socket(family,SOCK_STREAM,0);
    CHECK(s>=0 && c>=0 && !bind(s,addr,n));
    if (which==INET4) CHECK(!getsockname(s,addr,&n));
    int alias=dup(s), v=-1;
    socklen_t len=sizeof v;
    CHECK(alias>=0 && !query(alias,SO_ACCEPTCONN,&v,&len) && !v);
    CHECK(!listen(s,4) && !close(s));
    int proto=family==AF_UNIX?0:IPPROTO_TCP;
    int failed=describe(alias,SOCK_STREAM,1,family,proto);
    CHECK(!connect(c,addr,n));
    int child=accept4(alias,NULL,NULL,SOCK_CLOEXEC|SOCK_NONBLOCK);
    CHECK(child>=0);
    failed|=describe(c,SOCK_STREAM,0,family,proto);
    failed|=describe(child,SOCK_STREAM,0,family,proto);
    failed|=describe(alias,SOCK_STREAM,1,family,proto);
    return failed;
}

enum test { BAD_FD, PIPE, ZERO, ONE, LONG_BUF, NEG_LEN, NO_LEN, NO_VALUE, EDGE, CROSS,
            RO_LEN, RO_VALUE, ALIAS, READ_ONLY, SET_SHORT, SET_BAD };
static int check_one(int which,int i) {
    int opt=options[i], s=socket(AF_INET,SOCK_DGRAM,0), p[2], value=-1;
    CHECK(s>=0);
    socklen_t n=sizeof value;
    unsigned char bytes[8];
    memset(bytes,0xa5,sizeof bytes);
    size_t pg=sysconf(_SC_PAGESIZE);
    unsigned char *m=mmap(NULL,2*pg,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(m!=MAP_FAILED && !mprotect(m+pg,pg,PROT_NONE));
    socklen_t *ro=(void *)m;
    *ro=sizeof value;
    errno=0;
    switch (which) {
    case BAD_FD:
        CHECK(!close(s));
        CHECK(query(s,opt,&value,&n)==-1 && errno==EBADF && value==-1 && n==4);
        CHECK(query(s,opt,NULL,NULL)==-1 && errno==EBADF);
        CHECK(setsockopt(s,SOL_SOCKET,opt,&value,n)==-1 && errno==EBADF);
        break;
    case PIPE:
        CHECK(!pipe(p));
        CHECK(query(p[0],opt,&value,&n)==-1 && errno==ENOTSOCK && value==-1 && n==4);
        CHECK(query(p[1],opt,NULL,NULL)==-1 && errno==ENOTSOCK);
        CHECK(setsockopt(p[1],SOL_SOCKET,opt,&value,n)==-1 && errno==ENOTSOCK);
        break;
    case ZERO:
        n=0;
        CHECK(!query(s,opt,&value,&n) && !n && value==-1);
        CHECK(!query(s,opt,NULL,&n) && !n);
        break;
    case ONE:
        n=1;
        CHECK(!query(s,opt,bytes,&n));
        printf("    len=%u data=%02x %02x %02x %02x\n",n,bytes[0],bytes[1],bytes[2],bytes[3]);
        CHECK(n==1 && bytes[0]==udp[i] && bytes[1]==0xa5 && bytes[2]==0xa5 && bytes[3]==0xa5);
        break;
    case LONG_BUF:
        n=sizeof bytes;
        CHECK(!query(s,opt,bytes,&n) && n==4 && !memcmp(bytes,&udp[i],4) && bytes[4]==0xa5);
        break;
    case NEG_LEN:
        n=(socklen_t)-1;
        CHECK(query(s,opt,&value,&n)==-1 && errno==EINVAL && value==-1 && n==(socklen_t)-1);
        break;
    case NO_LEN: CHECK(query(s,opt,&value,NULL)==-1 && errno==EFAULT && value==-1); break;
    case NO_VALUE: CHECK(query(s,opt,NULL,&n)==-1 && errno==EFAULT && n==4); break;
    case EDGE:
        n=1; m[pg-1]=0xa5;
        CHECK(!query(s,opt,m+pg-1,&n) && n==1 && m[pg-1]==udp[i]);
        break;
    case CROSS: CHECK(query(s,opt,m+pg-1,&n)==-1 && errno==EFAULT && n==4); break;
    case RO_LEN:
        CHECK(!mprotect(m,pg,PROT_READ));
        CHECK(query(s,opt,&value,ro)==-1 && errno==EFAULT && value==udp[i] && *ro==4);
        break;
    case RO_VALUE:
        CHECK(!mprotect(m,pg,PROT_READ));
        CHECK(query(s,opt,m,&n)==-1 && errno==EFAULT && *ro==4 && n==4);
        break;
    case ALIAS: CHECK(!query(s,opt,&n,&n) && n==4); break;
    case READ_ONLY: CHECK(setsockopt(s,SOL_SOCKET,opt,&value,n)==-1 && errno==ENOPROTOOPT); break;
    case SET_SHORT: CHECK(setsockopt(s,SOL_SOCKET,opt,&value,1)==-1 && errno==EINVAL); break;
    case SET_BAD: CHECK(setsockopt(s,SOL_SOCKET,opt,NULL,n)==-1 && errno==EFAULT); break;
    }
    return 0;
}

static int total, bad;
static void run(const char *name,int which,int i) {
    pid_t pid=fork();
    if (!pid) {
        alarm(60);
        _exit(i==-2 ? fresh(which) : i==-1 ? listener(which) : check_one(which,i));
    }
    int st=-1;
    int ok=pid>0 && waitpid(pid,&st,0)==pid && WIFEXITED(st) && !WEXITSTATUS(st);
    printf("  %s %s %s status=%x\n",i==-2?"new":i==-1?"listen":names[i],name,ok?"ok":"WRONG",st);
    total++; bad+=!ok;
}
#define NEW(t) run(#t,t,-2)
#define SERVER(t) run(#t,t,-1)
#define TEST(t) run(#t,t,i)
int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    NEW(TCP4); NEW(UDP4); NEW(TCP6); NEW(UDP6); NEW(LOCAL); NEW(LOCAL_DGRAM); NEW(PAIR);
    NEW(PING); NEW(RAW); NEW(PING6); NEW(RAW6); NEW(ROUTE); NEW(ROUTE_DGRAM); NEW(USERSOCK);
    SERVER(INET4); SERVER(UNIX_STREAM); SERVER(MAPPED6); SERVER(NATIVE6);
    for (int i=0;i<5;i++) {
        TEST(BAD_FD); TEST(PIPE); TEST(ZERO); TEST(ONE); TEST(LONG_BUF); TEST(NEG_LEN);
        TEST(NO_LEN); TEST(NO_VALUE); TEST(EDGE); TEST(CROSS); TEST(RO_LEN); TEST(RO_VALUE);
        TEST(ALIAS); TEST(READ_ONLY); TEST(SET_SHORT); TEST(SET_BAD);
    }
    printf("SOCKINFO %s cases=%d failures=%d\n",bad?"FAIL":"PASS",total,bad);
    return !!bad;
}
