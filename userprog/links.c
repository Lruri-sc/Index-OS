/* Links, their addresses, the ways and the neighbours: what ip, ifconfig, route, arp and the tools of
 * containers ask for, by netlink (NETLINK_ROUTE), by ioctl, by libc and in /proc/net. Every case is in
 * networks of its own. The answers are those of Linux 6.12 with net.ipv4.conf.all.promote_secondaries
 * = 1, as distributions set it.
 *   links [part of a name]                                         Marker: LINKS PASS */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/if_link.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/veth.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <net/route.h>
#include <netinet/in.h>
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
#include <time.h>
#include <unistd.h>

#define CHECK(t) do { errno=0; if (!(t)) { printf("    WRONG line=%d %s (errno %d)\n",__LINE__,#t,errno); bad=1; } } while (0)
#define IS(got,want) do { errno=0; long g_=(long)(got), e_=errno, w_=(long)(want); if (g_!=w_) { \
    printf("    WRONG line=%d %s: %ld, not %ld (errno %ld)\n",__LINE__,#got,g_,w_,e_); bad=1; } } while (0)
#define FAILS(call,e) do { errno=0; long r_=(long)(call), n_=errno; if (r_!=-1 || n_!=(e)) { \
    printf("    WRONG line=%d %s: %ld errno %ld, not %d\n",__LINE__,#call,r_,n_,(e)); bad=1; } } while (0)
#define SAYS(got,want) do { const char *g_=(got); if (strcmp(g_,want)) { \
    printf("    WRONG line=%d %s: \"%s\", not \"%s\"\n",__LINE__,#got,g_,want); bad=1; } } while (0)
static int bad;

static long now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec*1000L+t.tv_nsec/1000000; }
static void nap(int ms) { struct timespec t={ms/1000,ms%1000*1000000L}; while (nanosleep(&t,&t) && errno==EINTR) {} }
static int ended(pid_t p) { int st=-1; waitpid(p,&st,0); return st; }

/* ---- sockets ---------------------------------------------------------------------------------- */
typedef struct { union { struct sockaddr a; struct sockaddr_in v4; struct sockaddr_in6 v6; }; socklen_t n; } Name;
static Name at(const char *ip,int port) {
    Name n={0};
    if (strchr(ip,':')) { n.v6.sin6_family=AF_INET6; n.v6.sin6_port=htons(port); inet_pton(AF_INET6,ip,&n.v6.sin6_addr); n.n=sizeof n.v6; }
    else { n.v4.sin_family=AF_INET; n.v4.sin_port=htons(port); inet_pton(AF_INET,ip,&n.v4.sin_addr); n.n=sizeof n.v4; }
    return n;
}
static int sk(int type,const char *for_ip) { return socket(strchr(for_ip,':')?AF_INET6:AF_INET,type,0); }
static int binds(int s,const char *ip,int port) { Name n=at(ip,port); return bind(s,&n.a,n.n); }
static int calls(int s,const char *ip,int port) { Name n=at(ip,port); return connect(s,&n.a,n.n); }
static int call(const char *ip,int port) { int s=sk(SOCK_STREAM,ip), r=calls(s,ip,port), e=errno; close(s); errno=e; return r; }
static const char *from(int s) { static char b[64]; Name n={0}; n.n=sizeof n.v6; if (getsockname(s,&n.a,&n.n) || !inet_ntop(n.a.sa_family,n.a.sa_family==AF_INET6?(void *)&n.v6.sin6_addr:(void *)&n.v4.sin_addr,b,64)) strcpy(b,"(none)"); return b; }
static int polled(int s,int what,int ms) { struct pollfd p={s,(short)what,0}; return poll(&p,1,ms)<0?-errno:p.revents; }

/* ---- netlink ----------------------------------------------------------------------------------- */
struct Msg { struct nlmsghdr n; char b[1000]; };
static void begin(struct Msg *m,int type,int flags,const void *head,size_t n) {
    memset(m,0,sizeof *m);
    m->n=(struct nlmsghdr){.nlmsg_len=NLMSG_LENGTH(n),.nlmsg_type=type,.nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK|flags,.nlmsg_seq=77};
    if (n) memcpy(NLMSG_DATA(&m->n),head,n);
}
static struct rtattr *attr(struct Msg *m,int type,const void *d,size_t n) {
    struct rtattr *a=(void *)((char *)m+NLMSG_ALIGN(m->n.nlmsg_len));
    a->rta_type=type; a->rta_len=RTA_LENGTH(n);
    if (n && d) memcpy(RTA_DATA(a),d,n);
    m->n.nlmsg_len=NLMSG_ALIGN(m->n.nlmsg_len)+RTA_ALIGN(a->rta_len);
    return a;
}
static void ends(struct Msg *m,struct rtattr *a) { a->rta_len=(char *)m+NLMSG_ALIGN(m->n.nlmsg_len)-(char *)a; }

typedef struct { struct nlmsghdr *n; union { void *head; struct ifinfomsg *link; struct ifaddrmsg *addr; struct rtmsg *route; struct ndmsg *near; }; struct rtattr *a[64]; } Got;
static Got got[80];
static _Alignas(8) char heard[1<<16];
static int keep(struct nlmsghdr *h,int k) {
    static const size_t heads[]={sizeof(struct ifinfomsg),sizeof(struct ifaddrmsg)};
    int t=(h->nlmsg_type-RTM_BASE)/4;
    size_t head=t<2?heads[t]:sizeof(struct rtmsg);
    if (k>=80) return k;
    memset(&got[k],0,sizeof got[k]);
    got[k].n=h; got[k].head=NLMSG_DATA(h);
    int left=h->nlmsg_len-NLMSG_LENGTH(head);
    for (struct rtattr *a=(void *)((char *)got[k].head+NLMSG_ALIGN(head)); RTA_OK(a,left); a=RTA_NEXT(a,left)) if ((a->rta_type&0x3fff)<64) got[k].a[a->rta_type&0x3fff]=a;
    return k+1;
}
static int ask(struct Msg *m) { /* -errno, or how many messages have come: got[] */
    int s=socket(AF_NETLINK,SOCK_RAW,NETLINK_ROUTE), k=0, r=1;
    struct timeval t={5,0};
    long all=0, n;
    setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t);
    if (send(s,m,m->n.nlmsg_len,0)!=(long)m->n.nlmsg_len) r=-errno;
    while (r==1) {
        n=recv(s,heard+all,sizeof heard-all,0);
        if (n<=0) { r=n<0?-errno:-1000; break; }
        struct nlmsghdr *h=(void *)(heard+all);
        all+=NLMSG_ALIGN(n);
        for (; r==1 && NLMSG_OK(h,n); h=NLMSG_NEXT(h,n)) {
            if (h->nlmsg_type==NLMSG_DONE) r=0;
            else if (h->nlmsg_type==NLMSG_ERROR) r=((struct nlmsgerr *)NLMSG_DATA(h))->error;
            else k=keep(h,k);
        }
    }
    close(s);
    return r<0?r:k;
}
static int all(int type) { /* of a kind */
    static const size_t heads[]={sizeof(struct ifinfomsg),sizeof(struct ifaddrmsg)};
    struct Msg m; char none[16]={0}; int t=(type-RTM_BASE)/4;
    begin(&m,type,NLM_F_DUMP,none,t<2?heads[t]:sizeof(struct rtmsg));
    return ask(&m);
}
static long num(const Got *g,int type) { unsigned v; if (!g->a[type]) return -1; memcpy(&v,RTA_DATA(g->a[type]),4); return v; }
static int byte(const Got *g,int type) { return g->a[type]?*(unsigned char *)RTA_DATA(g->a[type]):-1; }
static const char *text(const Got *g,int type) { return g->a[type]?RTA_DATA(g->a[type]):"-"; }
static const char *addr(const Got *g,int type) { static char b[4][64]; static int k; struct rtattr *a=g->a[type]; k=(k+1)%4; if (!a || !inet_ntop(RTA_PAYLOAD(a)==16?AF_INET6:AF_INET,RTA_DATA(a),b[k],64)) strcpy(b[k],"-"); return b[k]; }

/* links */
static int link_of(const char *name) { struct ifreq q={0}; strcpy(q.ifr_name,name); int s=socket(AF_INET,SOCK_DGRAM,0), r=ioctl(s,SIOCGIFINDEX,&q)?-errno:q.ifr_ifindex; close(s); return r; }
static void its_name(struct Msg *m,int type,const char *name) { attr(m,type,name,strlen(name)+1); }
static Got *the(const char *name) { /* the link of that name, as netlink tells it */
    static struct ifinfomsg nothing; static Got none;
    struct Msg m; struct ifinfomsg i={0};
    begin(&m,RTM_GETLINK,0,&i,sizeof i); its_name(&m,IFLA_IFNAME,name);
    int r=ask(&m);
    if (r==1) return &got[0];
    printf("    WRONG no link %s: %d\n",name,r); bad=1;
    none.link=&nothing;
    return &none;
}
static int flags(const char *name) { return the(name)->link->ifi_flags; }
static int becomes(const char *name,int want) { /* (Linux works some of the flags out a little later) */
    int f=0;
    for (long end=now()+3000; (f=flags(name))!=want && now()<end; nap(10)) {}
    return f;
}
static int make(const char *a,const char *b,const char *kind,int how,int pid) { /* ip link add A type KIND peer name B netns PID */
    struct Msg m; struct ifinfomsg i={0};
    begin(&m,RTM_NEWLINK,how,&i,sizeof i);
    if (a) its_name(&m,IFLA_IFNAME,a);
    struct rtattr *info=attr(&m,IFLA_LINKINFO,0,0);
    attr(&m,IFLA_INFO_KIND,kind,strlen(kind));
    if (b || pid) {
        struct rtattr *data=attr(&m,IFLA_INFO_DATA,0,0), *peer=attr(&m,VETH_INFO_PEER,&i,sizeof i);
        if (b) its_name(&m,IFLA_IFNAME,b);
        if (pid) attr(&m,IFLA_NET_NS_PID,&pid,4);
        ends(&m,peer); ends(&m,data);
    }
    ends(&m,info);
    return ask(&m);
}
#define NEW (NLM_F_CREATE|NLM_F_EXCL)
static int make_pair(const char *a,const char *b) { return make(a,b,"veth",NEW,0); }
static int del(const char *name) { struct Msg m; struct ifinfomsg i={0}; begin(&m,RTM_DELLINK,0,&i,sizeof i); its_name(&m,IFLA_IFNAME,name); return ask(&m); }
static int change(const char *link,int up,int type,const void *v,size_t n) { /* up: 1, 0, -1: as it is */
    struct Msg m; struct ifinfomsg i={.ifi_index=link_of(link),.ifi_flags=up==1,.ifi_change=up>=0};
    begin(&m,RTM_NEWLINK,0,&i,sizeof i);
    if (v) attr(&m,type,v,n);
    return ask(&m);
}
static int turn(const char *link,int up) { return change(link,up,0,0,0); }
static int called(const char *link,const char *name) { return change(link,-1,IFLA_IFNAME,name,strlen(name)+1); }
static int move(const char *link,int pid,int fd,const char *as) { /* ip link set LINK netns PID [name AS] */
    struct Msg m; struct ifinfomsg i={.ifi_index=link_of(link)};
    begin(&m,RTM_NEWLINK,0,&i,sizeof i);
    if (pid) attr(&m,IFLA_NET_NS_PID,&pid,4); else attr(&m,IFLA_NET_NS_FD,&fd,4);
    if (as) its_name(&m,IFLA_IFNAME,as);
    return ask(&m);
}
/* addresses */
static int address(int type,const char *link,const char *ip,int bits) {
    int six=!!strchr(ip,':'), n=six?16:4;
    struct Msg m; char v[16]; struct ifaddrmsg a={.ifa_family=six?AF_INET6:AF_INET,.ifa_prefixlen=bits,.ifa_flags=six?IFA_F_NODAD:0,.ifa_index=link_of(link)};
    inet_pton(a.ifa_family,ip,v);
    begin(&m,type,type==RTM_NEWADDR?NEW:0,&a,sizeof a);
    attr(&m,IFA_LOCAL,v,n);
    if (six || type==RTM_DELADDR) attr(&m,IFA_ADDRESS,v,n);
    return ask(&m);
}
static int has(const char *link,const char *ip,int bits) { return address(RTM_NEWADDR,link,ip,bits); }
static int gone(const char *link,const char *ip,int bits) { return address(RTM_DELADDR,link,ip,bits); }
static Got *its(const char *ip,int bits) { /* null: nobody has it */
    int n=all(RTM_GETADDR);
    for (int i=0;i<n;i++) if (!strcmp(addr(&got[i],IFA_ADDRESS),ip) && got[i].addr->ifa_prefixlen==bits) return &got[i];
    return 0;
}
static int marks(const char *ip,int bits) { Got *g=its(ip,bits); return g?g->addr->ifa_flags:-1; }
/* routes */
static int route(int type,int how,const char *to,int bits,const char *via,const char *link,int metric,int kind) {
    struct Msg m; struct in_addr v; int index=link?link_of(link):0;
    struct rtmsg r={.rtm_family=AF_INET,.rtm_dst_len=bits,.rtm_table=RT_TABLE_MAIN,.rtm_protocol=RTPROT_BOOT,.rtm_scope=via||kind!=RTN_UNICAST?RT_SCOPE_UNIVERSE:RT_SCOPE_LINK,.rtm_type=kind};
    if (type==RTM_DELROUTE) { r.rtm_scope=RT_SCOPE_NOWHERE; r.rtm_protocol=0; }
    begin(&m,type,how,&r,sizeof r);
    if (bits) { inet_pton(AF_INET,to,&v); attr(&m,RTA_DST,&v,4); }
    if (via) { inet_pton(AF_INET,via,&v); attr(&m,RTA_GATEWAY,&v,4); }
    if (link) attr(&m,RTA_OIF,&index,4);
    if (metric) attr(&m,RTA_PRIORITY,&metric,4);
    return ask(&m);
}
static int adds(const char *to,int bits,const char *via,const char *link,int metric,int kind) { return route(RTM_NEWROUTE,NEW,to,bits,via,link,metric,kind); }
static int takes(const char *to,int bits,const char *via,const char *link,int metric) { return route(RTM_DELROUTE,0,to,bits,via,link,metric,0); }
static const char *ways(const char *to) { /* all that the main table has (for IPv4, or for that net): "10.1.2.0/24 from 10.1.2.3 by ra; " */
    static char b[2000]; char name[IF_NAMESIZE]; size_t at=0;
    int n=all(RTM_GETROUTE);
    b[0]=0;
    for (int i=0;i<n;i++) {
        Got *g=&got[i];
        if (g->route->rtm_family!=AF_INET || g->route->rtm_table!=RT_TABLE_MAIN || (to && strcmp(addr(g,RTA_DST),to))) continue;
        at+=snprintf(b+at,sizeof b-at,"%s/%d",g->a[RTA_DST]?addr(g,RTA_DST):"0.0.0.0",g->route->rtm_dst_len);
        if (g->a[RTA_GATEWAY]) at+=snprintf(b+at,sizeof b-at," via %s",addr(g,RTA_GATEWAY));
        if (g->a[RTA_PREFSRC]) at+=snprintf(b+at,sizeof b-at," from %s",addr(g,RTA_PREFSRC));
        if (g->a[RTA_OIF]) at+=snprintf(b+at,sizeof b-at," by %s",if_indextoname(num(g,RTA_OIF),name)?name:"?");
        if (g->a[RTA_PRIORITY]) at+=snprintf(b+at,sizeof b-at," %ld",num(g,RTA_PRIORITY));
        at+=snprintf(b+at,sizeof b-at,"; ");
    }
    return b;
}
static const char *goes(const char *ip) { /* ip route get IP */
    static char b[200]; char name[IF_NAMESIZE]; struct Msg m; struct in_addr v; struct rtmsg r={.rtm_family=AF_INET,.rtm_dst_len=32};
    inet_pton(AF_INET,ip,&v);
    begin(&m,RTM_GETROUTE,0,&r,sizeof r); attr(&m,RTA_DST,&v,4);
    int n=ask(&m);
    if (n!=1) { snprintf(b,sizeof b,"errno %d",-n); return b; }
    snprintf(b,sizeof b,"%s%s%sfrom %s by %s",got[0].a[RTA_GATEWAY]?"via ":"",got[0].a[RTA_GATEWAY]?addr(got,RTA_GATEWAY):"",got[0].a[RTA_GATEWAY]?" ":"",addr(got,RTA_PREFSRC),if_indextoname(num(got,RTA_OIF),name)?name:"?");
    return b;
}
/* the old way: struct ifreq */
static struct ifreq q; /* of the last call */
static int ctl(int what,const char *name) { strcpy(q.ifr_name,name); int s=socket(AF_INET,SOCK_DGRAM,0), r=ioctl(s,what,&q)?-errno:0; close(s); return r; }
static int put(int what,const char *name,const char *ip) { struct sockaddr_in a={.sin_family=AF_INET}; memset(&q,0,sizeof q); inet_pton(AF_INET,ip,&a.sin_addr); memcpy(&q.ifr_addr,&a,sizeof a); return ctl(what,name); }
static const char *look(int what,const char *name) { static char b[2][32]; static int k; k=!k; memset(&q,0,sizeof q); int r=ctl(what,name); if (r) sprintf(b[k],"errno %d",-r); else inet_ntop(AF_INET,&((struct sockaddr_in *)(void *)&q.ifr_addr)->sin_addr,b[k],32); return b[k]; }

/* ---- the cases ----------------------------------------------------------------------------------- */
#define UP 0x10040 /* there is somebody at the other end: IFF_LOWER_UP, IFF_RUNNING */
static void fresh(void) { /* a new network has a loopback that is off, and nothing else */
    CHECK(!unshare(CLONE_NEWNET));
    IS(all(RTM_GETLINK),1);
    SAYS(text(got,IFLA_IFNAME),"lo"); IS(got->link->ifi_index,1); IS(got->link->ifi_flags,IFF_LOOPBACK); IS(got->link->ifi_type,ARPHRD_LOOPBACK); IS(num(got,IFLA_MTU),65536);
    IS(all(RTM_GETADDR),0); SAYS(ways(0),""); IS(all(RTM_GETNEIGH),0);
    SAYS(look(SIOCGIFADDR,"lo"),"errno 99"); IS(ctl(SIOCGIFFLAGS,"lo"),0); IS(q.ifr_flags,IFF_LOOPBACK);
    FAILS(call("127.0.0.1",80),ENETUNREACH); FAILS(call("::1",80),ENETUNREACH);
    IS(turn("lo",1),0); IS(becomes("lo",IFF_LOOPBACK|IFF_UP|UP),IFF_LOOPBACK|IFF_UP|UP);
    IS(all(RTM_GETADDR),2);
    Got *g=its("127.0.0.1",8); CHECK(g); if (g) { IS(g->addr->ifa_scope,RT_SCOPE_HOST); SAYS(text(g,IFA_LABEL),"lo"); IS(g->addr->ifa_index,1); }
    g=its("::1",128); CHECK(g); if (g) IS(g->addr->ifa_scope,RT_SCOPE_HOST);
    SAYS(look(SIOCGIFADDR,"lo"),"127.0.0.1"); SAYS(look(SIOCGIFNETMASK,"lo"),"255.0.0.0");
    FAILS(call("127.0.0.1",80),ECONNREFUSED); FAILS(call("127.9.9.9",80),ECONNREFUSED); FAILS(call("::1",80),ECONNREFUSED);
    FAILS(call("10.1.2.3",80),ENETUNREACH); SAYS(ways(0),"");
    IS(turn("lo",0),0); FAILS(call("127.0.0.1",80),ENETUNREACH);
    IS(del("lo"),-EOPNOTSUPP);
}
static void twins(void) { /* a pair: names, numbers, what the flags say; what is refused */
    unsigned char mac[6]={0};
    CHECK(!unshare(CLONE_NEWNET));
    IS(make_pair("ra","rb"),0);
    int a=link_of("ra"), b=link_of("rb");
    CHECK(b>1 && a>b);                                   /* the peer is made first */
    Got *g=the("ra");
    IS(num(g,IFLA_LINK),b); IS(g->link->ifi_flags,IFF_BROADCAST|IFF_MULTICAST); IS(g->link->ifi_type,ARPHRD_ETHER); IS(num(g,IFLA_MTU),1500); IS(byte(g,IFLA_OPERSTATE),2); IS(byte(g,IFLA_CARRIER),0);
    if (g->a[IFLA_LINKINFO]) SAYS((char *)RTA_DATA((struct rtattr *)RTA_DATA(g->a[IFLA_LINKINFO])),"veth"); else CHECK(!"IFLA_LINKINFO");
    if (g->a[IFLA_ADDRESS]) memcpy(mac,RTA_DATA(g->a[IFLA_ADDRESS]),6);
    IS(mac[0]&3,2);
    g=the("rb"); IS(num(g,IFLA_LINK),a); CHECK(g->a[IFLA_ADDRESS] && memcmp(mac,RTA_DATA(g->a[IFLA_ADDRESS]),6));
    IS(turn("ra",1),0); IS(becomes("ra",0x1003),0x1003); IS(flags("rb"),0x1002); IS(byte(the("ra"),IFLA_OPERSTATE),3); IS(byte(the("ra"),IFLA_CARRIER),0);
    IS(turn("rb",1),0); IS(becomes("ra",0x1003|UP),0x1003|UP); IS(becomes("rb",0x1003|UP),0x1003|UP); IS(byte(the("ra"),IFLA_OPERSTATE),6); IS(byte(the("ra"),IFLA_CARRIER),1);
    IS(turn("ra",0),0); IS(becomes("rb",0x1003),0x1003); IS(flags("ra"),0x1002);
    IS(make_pair("ra","rc"),-EEXIST); IS(make_pair("rc","rb"),-EEXIST); IS(make_pair("rc","rc"),-EEXIST);
    IS(make("rc","rd","nosuchkind",NEW,0),-EOPNOTSUPP); IS(make("rc","rd","veth",0,0),-ENODEV); IS(make("rc","rd","veth",NEW,99999999),-ESRCH);
    static const char *const names[]={"","a/b","a b","a:b",".",".."};
    for (int i=0;i<6;i++) { IS(make_pair(names[i],"rd"),-EINVAL); IS(make_pair("rd",names[i]),-EINVAL); }
    IS(make_pair("sixteen-letters-","rd"),-ERANGE); IS(make_pair("rd","sixteen-letters-"),-ERANGE);
    IS(link_of("rc"),-ENODEV); IS(link_of("rd"),-ENODEV); IS(all(RTM_GETLINK),3);
    IS(del("nosuch"),-ENODEV); IS(del("rb"),0); IS(all(RTM_GETLINK),1); IS(link_of("ra"),-ENODEV);
    IS(make(0,0,"veth",NEW,0),0); IS(make(0,0,"veth",NEW,0),0); IS(all(RTM_GETLINK),5);
    CHECK(link_of("veth0")>0 && link_of("veth0")<link_of("veth1") && link_of("veth2")<link_of("veth3")); IS(num(the("veth3"),IFLA_LINK),link_of("veth2"));
    IS(del("veth0"),0); IS(make(0,"fifteen-letters","veth",NEW,0),0); IS(num(the("veth0"),IFLA_LINK),link_of("fifteen-letters"));
}
static void addresses(void) { /* one after the other in the same net: the first is what others see, until it goes */
    CHECK(!unshare(CLONE_NEWNET)); IS(make_pair("ra","rb"),0);
    IS(has("ra","10.1.2.3",24),0); IS(has("ra","10.1.2.3",24),-EEXIST);
    Got *g=its("10.1.2.3",24); CHECK(g); if (g) { SAYS(text(g,IFA_LABEL),"ra"); IS(g->addr->ifa_index,link_of("ra")); }
    g=its("10.1.2.3",24); if (g) { IS(g->addr->ifa_flags,IFA_F_PERMANENT); IS(g->addr->ifa_scope,0); SAYS(addr(g,IFA_LOCAL),"10.1.2.3"); CHECK(!g->a[IFA_BROADCAST]); }
    SAYS(ways(0),"");                                    /* the link is off */
    IS(turn("ra",1),0); IS(turn("rb",1),0); SAYS(ways(0),"10.1.2.0/24 from 10.1.2.3 by ra; ");
    IS(has("ra","10.1.2.4",24),0); IS(has("ra","10.1.2.5",24),0); IS(has("ra","10.1.9.9",16),0);
    IS(marks("10.1.2.4",24),IFA_F_PERMANENT|IFA_F_SECONDARY); IS(marks("10.1.2.5",24),IFA_F_PERMANENT|IFA_F_SECONDARY); IS(marks("10.1.9.9",16),IFA_F_PERMANENT);
    SAYS(ways("10.1.2.0"),"10.1.2.0/24 from 10.1.2.3 by ra; "); SAYS(ways("10.1.0.0"),"10.1.0.0/16 from 10.1.9.9 by ra; ");
    SAYS(goes("10.1.2.77"),"from 10.1.2.3 by ra"); SAYS(goes("10.1.3.77"),"from 10.1.9.9 by ra");
    IS(gone("ra","10.1.2.4",24),0); IS(gone("ra","10.1.2.4",24),-EADDRNOTAVAIL); IS(gone("ra","10.1.2.3",16),-EADDRNOTAVAIL);
    IS(gone("ra","10.1.2.3",24),0); IS(marks("10.1.2.5",24),IFA_F_PERMANENT); SAYS(ways("10.1.2.0"),"10.1.2.0/24 from 10.1.2.5 by ra; ");
    IS(has("ra","10.1.2.5",33),-EINVAL); IS(has("nosuch","10.1.2.5",24),-ENODEV);
    IS(has("ra","fd45::1",64),0); IS(has("ra","fd45::1",64),-EEXIST); g=its("fd45::1",64); CHECK(g); if (g) IS(g->addr->ifa_scope,0);
    int s=sk(SOCK_DGRAM,"::1"); IS(binds(s,"fd45::1",0),0); IS(gone("ra","fd45::1",64),0); FAILS(binds(sk(SOCK_DGRAM,"::1"),"fd45::1",0),EADDRNOTAVAIL);
}
static void ifconfig(void) { /* the same as in 1990 */
    CHECK(!unshare(CLONE_NEWNET)); IS(make_pair("ra","rb"),0); IS(turn("rb",1),0);
    IS(put(SIOCSIFADDR,"ra","10.9.8.7"),0); SAYS(look(SIOCGIFADDR,"ra"),"10.9.8.7"); SAYS(look(SIOCGIFNETMASK,"ra"),"255.0.0.0"); SAYS(look(SIOCGIFBRDADDR,"ra"),"10.255.255.255");
    IS(flags("ra"),0x1002);                              /* (ifconfig turns it on by itself) */
    IS(ctl(SIOCGIFFLAGS,"ra"),0); IS(q.ifr_flags,0x1002); q.ifr_flags|=IFF_UP; IS(ctl(SIOCSIFFLAGS,"ra"),0); IS(becomes("ra",0x1003|UP),0x1003|UP);
    SAYS(ways(0),"10.0.0.0/8 from 10.9.8.7 by ra; ");
    IS(put(SIOCSIFNETMASK,"ra","255.255.255.0"),0); SAYS(look(SIOCGIFBRDADDR,"ra"),"10.9.8.255"); SAYS(ways(0),"10.9.8.0/24 from 10.9.8.7 by ra; "); IS(put(SIOCSIFNETMASK,"ra","255.0.255.0"),-EINVAL);
    IS(put(SIOCSIFBRDADDR,"ra","10.9.8.254"),0); SAYS(look(SIOCGIFBRDADDR,"ra"),"10.9.8.254");
    IS(put(SIOCSIFADDR,"ra","192.168.4.5"),0); IS(all(RTM_GETADDR),1); SAYS(look(SIOCGIFNETMASK,"ra"),"255.255.255.0"); SAYS(look(SIOCGIFBRDADDR,"ra"),"192.168.4.255");
    /* "ra:1" is another address of the same link */
    SAYS(look(SIOCGIFADDR,"ra:1"),"errno 99");
    IS(put(SIOCSIFADDR,"ra:1","172.16.1.1"),0); SAYS(look(SIOCGIFADDR,"ra:1"),"172.16.1.1"); SAYS(look(SIOCGIFADDR,"ra"),"192.168.4.5"); IS(all(RTM_GETADDR),2);
    Got *g=its("172.16.1.1",16); CHECK(g); if (g) SAYS(text(g,IFA_LABEL),"ra:1");
    q.ifr_flags=0; IS(ctl(SIOCSIFFLAGS,"ra:1"),0); IS(all(RTM_GETADDR),1); IS(flags("ra"),0x1003|UP);
    IS(put(SIOCSIFADDR,"ra","0.0.0.0"),0); IS(all(RTM_GETADDR),0); SAYS(look(SIOCGIFADDR,"ra"),"errno 99"); SAYS(ways(0),"");
    /* what else there is to ask */
    IS(ctl(SIOCGIFMTU,"ra"),0); IS(q.ifr_mtu,1500); IS(ctl(SIOCGIFHWADDR,"ra"),0); IS(q.ifr_hwaddr.sa_family,ARPHRD_ETHER); IS(memcmp(q.ifr_hwaddr.sa_data,RTA_DATA(the("ra")->a[IFLA_ADDRESS]),6),0);
    IS(ctl(SIOCGIFTXQLEN,"ra"),0); IS(q.ifr_qlen,1000); IS(ctl(SIOCGIFMETRIC,"ra"),0); IS(q.ifr_metric,0); IS(ctl(SIOCGIFHWADDR,"lo"),0); IS(q.ifr_hwaddr.sa_family,ARPHRD_LOOPBACK);
    q.ifr_ifindex=link_of("ra"); { int s=socket(AF_INET6,SOCK_STREAM,0); struct ifreq r={.ifr_ifindex=q.ifr_ifindex}; IS(ioctl(s,SIOCGIFNAME,&r),0); SAYS(r.ifr_name,"ra"); r.ifr_ifindex=9999; FAILS(ioctl(s,SIOCGIFNAME,&r),ENODEV); }
    static const int each[]={SIOCGIFFLAGS,SIOCGIFADDR,SIOCGIFNETMASK,SIOCGIFBRDADDR,SIOCGIFMTU,SIOCGIFHWADDR,SIOCGIFINDEX,SIOCGIFTXQLEN,SIOCSIFFLAGS,SIOCSIFMTU};
    for (unsigned i=0;i<sizeof each/sizeof *each;i++) IS(ctl(each[i],"nosuch"),-ENODEV);
}
static void routes(void) { /* which way it goes */
    CHECK(!unshare(CLONE_NEWNET)); IS(make_pair("ra","rb"),0); IS(make_pair("sa","sb"),0);
    IS(has("ra","10.1.2.3",24),0); IS(has("sa","10.1.3.3",24),0);
    IS(adds("10.50.0.0",16,0,"ra",0,1),-ENETDOWN);
    static const char *const four[]={"ra","rb","sa","sb"};
    for (int i=0;i<4;i++) IS(turn(four[i],1),0);
    IS(adds("10.50.0.0",16,"10.1.2.1",0,0,1),0); IS(adds("10.50.0.0",16,"10.1.2.1",0,0,1),-EEXIST); IS(adds("10.50.0.0",16,"10.1.2.2",0,0,1),-EEXIST);
    IS(adds("10.50.0.0",16,"10.1.3.1",0,100,1),0);
    SAYS(ways("10.50.0.0"),"10.50.0.0/16 via 10.1.2.1 by ra; 10.50.0.0/16 via 10.1.3.1 by sa 100; ");
    SAYS(goes("10.50.9.9"),"via 10.1.2.1 from 10.1.2.3 by ra");
    IS(adds("10.50.9.0",24,0,"sa",0,1),0); SAYS(goes("10.50.9.9"),"from 10.1.3.3 by sa"); SAYS(goes("10.50.8.9"),"via 10.1.2.1 from 10.1.2.3 by ra");
    IS(takes("10.50.0.0",16,0,0,0),0); SAYS(goes("10.50.8.9"),"via 10.1.3.1 from 10.1.3.3 by sa"); IS(takes("10.50.0.0",16,"10.1.2.1",0,0),-ESRCH); IS(takes("10.50.0.0",16,0,0,0),0); IS(takes("10.50.0.0",16,0,0,0),-ESRCH);
    SAYS(goes("10.50.8.9"),"errno 101");
    IS(route(RTM_NEWROUTE,0,"10.51.0.0",16,"10.1.2.1",0,0,1),-ENOENT);
    IS(route(RTM_NEWROUTE,NLM_F_CREATE|NLM_F_REPLACE,"10.51.0.0",16,"10.1.2.1",0,0,1),0); IS(route(RTM_NEWROUTE,NLM_F_CREATE|NLM_F_REPLACE,"10.51.0.0",16,"10.1.3.1",0,0,1),0); SAYS(ways("10.51.0.0"),"10.51.0.0/16 via 10.1.3.1 by sa; ");
    IS(adds("10.52.0.0",16,"172.16.0.1",0,0,1),-ENETUNREACH); IS(adds("10.52.0.0",16,0,0,0,1),-ENODEV); IS(adds("10.52.0.1",16,0,"ra",0,1),-EINVAL); IS(adds("10.52.0.0",33,0,"ra",0,1),-EINVAL);
    IS(adds("10.52.0.0",16,"10.51.0.9",0,0,1),-ENETUNREACH); /* a router behind a router */
    IS(adds("10.53.0.0",16,0,0,0,RTN_UNREACHABLE),0); IS(adds("10.54.0.0",16,0,0,0,RTN_BLACKHOLE),0); IS(adds("10.55.0.0",16,0,0,0,RTN_PROHIBIT),0);
    FAILS(call("10.53.1.1",80),EHOSTUNREACH); FAILS(call("10.54.1.1",80),EINVAL); FAILS(call("10.55.1.1",80),EACCES); FAILS(call("10.56.1.1",80),ENETUNREACH);
    IS(adds("",0,"10.1.2.1",0,0,1),0); SAYS(goes("10.56.1.1"),"via 10.1.2.1 from 10.1.2.3 by ra");
    /* a link that is off has no ways, and only those to its own nets come back */
    IS(turn("sa",0),0); SAYS(goes("10.1.3.9"),"via 10.1.2.1 from 10.1.2.3 by ra"); SAYS(ways("10.51.0.0"),""); IS(turn("sa",1),0); SAYS(ways("10.51.0.0"),""); SAYS(goes("10.1.3.9"),"from 10.1.3.3 by sa");
    IS(gone("ra","10.1.2.3",24),0); SAYS(goes("10.56.1.1"),"errno 101");
    /* route add, route del */
    struct rtentry r={.rt_flags=RTF_UP|RTF_GATEWAY,.rt_metric=5}; int s=sk(SOCK_DGRAM,"0.0.0.0");
    Name to=at("10.60.0.0",0), mask=at("255.255.0.0",0), by=at("10.1.3.1",0), far=at("172.16.0.1",0);
    memcpy(&r.rt_dst,&to.a,16); memcpy(&r.rt_genmask,&mask.a,16); memcpy(&r.rt_gateway,&by.a,16);
    IS(ioctl(s,SIOCADDRT,&r),0); SAYS(ways("10.60.0.0"),"10.60.0.0/16 via 10.1.3.1 by sa 4; "); FAILS(ioctl(s,SIOCADDRT,&r),EEXIST);
    IS(ioctl(s,SIOCDELRT,&r),0); FAILS(ioctl(s,SIOCDELRT,&r),ESRCH);
    memcpy(&r.rt_gateway,&far.a,16); FAILS(ioctl(s,SIOCADDRT,&r),ENETUNREACH);
    r.rt_flags=RTF_UP; r.rt_dev="nosuch"; FAILS(ioctl(s,SIOCADDRT,&r),ENODEV); r.rt_dev="ra"; r.rt_metric=0; IS(ioctl(s,SIOCADDRT,&r),0); SAYS(ways("10.60.0.0"),"10.60.0.0/16 by ra; ");
}
static int one[2], two[2]; /* the two take turns: a byte for the other one */
static void says(int *p) { if (write(p[1],"x",1)!=1) _exit(4); }
static void hears(int *p) { char x; if (read(p[0],&x,1)!=1) _exit(4); }
static void moved(void) { /* into another network, and back */
    char path[64];
    CHECK(!unshare(CLONE_NEWNET) && !pipe(one) && !pipe(two));
    IS(make_pair("ra","rb"),0); IS(has("ra","10.1.2.3",24),0); IS(turn("ra",1),0); IS(turn("rb",1),0);
    int a=link_of("ra"), b=link_of("rb");
    fflush(stdout);
    pid_t p=fork();
    if (!p) {
        alarm(60);
        CHECK(!unshare(CLONE_NEWNET));
        says(two); hears(one);
        Got *g=the("ra"); IS(g->link->ifi_index,a); IS(g->link->ifi_flags,0x1002); IS(num(g,IFLA_LINK),b);
        IS(all(RTM_GETADDR),0); SAYS(ways(0),""); IS(link_of("rb"),-ENODEV);
        IS(make_pair("rb","rc"),0); IS(has("ra","10.1.2.3",24),0); IS(turn("ra",1),0);
        says(two); hears(one);
        CHECK(link_of("other")>0); IS(link_of("rb"),link_of("rb"));
        snprintf(path,sizeof path,"/proc/%d/ns/net",getppid());
        int fd=open(path,O_RDONLY|O_CLOEXEC);
        CHECK(fd>=0); IS(move("ra",0,fd,0),0); IS(link_of("ra"),-ENODEV);
        fflush(stdout);
        _exit(bad);
    }
    hears(two);
    IS(move("lo",p,-1,0),-EINVAL); IS(move("ra",99999999,-1,0),-ESRCH); IS(move("ra",0,999,0),-EBADF); IS(move("ra",0,one[0],0),-EINVAL);
    IS(move("ra",p,-1,0),0); IS(link_of("ra"),-ENODEV); IS(becomes("rb",0x1003),0x1003); IS(num(the("rb"),IFLA_LINK),a); SAYS(ways(0),"");
    says(one); hears(two);
    IS(becomes("rb",0x1003|UP),0x1003|UP);
    IS(move("rb",p,-1,0),-EEXIST); IS(move("rb",p,-1,"rc"),-EEXIST); IS(move("rb",p,-1,"other"),0); IS(link_of("rb"),-ENODEV);
    says(one);
    IS(ended(p),0);
    IS(link_of("ra"),a); IS(all(RTM_GETADDR),0);
}
static void changes(void) { /* its name, its size, its address on the wire */
    unsigned char mac[8]={2,0,0,0,0,9};
    int mtu=9000;
    CHECK(!unshare(CLONE_NEWNET)); IS(make_pair("ra","rb"),0); IS(has("ra","10.1.2.3",24),0); IS(turn("ra",1),0); IS(turn("rb",1),0);
    int a=link_of("ra");
    IS(called("ra","eth7"),0); IS(link_of("eth7"),a); IS(link_of("ra"),-ENODEV); Got *g=its("10.1.2.3",24); CHECK(g); if (g) SAYS(text(g,IFA_LABEL),"eth7");
    IS(called("eth7","eth7"),0); IS(called("eth7","rb"),-EEXIST); IS(called("eth7","a/b"),-EINVAL); IS(called("eth7","sixteen-letters-"),-ERANGE); SAYS(goes("10.1.2.9"),"from 10.1.2.3 by eth7");
    IS(change("eth7",-1,IFLA_MTU,&mtu,4),0); IS(num(the("eth7"),IFLA_MTU),9000); mtu=67; IS(change("eth7",-1,IFLA_MTU,&mtu,4),-EINVAL); mtu=65536; IS(change("eth7",-1,IFLA_MTU,&mtu,4),-EINVAL);
    q.ifr_mtu=1400; IS(ctl(SIOCSIFMTU,"eth7"),0); IS(ctl(SIOCGIFMTU,"eth7"),0); IS(q.ifr_mtu,1400); q.ifr_mtu=20; IS(ctl(SIOCSIFMTU,"eth7"),-EINVAL);
    IS(change("eth7",-1,IFLA_ADDRESS,mac,6),0); IS(ctl(SIOCGIFHWADDR,"eth7"),0); IS(memcmp(q.ifr_hwaddr.sa_data,mac,6),0);
    mac[0]=1; IS(change("eth7",-1,IFLA_ADDRESS,mac,6),-EADDRNOTAVAIL); memset(mac,0,6); IS(change("eth7",-1,IFLA_ADDRESS,mac,6),-EADDRNOTAVAIL);
    q.ifr_hwaddr.sa_family=ARPHRD_ETHER; q.ifr_hwaddr.sa_data[5]=8; IS(ctl(SIOCSIFHWADDR,"eth7"),0); g=the("eth7"); CHECK(g->a[IFLA_ADDRESS]); if (g->a[IFLA_ADDRESS]) IS(((char *)RTA_DATA(g->a[IFLA_ADDRESS]))[5],8);
    strcpy(q.ifr_newname,"eth8"); IS(ctl(SIOCSIFNAME,"eth7"),0); IS(link_of("eth8"),a);
}
static int came(int s,int type,int link) { /* is there news of that kind about that link among all that has come? */
    static char b[1<<16]; static long n;
    if (s>=0) for (n=0; polled(s,POLLIN,200)&POLLIN && n<(long)sizeof b-8192;) { struct sockaddr_nl f; socklen_t l=sizeof f; long r=recvfrom(s,b+n,sizeof b-n,0,(void *)&f,&l); if (r<=0) return -1; IS(f.nl_pid,0); CHECK(f.nl_groups); n+=NLMSG_ALIGN(r); }
    long left=n; int k=0;
    for (struct nlmsghdr *h=(void *)b; NLMSG_OK(h,left); h=NLMSG_NEXT(h,left)) {
        if (h->nlmsg_type!=type) continue;
        keep(h,0);
        int about=type<RTM_NEWADDR?got->link->ifi_index:type<RTM_NEWROUTE?(int)got->addr->ifa_index:(int)num(got,RTA_OIF);
        if (about==link) k++;
    }
    return k;
}
static void news(void) { /* whoever listens is told */
    CHECK(!unshare(CLONE_NEWNET));
    int s=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_ROUTE), deaf=socket(AF_NETLINK,SOCK_RAW,NETLINK_ROUTE);
    struct sockaddr_nl me={.nl_family=AF_NETLINK,.nl_groups=RTMGRP_LINK|RTMGRP_IPV4_IFADDR|RTMGRP_IPV6_IFADDR|RTMGRP_IPV4_ROUTE}, none={.nl_family=AF_NETLINK};
    IS(bind(s,(void *)&me,sizeof me),0); IS(bind(deaf,(void *)&none,sizeof none),0);
    IS(make_pair("ra","rb"),0); int a=link_of("ra"), b=link_of("rb");
    CHECK(came(s,RTM_NEWLINK,a)>0); CHECK(came(-1,RTM_NEWLINK,b)>0);
    IS(has("ra","10.1.2.3",24),0); IS(came(s,RTM_NEWADDR,a),1); SAYS(addr(got,IFA_LOCAL),"10.1.2.3"); IS(came(-1,RTM_NEWROUTE,a),0);
    IS(turn("ra",1),0); CHECK(came(s,RTM_NEWLINK,a)>0); CHECK(got->link->ifi_flags&IFF_UP); IS(came(-1,RTM_NEWROUTE,a)>0,1);
    IS(turn("rb",1),0); CHECK(came(s,RTM_NEWLINK,b)>0); CHECK(came(-1,RTM_NEWLINK,a)>0); CHECK(got->link->ifi_flags&IFF_RUNNING); /* ra has a carrier now */
    IS(has("ra","fd45::1",64),0); IS(came(s,RTM_NEWADDR,a),1); SAYS(addr(got,IFA_ADDRESS),"fd45::1");
    IS(adds("10.50.0.0",16,"10.1.2.1",0,0,1),0); IS(came(s,RTM_NEWROUTE,a),1); SAYS(addr(got,RTA_GATEWAY),"10.1.2.1");
    IS(takes("10.50.0.0",16,0,0,0),0); IS(came(s,RTM_DELROUTE,a),1); SAYS(addr(got,RTA_DST),"10.50.0.0");
    IS(gone("ra","10.1.2.3",24),0); IS(came(s,RTM_DELADDR,a),1); CHECK(came(-1,RTM_DELROUTE,a)>0);
    IS(called("ra","rx"),0); CHECK(came(s,RTM_NEWLINK,a)>0); SAYS(text(got,IFLA_IFNAME),"rx");
    IS(del("rx"),0); IS(came(s,RTM_DELLINK,a),1); IS(came(-1,RTM_DELLINK,b),1);
    IS(polled(deaf,POLLIN,0),0);
}
static void rights(void) { /* everybody may look, and listen; nobody but root may change anything */
    CHECK(!unshare(CLONE_NEWNET)); IS(make_pair("ra","rb"),0); IS(has("ra","10.1.2.3",24),0); IS(turn("ra",1),0); IS(turn("rb",1),0);
    CHECK(!setgid(1000) && !setuid(1000));
    IS(all(RTM_GETLINK),3); CHECK(all(RTM_GETADDR)>0); SAYS(goes("10.1.2.9"),"from 10.1.2.3 by ra"); SAYS(look(SIOCGIFADDR,"ra"),"10.1.2.3");
    IS(make_pair("rc","rd"),-EPERM); IS(del("ra"),-EPERM); IS(turn("ra",0),-EPERM); IS(has("ra","10.1.2.4",24),-EPERM); IS(gone("ra","10.1.2.3",24),-EPERM);
    IS(adds("10.50.0.0",16,"10.1.2.1",0,0,1),-EPERM); IS(takes("10.1.2.0",24,0,0,0),-EPERM);
    struct Msg m; struct ndmsg n={.ndm_family=AF_INET,.ndm_ifindex=link_of("ra"),.ndm_state=NUD_PERMANENT}; struct in_addr v; inet_pton(AF_INET,"10.1.2.9",&v);
    begin(&m,RTM_NEWNEIGH,NEW,&n,sizeof n); attr(&m,NDA_DST,&v,4); attr(&m,NDA_LLADDR,"\2\0\0\0\0\1",6); IS(ask(&m),-EPERM);
    IS(put(SIOCSIFADDR,"ra","10.1.2.4"),-EPERM); IS(put(SIOCSIFADDR,"nosuch","10.1.2.4"),-EPERM); q.ifr_flags=0; IS(ctl(SIOCSIFFLAGS,"ra"),-EPERM); IS(ctl(SIOCSIFMTU,"ra"),-EPERM); IS(ctl(SIOCSIFNAME,"ra"),-EPERM); IS(ctl(SIOCSIFHWADDR,"ra"),-EPERM);
    struct rtentry r={0}; FAILS(ioctl(sk(SOCK_DGRAM,"0.0.0.0"),SIOCADDRT,&r),EPERM);
    struct arpreq h={0}; FAILS(ioctl(sk(SOCK_DGRAM,"0.0.0.0"),SIOCSARP,&h),EPERM);
    FAILS(prctl(0x49445856,0,0,0,0),EPERM==errno?EPERM:EINVAL); /* (Index makes a pair of links by this one as well) */
    int s=socket(AF_NETLINK,SOCK_RAW,NETLINK_ROUTE); struct sockaddr_nl me={.nl_family=AF_NETLINK,.nl_groups=RTMGRP_LINK}, to={.nl_family=AF_NETLINK,.nl_groups=RTMGRP_LINK};
    IS(bind(s,(void *)&me,sizeof me),0); FAILS(sendto(s,&m,m.n.nlmsg_len,0,(void *)&to,sizeof to),EPERM); FAILS(connect(s,(void *)&to,sizeof to),EPERM);
    IS(marks("10.1.2.3",24),IFA_F_PERMANENT); IS(flags("ra"),0x1003|UP);
}
static void library(void) { /* what libc makes of it */
    char name[IF_NAMESIZE]; int k=0, four=0, six=0, packets=0;
    CHECK(!unshare(CLONE_NEWNET)); IS(turn("lo",1),0); IS(make_pair("ra","rb"),0); IS(has("ra","10.1.2.3",24),0); IS(has("ra","fd45::1",64),0); IS(turn("ra",1),0);
    IS(if_nametoindex("ra"),link_of("ra")); IS(if_nametoindex("nosuch"),0); SAYS(if_indextoname(link_of("rb"),name)?name:"-","rb"); CHECK(!if_indextoname(9999,name) && errno==ENXIO);
    struct if_nameindex *i=if_nameindex(); CHECK(i); for (;i && i[k].if_index;k++) IS(i[k].if_index,link_of(i[k].if_name)); IS(k,3); if (i) if_freenameindex(i);
    struct ifaddrs *all_=0; IS(getifaddrs(&all_),0);
    for (struct ifaddrs *x=all_;x;x=x->ifa_next) {
        char b[64]="", m[64]="";
        if (!x->ifa_addr) continue;
        if (x->ifa_addr->sa_family==AF_PACKET) packets++;
        if (x->ifa_addr->sa_family==AF_INET) { inet_ntop(AF_INET,&((struct sockaddr_in *)(void *)x->ifa_addr)->sin_addr,b,64); inet_ntop(AF_INET,&((struct sockaddr_in *)(void *)x->ifa_netmask)->sin_addr,m,64); four+=!strcmp(x->ifa_name,"ra")?!strcmp(b,"10.1.2.3") && !strcmp(m,"255.255.255.0"):!strcmp(x->ifa_name,"lo") && !strcmp(b,"127.0.0.1") && !strcmp(m,"255.0.0.0"); }
        if (x->ifa_addr->sa_family==AF_INET6) { inet_ntop(AF_INET6,&((struct sockaddr_in6 *)(void *)x->ifa_addr)->sin6_addr,b,64); six+=!strcmp(b,"fd45::1") || !strcmp(b,"::1"); }
        if (!strcmp(x->ifa_name,"ra")) CHECK(x->ifa_flags&IFF_UP);
    }
    IS(packets,3); IS(four,2); IS(six,2);
    /* SIOCGIFCONF: every IPv4 address */
    struct ifreq each[8]; struct ifconf c={.ifc_len=sizeof each,.ifc_req=each}; int s=sk(SOCK_DGRAM,"0.0.0.0");
    IS(ioctl(s,SIOCGIFCONF,&c),0); IS(c.ifc_len,2*sizeof *each); SAYS(each[0].ifr_name,"lo"); SAYS(each[1].ifr_name,"ra"); c.ifc_req=0; c.ifc_len=0; IS(ioctl(s,SIOCGIFCONF,&c),0); IS(c.ifc_len,2*sizeof *each);
}
static const char *line(const char *file,const char *has_) { /* the first line there that has this in it */
    static char b[400]; FILE *f=fopen(file,"r");
    while (f && fgets(b,sizeof b,f)) if (strstr(b,has_)) { fclose(f); return b; }
    if (f) fclose(f);
    return strcpy(b,"-");
}
static int lines(const char *file) { char b[400]; int n=0; FILE *f=fopen(file,"r"); if (!f) return -1; while (fgets(b,sizeof b,f)) n++; fclose(f); return n; }
static void proc(void) { /* and in /proc/net, each network its own */
    unsigned long in=0, out=0, packets=0;
    char want[200];
    CHECK(!unshare(CLONE_NEWNET)); IS(lines("/proc/net/dev"),3); IS(lines("/proc/net/route"),1); IS(lines("/proc/net/tcp"),1); IS(lines("/proc/net/udp"),1); IS(lines("/proc/net/if_inet6"),0);
    IS(make_pair("ra","rb"),0); IS(has("ra","10.1.2.3",24),0); IS(turn("ra",1),0); IS(turn("rb",1),0); IS(turn("lo",1),0); IS(has("ra","fd45::1",64),0); IS(adds("",0,"10.1.2.1",0,7,1),0);
    IS(lines("/proc/net/dev"),5);
    /* (a line of it has 127 characters) */
    snprintf(want,sizeof want,"%-127s\n","ra\t0002010A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0"); SAYS(line("/proc/net/route","ra\t0002010A"),want);
    snprintf(want,sizeof want,"%-127s\n","ra\t00000000\t0102010A\t0003\t0\t0\t7\t00000000\t0\t0\t0"); SAYS(line("/proc/net/route","ra\t00000000"),want);
    snprintf(want,sizeof want,"fd450000000000000000000000000001 %02x 40 00 80       ra\n",link_of("ra")); SAYS(line("/proc/net/if_inet6","fd45"),want);
    int s=sk(SOCK_DGRAM,"127.0.0.1"); IS(binds(s,"127.0.0.1",0x1234),0); CHECK(strstr(line("/proc/net/udp",": 0100007F:1234 00000000:0000 07"),"0100007F:1234"));
    int l=sk(SOCK_STREAM,"127.0.0.1"); CHECK(!binds(l,"10.1.2.3",0x4321) && !listen(l,1)); CHECK(strstr(line("/proc/net/tcp",": 0302010A:4321 00000000:0000 0A"),"0302010A:4321"));
    Name to=at("127.0.0.1",0x1234); char b[1000]={0};
    for (int i=0;i<10;i++) IS(sendto(s,b,1000,0,&to.a,to.n),1000);
    IS(sscanf(strchr(line("/proc/net/dev","lo:"),':')+1,"%lu %lu %*u %*u %*u %*u %*u %*u %lu",&in,&packets,&out),3); IS(packets,10); IS(in,10280); IS(out,10280);
}
static int near(int type,int how,const char *ip,const char *mac,int state) {
    struct Msg m; struct ndmsg n={.ndm_family=AF_INET,.ndm_ifindex=link_of("ra"),.ndm_state=state}; struct in_addr v; inet_pton(AF_INET,ip,&v);
    begin(&m,type,how,&n,sizeof n); attr(&m,NDA_DST,&v,4); if (mac) attr(&m,NDA_LLADDR,mac,6);
    return ask(&m);
}
static void neighbours(void) { /* who is where on the wire: ip neigh, arp */
    struct arpreq h={0}; Name n=at("10.1.2.7",0); int s=sk(SOCK_DGRAM,"0.0.0.0");
    CHECK(!unshare(CLONE_NEWNET)); s=sk(SOCK_DGRAM,"0.0.0.0"); IS(make_pair("ra","rb"),0); IS(has("ra","10.1.2.3",24),0); IS(turn("ra",1),0); IS(turn("rb",1),0);
    IS(near(RTM_NEWNEIGH,0,"10.1.2.7","\2\0\0\0\0\7",NUD_PERMANENT),-ENOENT); IS(near(RTM_NEWNEIGH,NEW,"10.1.2.7","\2\0\0\0\0\7",NUD_PERMANENT),0); IS(near(RTM_NEWNEIGH,NEW,"10.1.2.7","\2\0\0\0\0\7",NUD_PERMANENT),-EEXIST);
    IS(near(RTM_NEWNEIGH,NEW,"10.1.2.8",0,NUD_PERMANENT),-EINVAL);
    IS(near(RTM_GETNEIGH,0,"10.1.2.7",0,0),1); IS(got->near->ndm_state,NUD_PERMANENT); SAYS(addr(got,NDA_DST),"10.1.2.7"); CHECK(got->a[NDA_LLADDR] && !memcmp(RTA_DATA(got->a[NDA_LLADDR]),"\2\0\0\0\0\7",6));
    IS(near(RTM_NEWNEIGH,NLM_F_CREATE|NLM_F_REPLACE,"10.1.2.7","\2\0\0\0\0\x17",NUD_PERMANENT),0); IS(all(RTM_GETNEIGH),1); CHECK(got->a[NDA_LLADDR] && !memcmp(RTA_DATA(got->a[NDA_LLADDR]),"\2\0\0\0\0\x17",6));
    memcpy(&h.arp_pa,&n.a,16); strcpy(h.arp_dev,"ra"); IS(ioctl(s,SIOCGARP,&h),0); IS(h.arp_flags,ATF_COM|ATF_PERM); IS(h.arp_ha.sa_data[5],0x17); IS(h.arp_ha.sa_family,ARPHRD_ETHER);
    CHECK(strstr(line("/proc/net/arp","10.1.2.7 "),"0x1         0x6         02:00:00:00:00:17     *        ra"));
    IS(ioctl(s,SIOCDARP,&h),0); FAILS(ioctl(s,SIOCGARP,&h),ENXIO); FAILS(ioctl(s,SIOCDARP,&h),ENXIO); h.arp_flags=ATF_COM|ATF_PERM; IS(ioctl(s,SIOCSARP,&h),0); IS(near(RTM_GETNEIGH,0,"10.1.2.7",0,0),1);
    IS(near(RTM_DELNEIGH,0,"10.1.2.7",0,0),0); IS(near(RTM_DELNEIGH,0,"10.1.2.7",0,0),-ENOENT); IS(near(RTM_GETNEIGH,0,"10.1.2.7",0,0),-ENOENT);
}
static void talk(void) { /* netlink itself */
    struct { struct nlmsghdr n; struct ifinfomsg i; struct nlmsghdr n2; struct ifinfomsg i2; } two_={0};
    static _Alignas(8) char b[32768];
    struct sockaddr_nl me={0}; socklen_t l=sizeof me;
    int s=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_ROUTE), t=socket(AF_NETLINK,SOCK_DGRAM,NETLINK_ROUTE);
    FAILS(socket(AF_NETLINK,SOCK_STREAM,NETLINK_ROUTE),ESOCKTNOSUPPORT); FAILS(socket(AF_NETLINK,SOCK_RAW,40),EPROTONOSUPPORT);
    IS(getsockname(s,(void *)&me,&l),0); IS(me.nl_pid,0); IS(l,sizeof me);
    me=(struct sockaddr_nl){.nl_family=AF_NETLINK}; IS(bind(s,(void *)&me,sizeof me),0); IS(bind(t,(void *)&me,sizeof me),0);
    getsockname(s,(void *)&me,&l); IS(me.nl_family,AF_NETLINK); IS(me.nl_pid,getpid()); unsigned first=me.nl_pid; getsockname(t,(void *)&me,&l); CHECK(me.nl_pid!=first && me.nl_pid);
    me.nl_pid=first; FAILS(bind(socket(AF_NETLINK,SOCK_RAW,NETLINK_ROUTE),(void *)&me,sizeof me),EADDRINUSE);
    /* two questions in one message, two answers; what an acknowledgement says */
    two_.n=(struct nlmsghdr){.nlmsg_len=NLMSG_LENGTH(sizeof two_.i),.nlmsg_type=RTM_GETLINK,.nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK,.nlmsg_seq=5}; two_.i.ifi_index=1; two_.n2=two_.n; two_.n2.nlmsg_seq=6; two_.i2.ifi_index=9999;
    IS(send(s,&two_,sizeof two_,0),sizeof two_);
    struct nlmsghdr *h=(void *)b; struct nlmsgerr *e=NLMSG_DATA(h);
    long n=recv(s,b,sizeof b,0); CHECK(n>0); IS(h->nlmsg_type,RTM_NEWLINK); IS(h->nlmsg_seq,5); IS(h->nlmsg_pid,first); IS(h->nlmsg_len,n);
    n=recv(s,b,sizeof b,0); IS(h->nlmsg_type,NLMSG_ERROR); IS(h->nlmsg_seq,5); IS(e->error,0); IS(e->msg.nlmsg_type,RTM_GETLINK); IS(n,36);
    n=recv(s,b,sizeof b,0); IS(h->nlmsg_type,NLMSG_ERROR); IS(h->nlmsg_seq,6); IS(e->error,-ENODEV); IS(e->msg.nlmsg_seq,6); IS(n,36+16);
    FAILS(recv(s,b,sizeof b,MSG_DONTWAIT),EAGAIN);
    /* how long is it? (iproute2 asks this way) */
    two_.n.nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP; IS(send(s,&two_,two_.n.nlmsg_len,0),two_.n.nlmsg_len);
    struct iovec v={0,0}; struct msghdr m={.msg_iov=&v,.msg_iovlen=1}; long whole=recvmsg(s,&m,MSG_PEEK|MSG_TRUNC); CHECK(whole>100); CHECK(m.msg_flags&MSG_TRUNC);
    n=recv(s,b,sizeof b,0); IS(n,whole); CHECK(h->nlmsg_flags&NLM_F_MULTI);
    int over=0, k=0;
    do { long left=n; for (h=(void *)b; NLMSG_OK(h,left); h=NLMSG_NEXT(h,left)) { k++; if (h->nlmsg_type==NLMSG_DONE) over=1; } } while (!over && (n=recv(s,b,sizeof b,0))>0);
    CHECK(over && k>1); h=(void *)b;
    /* what nobody understands; nobody there */
    two_.n.nlmsg_flags=NLM_F_REQUEST; two_.n.nlmsg_type=1000; IS(send(s,&two_,two_.n.nlmsg_len,0),two_.n.nlmsg_len); recv(s,b,sizeof b,0); IS(h->nlmsg_type,NLMSG_ERROR); IS(e->error,-EOPNOTSUPP);
    two_.n.nlmsg_type=NLMSG_NOOP; two_.n.nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK; IS(send(s,&two_,two_.n.nlmsg_len,0),two_.n.nlmsg_len); recv(s,b,sizeof b,0); IS(h->nlmsg_type,NLMSG_ERROR); IS(e->error,0);
    me=(struct sockaddr_nl){.nl_family=AF_NETLINK,.nl_pid=99999999}; FAILS(sendto(s,&two_,two_.n.nlmsg_len,0,(void *)&me,sizeof me),ECONNREFUSED);
    getsockname(t,(void *)&me,&l); two_.n.nlmsg_type=RTM_NEWLINK; IS(sendto(s,&two_,two_.n.nlmsg_len,0,(void *)&me,sizeof me),two_.n.nlmsg_len); /* one program to the other */
    l=sizeof me; IS(recvfrom(t,b,sizeof b,MSG_DONTWAIT,(void *)&me,&l),two_.n.nlmsg_len); IS(me.nl_pid,first);
    IS(polled(s,POLLIN|POLLOUT,0),POLLOUT);
    /* whoever does not read is told that something is missing */
    CHECK(!unshare(CLONE_NEWNET)); int d=socket(AF_NETLINK,SOCK_RAW,NETLINK_ROUTE), small=1, went=0; me=(struct sockaddr_nl){.nl_family=AF_NETLINK,.nl_groups=RTMGRP_LINK}; IS(bind(d,(void *)&me,sizeof me),0); CHECK(!setsockopt(d,SOL_SOCKET,SO_RCVBUF,&small,sizeof small));
    IS(make_pair("ra","rb"),0); for (int i=0;i<40;i++) IS(turn("ra",i%2),0);
    IS(polled(d,POLLIN,0),POLLIN|POLLERR); FAILS(recv(d,b,sizeof b,MSG_DONTWAIT),ENOBUFS); while (recv(d,b,sizeof b,MSG_DONTWAIT)>0) went++; CHECK(went>0 && went<40); FAILS(recv(d,b,sizeof b,MSG_DONTWAIT),EAGAIN);
}
static void later(void) { /* the other end gets its address when somebody is calling already; and it goes away */
    char b[16]={0};
    CHECK(!unshare(CLONE_NEWNET) && !pipe(one) && !pipe(two));
    fflush(stdout);
    pid_t p=fork();
    if (!p) {
        alarm(60);
        CHECK(!unshare(CLONE_NEWNET));
        says(two); hears(one);
        int r=sk(SOCK_DGRAM,"0.0.0.0"), l=sk(SOCK_STREAM,"0.0.0.0"); struct timeval t={5,0};
        CHECK(!setsockopt(r,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t) && !binds(r,"0.0.0.0",5000) && !binds(l,"0.0.0.0",5001) && !listen(l,2));
        says(two); hears(one); nap(300);
        IS(has("rb","10.1.2.4",24),0); IS(turn("rb",1),0);
        for (int i=0;i<3;i++) { IS(recv(r,b,sizeof b,0),1); IS(b[0],'1'+i); }
        hears(one);
        IS(gone("rb","10.1.2.4",24),0);
        says(two); hears(one);
        fflush(stdout);
        _exit(bad);
    }
    hears(two);
    IS(make("ra","rb","veth",NEW,p),0); IS(has("ra","10.1.2.3",24),0); IS(turn("ra",1),0);
    says(one); hears(two);
    int u=sk(SOCK_DGRAM,"0.0.0.0"), c=sk(SOCK_STREAM,"0.0.0.0");
    IS(calls(u,"10.1.2.4",5000),0); SAYS(from(u),"10.1.2.3");
    says(one);
    for (int i=0;i<3;i++) IS(send(u,&"123"[i],1,0),1);
    IS(calls(c,"10.1.2.4",5001),0);                      /* it waits until they are there */
    SAYS(from(c),"10.1.2.3"); IS(polled(u,POLLIN,0),0);
    says(one); hears(two);
    nap(50);
    long t=now(); FAILS(call("10.1.2.4",5001),EHOSTUNREACH); t=now()-t; if (t<1500 || t>9000) { printf("    WRONG given up after %ld ms\n",t); bad=1; }
    says(one);
    IS(ended(p),0);
}

static const struct { const char *name; void (*f)(void); } each_case[]={
    {"a new network",fresh}, {"a pair",twins}, {"addresses",addresses}, {"ifconfig",ifconfig}, {"routes",routes},
    {"another network",moved}, {"changes",changes}, {"news",news}, {"rights",rights}, {"the library",library},
    {"/proc/net",proc}, {"neighbours",neighbours}, {"netlink itself",talk}, {"they come later",later},
};
int main(int c,char **v) {
    int wrong=0, ran=0;
    setvbuf(stdout,0,_IOLBF,0);
    for (unsigned k=0;k<sizeof each_case/sizeof *each_case;k++) {
        if (c>1 && !strstr(each_case[k].name,v[1])) continue;
        fflush(stdout);
        long t=now();
        pid_t pid=fork();
        if (!pid) { alarm(60); each_case[k].f(); fflush(stdout); _exit(bad); }
        int st=ended(pid);
        if (WIFSIGNALED(st)) printf("    WRONG ended by signal %d\n",WTERMSIG(st));
        printf("  %-18s %s (%ld ms)\n",each_case[k].name,st?"WRONG":"ok",now()-t);
        wrong+=!!st; ran++;
    }
    printf("LINKS %s cases=%d wrong=%d\n",wrong?"FAIL":"PASS",ran,wrong);
    return wrong!=0;
}
