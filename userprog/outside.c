/* The network card and what is behind it: talks to run_network_peer.py, a neighbour of a kind that
 * QEMU's own network is not. See there for what its ports do.
 *   outside [part of a name]                                       Marker: OUTSIDE PASS */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <linux/errqueue.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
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
#define BETWEEN(got,low,high) do { long g_=(long)(got); if (g_<(low) || g_>(high)) { \
    printf("    WRONG line=%d %s: %ld, not %ld to %ld\n",__LINE__,#got,g_,(long)(low),(long)(high)); bad=1; } } while (0)
#define PEER "10.9.8.1"
static int bad;
static unsigned char wave[1<<18], in[1<<20]; /* the pattern that every stream is made of */

static long now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec*1000L+t.tv_nsec/1000000; }
static void nap(int ms) { struct timespec t={ms/1000,ms%1000*1000000L}; while (nanosleep(&t,&t) && errno==EINTR) {} }
static struct sockaddr_in at(const char *ip,int port) { struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(port)}; inet_pton(AF_INET,ip,&a.sin_addr); return a; }
static int calls(int s,const char *ip,int port) { struct sockaddr_in a=at(ip,port); return connect(s,(void *)&a,sizeof a); }
static int udp(const char *ip,int port) { int s=socket(AF_INET,SOCK_DGRAM,0); if (calls(s,ip,port)) printf("    WRONG no way to %s: errno %d\n",ip,errno), bad=1; return s; }
static int tcp(int port) { int s=socket(AF_INET,SOCK_STREAM,0); struct timeval t={20,0}; setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t); if (calls(s,PEER,port)) printf("    WRONG no connection to port %d: errno %d\n",port,errno), bad=1; return s; }
static int polled(int s,int what,int ms) { struct pollfd p={s,(short)what,0}; return poll(&p,1,ms)<0?-errno:p.revents; }
static long whole(int s,void *b,long n) { long k=0, r; while (k<n && (r=recv(s,(char *)b+k,n-k,0))>0) k+=r; return k; }
static int error(int s) { int e=-1; socklen_t l=sizeof e; getsockopt(s,SOL_SOCKET,SO_ERROR,&e,&l); return e; }
/* The pattern from byte `from` on, `n` of them, into s; how many went. */
static long pours(int s,long from,long n) { long k=0, r; while (k<n) { long p=(from+k)%(long)sizeof wave, m=(long)sizeof wave-p; if ((r=send(s,wave+p,m<n-k?m:n-k,MSG_NOSIGNAL))<=0) break; k+=r; } return k; }
/* Reads to the end; how many bytes were right in a row. */
static long drains(int s) { long k=0, r; while ((r=recv(s,in,sizeof in,0))>0) { for (long i=0;i<r;i++) if (in[i]!=wave[(k+i)%sizeof wave]) return -k-i-1; k+=r; } return r<0?-100000000-errno:k; }
/* Asks the neighbour for something. */
static const char *ask(const char *what) {
    static char b[600]; static int count; char q[200]; int s=udp(PEER,99); struct timeval t={3,0};
    setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t);
    snprintf(q,sizeof q,"%d.%d %s",getpid(),++count,what);
    for (int i=0;i<9;i++) { send(s,q,strlen(q),0); long n=recv(s,b,sizeof b-1,0); if (n>=0) { b[n]=0; close(s); return b; } }
    close(s);
    return "no answer";
}

static void address(void) { /* DHCP: the first call for a server was lost */
    struct ifreq q={0}; char l[200]; int s=socket(AF_INET,SOCK_DGRAM,0), way=0;
    strcpy(q.ifr_name,"eth0");
    for (long end=now()+15000; now()<end; nap(50)) if (!ioctl(s,SIOCGIFADDR,&q) && ((struct sockaddr_in *)(void *)&q.ifr_addr)->sin_addr.s_addr==inet_addr("10.9.8.2")) break;
    SAYS(inet_ntoa(((struct sockaddr_in *)(void *)&q.ifr_addr)->sin_addr),"10.9.8.2");
    IS(ioctl(s,SIOCGIFNETMASK,&q),0); SAYS(inet_ntoa(((struct sockaddr_in *)(void *)&q.ifr_addr)->sin_addr),"255.255.255.0");
    FILE *f=fopen("/proc/net/route","r"); while (f && fgets(l,sizeof l,f)) way+=!strncmp(l,"eth0\t00000000\t0108090A\t0003",27); IS(way,1);
}
static void datagrams(void) {
    static const int sizes[]={0,1,1000,1472,1473,2960,2961,8000,65507};
    int s=udp(PEER,7);
    for (unsigned i=0;i<sizeof sizes/sizeof *sizes;i++) {
        IS(send(s,wave+i,sizes[i],0),sizes[i]); IS(polled(s,POLLIN,5000),POLLIN);
        IS(recv(s,in,sizeof in,MSG_DONTWAIT),sizes[i]); IS(memcmp(in,wave+i,sizes[i]),0);
    }
    for (int i=0;i<50;i++) IS(send(s,wave+i,100+i,0),100+i);
    for (int i=0;i<50;i++) { IS(polled(s,POLLIN,3000),POLLIN); IS(recv(s,in,sizeof in,MSG_DONTWAIT),100+i); }
    FAILS(send(s,wave,65508,0),EMSGSIZE); CHECK(polled(s,POLLIN,100)==0);
    s=udp(PEER,13); IS(send(s,"right",5,0),5); IS(polled(s,POLLIN,3000),POLLIN); IS(recv(s,in,99,0),5); IS(memcmp(in,"RIGHT",5),0); /* (before it came one with a wrong checksum) */
    s=udp(PEER,5555); IS(send(s,"x",1,0),1); IS(polled(s,POLLIN,3000),POLLERR); FAILS(recv(s,in,9,0),ECONNREFUSED); FAILS(recv(s,in,9,MSG_DONTWAIT),EAGAIN);
    s=socket(AF_INET,SOCK_DGRAM,0); struct sockaddr_in a=at(PEER,5555); IS(sendto(s,"x",1,0,(void *)&a,sizeof a),1); IS(polled(s,POLLIN,300),0);
}
static int lookup(const char *name,struct in_addr *first) { /* how many addresses; -EAI_... */
    struct addrinfo h={.ai_family=AF_INET,.ai_socktype=SOCK_STREAM}, *l=0; int k=0, r=getaddrinfo(name,"7",&h,&l);
    if (r) return r;
    for (struct addrinfo *x=l;x;x=x->ai_next) if (!k++) *first=((struct sockaddr_in *)(void *)x->ai_addr)->sin_addr;
    freeaddrinfo(l);
    return k;
}
static void names(void) { /* the resolver: by datagrams, and by a connection when the answer is too long */
    struct in_addr a={0};
    IS(lookup("neighbour.test",&a),1); SAYS(inet_ntoa(a),PEER); IS(lookup("many.test",&a),30); IS(lookup("nobody.test",&a),EAI_NONAME);
}
static void silence(void) { /* nobody has that address: the others go on, and after three seconds it is known */
    int s=socket(AF_INET,SOCK_STREAM|SOCK_NONBLOCK,0), u=udp("10.9.8.77",7), k=0;
    long t=now();
    FAILS(calls(s,"10.9.8.77",80),EINPROGRESS); BETWEEN(now()-t,0,500);
    IS(send(u,"x",1,0),1);
    int e=udp(PEER,7); for (;polled(s,POLLOUT,0)==0 && now()-t<20000;k++) { send(e,"y",1,0); if (polled(e,POLLIN,1000)==POLLIN) recv(e,in,9,0); }
    BETWEEN(now()-t,1900,9000); CHECK(k>20); IS(error(s),EHOSTUNREACH);
    int n=0, ms=0; sscanf(ask("answers arps"),"%d %d",&n,&ms); BETWEEN(n,3,4); BETWEEN(ms,1500,5000);
    t=now(); s=socket(AF_INET,SOCK_STREAM,0); FAILS(calls(s,"10.9.8.77",80),EHOSTUNREACH); BETWEEN(now()-t,1900,9000);
}
static void late(void) { /* its answer comes after a second and a half: what waited goes then, in order */
    int s=udp("10.9.8.66",7); long t=now();
    for (int i=0;i<5;i++) IS(send(s,&"12345"[i],1,0),1);
    BETWEEN(now()-t,0,500);
    for (int i=0;i<5;i++) { IS(polled(s,POLLIN,5000),POLLIN); IS(recv(s,in,9,MSG_DONTWAIT),1); IS(in[0],'1'+i); }
    BETWEEN(now()-t,1400,6000);
}
static void calling(void) { /* connections as they should be, and none */
    int s=tcp(7), one=1; struct tcp_info i={0}; socklen_t l=sizeof i;
    IS(send(s,"hello",5,0),5); IS(whole(s,in,5),5); IS(memcmp(in,"hello",5),0);
    IS(getsockopt(s,IPPROTO_TCP,TCP_INFO,&i,&l),0); IS(i.tcpi_state,1); IS(i.tcpi_snd_mss,1448); IS(i.tcpi_options&7,7); BETWEEN(i.tcpi_rtt,1,900000); IS(i.tcpi_retrans,0);
    pid_t p=fork(); if (!p) _exit(pours(s,0,300000)!=300000 || shutdown(s,SHUT_WR)); /* one speaks, the other one listens */
    IS(drains(s),300000); int st; waitpid(p,&st,0); IS(st,0); IS(recv(s,in,9,0),0); close(s);
    s=tcp(7); setsockopt(s,IPPROTO_TCP,TCP_NODELAY,&one,sizeof one); for (int k=0;k<200;k++) if (send(s,wave+k,1+k%40,0)!=1+k%40 || whole(s,in,1+k%40)!=1+k%40 || memcmp(in,wave+k,1+k%40)) { CHECK(!"there and back"); break; } close(s);
    s=socket(AF_INET,SOCK_STREAM,0); FAILS(calls(s,PEER,1031),ECONNREFUSED); FAILS(calls(s,PEER,1031),ECONNREFUSED); /* and again with the same socket */ IS(calls(s,PEER,7),0); close(s);
    long t=now(); s=tcp(1025); BETWEEN(now()-t,1200,6000); IS(send(s,"late",4,0),4); IS(whole(s,in,4),4); close(s); /* its answer took longer than our patience */
    s=socket(AF_INET,SOCK_STREAM|SOCK_NONBLOCK,0); FAILS(calls(s,PEER,1032),EINPROGRESS); IS(polled(s,POLLOUT,3500),0); IS(error(s),0); close(s);
    int n=0, ms=0; sscanf(ask("answers syns"),"%d %d",&n,&ms); IS(n,4); BETWEEN(ms,2500,3900);              /* at 0, 1, 2 and 3 s (net.ipv4.tcp_syn_linear_timeouts) */
}
static long sinks(int port,long n) { /* the neighbour's count of what was right */
    char b[64]={0}; long got=-1, good=-1; int s=tcp(port);
    IS(pours(s,0,n),n); IS(shutdown(s,SHUT_WR),0); long r=whole(s,b,63);
    if (r<=0 || sscanf(b,"%ld %ld",&got,&good)!=2 || got!=n) printf("    of %ld bytes %ld arrived: \"%s\" errno %d\n",n,got,b,errno);
    close(s);
    return good;
}
static long takes(int port,long n) { char b[32]; int s=tcp(port); snprintf(b,sizeof b,"%ld\n",n); IS(send(s,b,strlen(b),0),(long)strlen(b)); long r=drains(s); close(s); return r; }
static void losses(void) { /* segments that do not arrive, or twice, or in another order; with and without what TCP has learnt since 1988 */
    IS(sinks(1002,1000000),1000000); IS(sinks(1003,300000),300000); IS(takes(1012,1000000),1000000); IS(takes(1013,300000),300000);
}
static void narrow(void) { /* small segments; a window that shuts and does not say when it is open again */
    long t=now(); IS(sinks(1004,100000),100000); IS(sinks(1005,10000),10000); BETWEEN(now()-t,1500,30000);
}
static void strange(void) {
    int s=tcp(1021), n=0; /* before each segment one with a wrong checksum */
    pid_t p=fork(); if (!p) _exit(pours(s,0,100000)!=100000 || shutdown(s,SHUT_WR)); IS(drains(s),100000); waitpid(p,0,0); close(s);
    /* resets and a SYN beside the point */
    s=tcp(1022); IS(send(s,"abc",3,0),3); IS(whole(s,in,3),3); IS(send(s,"r",1,0),1); IS(whole(s,in,2),2); IS(in[0],'r'); BETWEEN(in[1]-'0',1,2); IS(send(s,"abc",3,0),3); IS(whole(s,in,3),3);
    IS(send(s,"x",1,0),1); FAILS(recv(s,in,9,0),ECONNRESET); IS(recv(s,in,9,0),0); FAILS(send(s,"y",1,MSG_NOSIGNAL),EPIPE); close(s);
    /* the end, said again and again */
    s=tcp(1023); IS(send(s,"x",1,0),1); IS(recv(s,in,9,0),0); nap(500); sscanf(ask("answers fins"),"%d",&n); IS(n,3); close(s);
    s=tcp(1024); close(s); nap(400); sscanf(ask("answers lastfin"),"%d",&n); IS(n,1);
}
static void router(void) { /* a narrow way behind it, and a host that cannot be reached */
    int s=socket(AF_INET,SOCK_STREAM,0), one=1; struct timeval t={10,0}; setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t);
    IS(calls(s,"192.0.2.5",7),0); pid_t p=fork(); if (!p) _exit(pours(s,0,60000)!=60000 || shutdown(s,SHUT_WR)); IS(drains(s),60000); waitpid(p,0,0);
    struct tcp_info i={0}; socklen_t l=sizeof i; IS(getsockopt(s,IPPROTO_TCP,TCP_INFO,&i,&l),0); IS(i.tcpi_pmtu,600); IS(i.tcpi_snd_mss,548); close(s);
    int u=udp("192.0.2.5",7), m=0; l=sizeof m; IS(getsockopt(u,IPPROTO_IP,14 /* IP_MTU */,&m,&l),0); IS(m,600); IS(send(u,wave,2000,0),2000); IS(polled(u,POLLIN,3000),POLLIN); IS(recv(u,in,sizeof in,0),2000); IS(memcmp(in,wave,2000),0);
    s=socket(AF_INET,SOCK_STREAM,0); FAILS(calls(s,"192.0.2.6",7),EHOSTUNREACH);
    u=udp("192.0.2.6",7); IS(send(u,"x",1,0),1); nap(200); IS(error(u),0); IS(setsockopt(u,IPPROTO_IP,IP_RECVERR,&one,sizeof one),0); IS(send(u,"x",1,0),1); IS(polled(u,POLLIN,3000),POLLERR);
    char c[512]; struct sockaddr_in from; struct iovec v={in,99}; struct msghdr h={.msg_name=&from,.msg_namelen=sizeof from,.msg_iov=&v,.msg_iovlen=1,.msg_control=c,.msg_controllen=sizeof c};
    IS(recvmsg(u,&h,MSG_ERRQUEUE),1); struct cmsghdr *k=CMSG_FIRSTHDR(&h); CHECK(k);
    if (k) { struct sock_extended_err *e=(void *)CMSG_DATA(k); IS(e->ee_errno,EHOSTUNREACH); IS(e->ee_origin,SO_EE_ORIGIN_ICMP); IS(e->ee_type,3); IS(e->ee_code,1); SAYS(inet_ntoa(((struct sockaddr_in *)(void *)SO_EE_OFFENDER(e))->sin_addr),PEER); }
}
static void echo_server(int l) { /* one child for each */
    signal(SIGCHLD,SIG_IGN);
    for (;;) { int s=accept(l,0,0); if (s<0) continue; if (!fork()) { long n; while ((n=recv(s,in,sizeof in,0))>0) if (send(s,in,n,MSG_NOSIGNAL)!=n) _exit(1); _exit(0); } close(s); }
}
static void called(void) { /* from outside: pings, calls, ports where nobody is */
    char q[64]; int l=socket(AF_INET,SOCK_STREAM,0); struct sockaddr_in a=at("0.0.0.0",0); socklen_t n=sizeof a;
    IS(bind(l,(void *)&a,sizeof a),0); IS(listen(l,20),0); getsockname(l,(void *)&a,&n); int port=ntohs(a.sin_port);
    pid_t p=fork(); if (!p) echo_server(l);
    static const int sizes[]={0,1,56,1472,1473,8000,40000}; for (int i=0;i<7;i++) { sprintf(q,"ping %d",sizes[i]); SAYS(ask(q),"ok"); }
    SAYS(ask("pingall"),"ok"); SAYS(ask("arp"),"ok"); SAYS(ask("closed 4567"),"ok"); SAYS(ask("shut 4567"),"ok");
    sprintf(q,"call %d 1 10 whole",port); SAYS(ask(q),"ok"); sprintf(q,"call %d 1 200000 half",port); SAYS(ask(q),"ok"); sprintf(q,"call %d 15 20000 whole",port); SAYS(ask(q),"ok"); sprintf(q,"call %d 15 3000 half",port); SAYS(ask(q),"ok");
    SAYS(ask("call 4567 3 10 whole"),"3 of 3: refused"); SAYS(ask("noise"),"ok"); SAYS(ask("ping 56"),"ok");
    kill(p,SIGKILL); waitpid(p,0,0);
}
static void crowd(void) { /* sixty at once */
    static struct { int s; long out, in; } c[60]; struct pollfd p[60]; int left=60; const long size=20000; long end=now()+40000;
    for (int i=0;i<60;i++) { c[i].s=socket(AF_INET,SOCK_STREAM|SOCK_NONBLOCK,0); if (!calls(c[i].s,PEER,7) || errno!=EINPROGRESS) { CHECK(!"connect"); return; } }
    while (left && now()<end) {
        for (int i=0;i<60;i++) p[i]=(struct pollfd){c[i].s,(short)(POLLIN|(c[i].out<size?POLLOUT:0)),0};
        if (poll(p,60,1000)<0) break;
        for (int i=0;i<60;i++) {
            long r;
            if (c[i].s<0) continue;
            if (p[i].revents&POLLOUT && c[i].out<size && (r=send(c[i].s,wave+i+c[i].out,size-c[i].out<3000?size-c[i].out:3000,MSG_NOSIGNAL))>0) c[i].out+=r;
            if (p[i].revents&(POLLIN|POLLERR|POLLHUP) && (r=recv(c[i].s,in,sizeof in,0))!=0) {
                if (r<0 && errno==EAGAIN) continue;
                if (r<0 || memcmp(in,wave+i+c[i].in,r)) { CHECK(!"one of the crowd"); r=size; }
                if ((c[i].in+=r)>=size) { close(c[i].s); c[i].s=-1; left--; }
            }
        }
    }
    IS(left,0);
}
static void moved(void) { /* the neighbour has another card from now on: a connection goes on */
    int s=tcp(7); IS(send(s,"one",3,0),3); IS(whole(s,in,3),3); SAYS(ask("move"),"ok"); nap(100);
    IS(send(s,"two",3,0),3); IS(whole(s,in,3),3); IS(memcmp(in,"two",3),0); int t=tcp(7); IS(send(t,"new",3,0),3); IS(whole(t,in,3),3);
}
static void speed(void) { /* (only told, not judged) */
    long t=now(); IS(sinks(1001,8<<20),8<<20); long up=now()-t; t=now(); IS(takes(1011,8<<20),8<<20); long down=now()-t;
    printf("  8 MiB there: %ld ms, and back: %ld ms\n",up,down);
}

static const struct { const char *name; void (*f)(void); } cases[]={
    {"an address",address}, {"datagrams",datagrams}, {"names",names}, {"silence",silence}, {"a late neighbour",late}, {"calling",calling}, {"losses",losses},
    {"narrow",narrow}, {"strange",strange}, {"behind the router",router}, {"called",called}, {"a crowd",crowd}, {"it moves",moved}, {"speed",speed},
};
int main(int c,char **v) {
    int wrong=0, ran=0;
    setvbuf(stdout,0,_IOLBF,0);
    for (unsigned i=0;i<sizeof wave;i++) wave[i]=i*7+(i>>8)*13+(i>>16);
    for (unsigned k=0;k<sizeof cases/sizeof *cases;k++) {
        if (k && c>1 && !strstr(cases[k].name,v[1])) continue;
        fflush(stdout);
        long t=now();
        pid_t pid=fork();
        if (!pid) { alarm(60); cases[k].f(); fflush(stdout); _exit(bad); }
        int st=-1;
        waitpid(pid,&st,0);
        if (WIFSIGNALED(st)) printf("    WRONG ended by signal %d\n",WTERMSIG(st));
        printf("  %-18s %s (%ld ms)\n",cases[k].name,st?"WRONG":"ok",now()-t);
        wrong+=!!st; ran++;
    }
    printf("OUTSIDE %s cases=%d wrong=%d\n",wrong?"FAIL":"PASS",ran,wrong);
    return wrong!=0;
}
