/* Unix sockets beyond their names (that is sockfile): how many there can be, how much they hold,
 * what goes along with a message, who has written it, sockets that lie in the queues of sockets, and
 * calls that sleep and go on. The answers are those of Linux 6.12 (net/unix/af_unix.c, net/core/scm.c).
 *   courier [part of a name]                             Marker: COURIER PASS */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(t) do { if (!(t)) { printf("    WRONG line=%d errno=%d\n",__LINE__,errno); bad=1; } } while (0)
#define IS(got,want) do { errno=0; long g_=(long)(got), w_=(long)(want); if (g_!=w_) { \
    printf("    WRONG line=%d got=%ld want=%ld errno=%d\n",__LINE__,g_,w_,errno); bad=1; } } while (0)
#define FAILS(call,e) do { errno=0; long r_=(long)(call); if (r_!=-1 || errno!=(e)) { \
    printf("    WRONG line=%d rc=%ld errno=%d want=%d\n",__LINE__,r_,r_==-1?errno:0,(e)); bad=1; } } while (0)
#define NONE MSG_DONTWAIT
enum { INQ = 0x541B, OUTQ = 0x5411, PASSCRED = 16, STAMP = 29, STAMPNS = 35, PEEKOFF = 42, WHOLE = 36544, ROOM = 212992 };
static int bad, had;
static void counts(int s) { (void)s; ++had; }
static void on(int sig,int flags) { struct sigaction a={0}; a.sa_handler=counts; a.sa_flags=flags; sigaction(sig,&a,0); }
static void user(void) { if (setgid(1000) || setuid(1000)) { printf("    no user\n"); _exit(3); } }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return (double)t.tv_sec+(double)t.tv_nsec/1e9; }
static void nap(int ms) { struct timespec t={ms/1000,ms%1000*1000000L}; while (nanosleep(&t,&t)) {} }
static int asleep(pid_t p) { /* until it sleeps in a system call */
    char b[256];
    for (double end=now()+20;now()<end;sched_yield()) {
        snprintf(b,sizeof b,"/proc/%d/stat",p); int f=open(b,O_RDONLY); ssize_t n=read(f,b,sizeof b-1); close(f);
        b[n>0?n:0]=0; char *e=strrchr(b,')'); if (e && e[2]=='S') return 1; if (e && e[2]=='Z') return 0;
    }
    return 0;
}
static pid_t starts(void) { fflush(stdout); pid_t p=fork(); if (!p) { bad=0; had=0; alarm(40); } return p; }
static void ends(void) { fflush(stdout); _exit(bad); }
static int ended(pid_t p) { int st=-1; waitpid(p,&st,0); return st; }

static int option(int s,int o) { int v=-1; socklen_t n=sizeof v; return getsockopt(s,SOL_SOCKET,o,&v,&n)?-errno:v; }
static int sets(int s,int o,int v) { return setsockopt(s,SOL_SOCKET,o,&v,sizeof v); }
static int polls(int s,int what) { struct pollfd p={s,(short)what,0}; return poll(&p,1,0)<0?-errno:p.revents; }
static int polled(int s,int what,int ms) { struct pollfd p={s,(short)what,0}; return poll(&p,1,ms)<0?-errno:p.revents; }
static int queued(int s,int what) { int v=-1; return ioctl(s,(unsigned)what,&v)?-errno:v; }
static void pair(int type,int v[2]) { if (socketpair(AF_UNIX,type,0,v)) { printf("    no pair: %s\n",strerror(errno)); fflush(stdout); _exit(3); } }
static void shut(int v[2]) { close(v[0]); close(v[1]); }
static socklen_t name(struct sockaddr_un *a,const char *n) { memset(a,0,sizeof *a); a->sun_family=AF_UNIX; strcpy(a->sun_path+1,n); return (socklen_t)(offsetof(struct sockaddr_un,sun_path)+1+strlen(n)); }
static int binds(int s,const char *n) { struct sockaddr_un a={0}; return bind(s,(void *)&a,name(&a,n)); }
static int conn(int s,const char *n) { struct sockaddr_un a={0}; return connect(s,(void *)&a,name(&a,n)); }
static long to(int s,const char *n,const char *what,size_t len,int flags) { struct sockaddr_un a={0}; return sendto(s,what,len,flags,(void *)&a,name(&a,n)); }
static int sk(int type) { int s=socket(AF_UNIX,type,0); if (s<0) printf("    no socket: %s\n",strerror(errno)); return s; }
static void fills(char *b,size_t n,unsigned seed) { for (size_t i=0;i<n;++i) b[i]=(char)(i*131+(i>>8)+seed); }
static int filled(const char *b,size_t n,size_t at,unsigned seed) { for (size_t i=0;i<n;++i) if (b[i]!=(char)((at+i)*131+((at+i)>>8)+seed)) return 0; return 1; }

/* a message, and what comes along with it */
struct Got { long n; int flags, nfd, fd[256], told, stamp; size_t control; struct ucred who; long long when; char order[8]; };
static long gives(int s,const void *b,size_t n,const int *fd,int nfd,const struct ucred *who,int flags) {
    static char room[CMSG_SPACE(sizeof(int)*300)+CMSG_SPACE(sizeof(struct ucred))]; memset(room,0,sizeof room);
    struct iovec v={(void *)(uintptr_t)b,n}; struct msghdr m={0}; m.msg_iov=&v; m.msg_iovlen=1;
    char *at=room;
    if (who) { struct cmsghdr *h=(void *)at; h->cmsg_level=SOL_SOCKET; h->cmsg_type=SCM_CREDENTIALS; h->cmsg_len=CMSG_LEN(sizeof *who); memcpy(CMSG_DATA(h),who,sizeof *who); at+=CMSG_SPACE(sizeof *who); }
    if (nfd) { struct cmsghdr *h=(void *)at; h->cmsg_level=SOL_SOCKET; h->cmsg_type=SCM_RIGHTS; h->cmsg_len=CMSG_LEN(sizeof(int)*(size_t)nfd); memcpy(CMSG_DATA(h),fd,sizeof(int)*(size_t)nfd); at+=CMSG_SPACE(sizeof(int)*(size_t)nfd); }
    if (at!=room) { m.msg_control=room; m.msg_controllen=(size_t)(at-room); }
    return sendmsg(s,&m,flags);
}
static struct Got *gets_(int s,void *b,size_t n,size_t room,int flags) { /* `room`: for the control messages; more than there is: all */
    static struct Got g; static char c[4096] __attribute__((aligned(8)));
    memset(&g,0,sizeof g); memset(c,0,sizeof c);
    struct iovec v={b,n}; struct msghdr m={0}; m.msg_iov=&v; m.msg_iovlen=1; if (room) { m.msg_control=c; m.msg_controllen=room<sizeof c?room:sizeof c; }
    g.n=recvmsg(s,&m,flags); if (g.n<0) { g.n=-errno; return &g; }
    g.flags=m.msg_flags; g.control=m.msg_controllen;
    for (struct cmsghdr *h=CMSG_FIRSTHDR(&m);h;h=CMSG_NXTHDR(&m,h)) {
        if (h->cmsg_level!=SOL_SOCKET) continue;
        if (h->cmsg_type==SCM_RIGHTS) { g.nfd=(int)((h->cmsg_len-CMSG_LEN(0))/sizeof(int)); memcpy(g.fd,CMSG_DATA(h),sizeof(int)*(size_t)g.nfd); strcat(g.order,"r"); }
        else if (h->cmsg_type==SCM_CREDENTIALS) { memcpy(&g.who,CMSG_DATA(h),sizeof g.who); g.told=1; strcat(g.order,"c"); }
        else { long long t[2]; memcpy(t,CMSG_DATA(h),sizeof t); g.stamp=h->cmsg_type; g.when=t[0]*1000000000LL+t[1]*(h->cmsg_type==STAMP?1000:1); strcat(g.order,"t"); }
    }
    return &g;
}
static int one_fd(int s) { char c; struct Got *g=gets_(s,&c,1,~0ul,NONE); return g->n==1 && g->nfd==1 ? g->fd[0] : -1; }
static int same(int a,int b) { struct stat x,y; return !fstat(a,&x) && !fstat(b,&y) && x.st_dev==y.st_dev && x.st_ino==y.st_ino; }
static int sockets(void) { /* how many there are */
    int f=open("/proc/net/unix",O_RDONLY), n=-1; char b[4096]; ssize_t r;
    while ((r=read(f,b,sizeof b))>0) for (ssize_t i=0;i<r;++i) n+=b[i]=='\n';
    close(f); return n;
}
static int gone(int reader) { /* nobody has the other end of this pipe any more */
    char c; return polled(reader,POLLIN,3000)==POLLHUP && read(reader,&c,1)==0;
}
static void files(rlim_t n) { struct rlimit r; getrlimit(RLIMIT_NOFILE,&r); r.rlim_cur=n; if (r.rlim_max<n) r.rlim_max=n; IS(setrlimit(RLIMIT_NOFILE,&r),0); }

static void many(void) { /* there is no table that gets full */
    enum { N = 400 };
    static int v[N][2]; int was=sockets(), n=0; char b[8];
    files(1000);
    for (;n<N;++n) if (socketpair(AF_UNIX,n%3==0?SOCK_STREAM:n%3==1?SOCK_DGRAM:SOCK_SEQPACKET,0,v[n])) break;
    IS(n,N); IS(sockets(),was+2*n);
    for (int i=0;i<n;++i) if (write(v[i][0],&i,sizeof i)!=sizeof i) { CHECK(!"write"); break; }
    for (int i=n;i-->0;) { int x=-1; if (read(v[i][1],b,8)!=sizeof x || (memcpy(&x,b,sizeof x),x!=i)) { CHECK(!"read"); break; } }
    for (int i=0;i<n;++i) shut(v[i]);
    IS(sockets(),was);
}
static void large(void) { /* the longest message is as long as SO_SNDBUF says, and comes whole */
    static char b[300000], c[300000];
    for (int type=SOCK_DGRAM;type<=SOCK_SEQPACKET;type+=3) {
        int v[2]; pair(type,v); IS(option(v[0],SO_SNDBUF),ROOM); IS(option(v[0],SO_RCVBUF),ROOM);
        fills(b,sizeof b,7);
        for (unsigned k=0;k<5;++k) {
            static const size_t n[]={0,1025,16064,100000,ROOM-32};
            IS(send(v[0],b,n[k],NONE),n[k]); memset(c,0,sizeof c); IS(polls(v[1],POLLIN),POLLIN); IS(queued(v[1],INQ),n[k]); IS(recv(v[1],c,sizeof c,NONE),n[k]); CHECK(filled(c,n[k],0,7)); FAILS(recv(v[1],c,1,NONE),EAGAIN);
        }
        FAILS(send(v[0],b,ROOM-31,NONE),EMSGSIZE); IS(sets(v[0],SO_SNDBUF,10000),0); IS(option(v[0],SO_SNDBUF),20000); IS(send(v[0],b,19968,NONE),19968); IS(recv(v[1],c,100,NONE),100); FAILS(send(v[0],b,19969,NONE),EMSGSIZE);
        IS(sets(v[0],SO_SNDBUF,1),0); IS(option(v[0],SO_SNDBUF),4608); IS(sets(v[0],SO_SNDBUF,10000000),0); IS(option(v[0],SO_SNDBUF),2*ROOM); IS(sets(v[0],SO_SNDBUFFORCE,300000),0); IS(option(v[0],SO_SNDBUF),600000); IS(send(v[0],b,sizeof b,NONE),sizeof b); IS(recv(v[1],c,sizeof c,NONE),sizeof c);
        shut(v);
    }
}
static void holds(void) { /* how much a stream takes, and when there is room again: a message counts until its last byte is read */
    static char b[1<<20], c[WHOLE]; int v[2]; pair(SOCK_STREAM,v);
    fills(b,sizeof b,1);
    IS(polls(v[0],POLLOUT),POLLOUT); IS(send(v[0],b,sizeof b,NONE),6*WHOLE); FAILS(send(v[0],b,1,NONE),EAGAIN); IS(polls(v[0],POLLOUT),0); IS(queued(v[1],INQ),6*WHOLE); IS(queued(v[0],OUTQ),6*(WHOLE+576));
    IS(recv(v[1],c,WHOLE-1,MSG_WAITALL|NONE),WHOLE-1); CHECK(filled(c,WHOLE-1,0,1)); FAILS(send(v[0],b,1,NONE),EAGAIN); IS(recv(v[1],c,1,NONE),1);
    IS(polls(v[0],POLLOUT),0); IS(send(v[0],b,1,NONE),1); IS(queued(v[0],OUTQ),5*(WHOLE+576)+896);
    for (int i=1;i<5;++i) { IS(polls(v[0],POLLOUT),0); IS(recv(v[1],c,WHOLE,NONE),WHOLE); CHECK(filled(c,WHOLE,(size_t)i*WHOLE,1)); }
    IS(polls(v[0],POLLOUT),POLLOUT);
    shut(v); pair(SOCK_STREAM,v);
    IS(sets(v[0],SO_SNDBUF,1),0); IS(send(v[0],b,5000,NONE),2*2240); FAILS(send(v[0],b,1,NONE),EAGAIN); IS(recv(v[1],c,5000,NONE),2*2240); CHECK(filled(c,2*2240,0,1)); shut(v);
}
static void descriptors(void) { /* up to 253 in one message, all or none */
    int v[2], fd[300], p[2]; char c; static int own[300]; struct Got *g;
    files(1000);
    for (int type=SOCK_STREAM;type<=SOCK_SEQPACKET;type+=type==SOCK_STREAM?1:3) {
        pair(type,v); IS(pipe(p),0);
        for (int i=0;i<300;++i) fd[i]=p[i&1];
        IS(gives(v[0],"x",1,fd,253,0,NONE),1); FAILS(gives(v[0],"x",1,fd,254,0,NONE),EINVAL); fd[5]=999; FAILS(gives(v[0],"x",1,fd,10,0,NONE),EBADF);
        g=gets_(v[1],&c,1,~0ul,NONE); IS(g->n,1); IS(g->nfd,253); IS(g->flags&~MSG_CMSG_CLOEXEC,0); IS(g->control,CMSG_SPACE(253*sizeof(int))); memcpy(own,g->fd,sizeof g->fd);
        for (int i=0;i<g->nfd;++i) if (!same(own[i],p[i&1])) { CHECK(!"another file"); break; }
        for (int i=0;i<253;++i) close(own[i]);
        FAILS(recv(v[1],&c,1,NONE),EAGAIN); /* (what failed has left nothing) */
        /* one open file: its position is shared, the numbers' flags are not */
        char t[]="/tmp/courierXXXXXX"; int f=mkostemp(t,O_CLOEXEC); unlink(t); IS(write(f,"abcdef",6),6); IS(lseek(f,1,SEEK_SET),1);
        IS(gives(v[0],"x",1,&f,1,0,NONE),1); IS(gives(v[0],"y",1,&f,1,0,NONE),1); int a=one_fd(v[1]); IS(fcntl(a,F_GETFD),0); IS(read(a,&c,1),1); IS(c,'b'); IS(lseek(f,0,SEEK_CUR),2);
        g=gets_(v[1],&c,1,~0ul,NONE|MSG_CMSG_CLOEXEC); IS(g->nfd,1); IS(fcntl(g->fd[0],F_GETFD),FD_CLOEXEC); close(g->fd[0]); close(a); close(f); close(p[0]); close(p[1]); shut(v);
    }
}
static void some_room(void) { /* as many as there is room for; the others are closed, and MSG_CTRUNC says so */
    static const struct { size_t room; int get; size_t told; int cut; } all[]={{0,0,0,1},{8,0,0,1},{16,0,0,1},{19,0,0,1},{20,1,20,1},{23,1,23,1},{24,2,24,0},{100,2,24,0}};
    for (unsigned i=0;i<sizeof all/sizeof *all;++i) {
        int v[2], p[2]; char c; pair(SOCK_DGRAM,v); IS(pipe(p),0); int two[2]={p[0],p[1]};
        IS(gives(v[0],"x",1,two,2,0,NONE),1); close(p[1]); struct Got *g=gets_(v[1],&c,1,all[i].room,NONE); IS(g->n,1); IS(g->nfd,all[i].get); IS(g->control,all[i].told); IS(g->flags,all[i].cut?MSG_CTRUNC:0);
        if (all[i].get<2) CHECK(gone(p[0])); else { CHECK(same(g->fd[1],p[0])); close(g->fd[1]); }
        if (all[i].get) { CHECK(same(g->fd[0],p[0])); close(g->fd[0]); }
        close(p[0]); shut(v);
    }
    int v[2], p[2]; char c[8]; pair(SOCK_STREAM,v); IS(pipe(p),0); IS(gives(v[0],"ab",2,&p[1],1,0,NONE),2); close(p[1]); IS(polls(p[0],POLLIN),0); IS(read(v[1],c,1),1); CHECK(gone(p[0])); IS(read(v[1],c,8),1); close(p[0]); shut(v);
}
static void with_its_bytes(void) { /* they come with the first byte of their message, and it is the last one that is read */
    int v[2], p[2], a[2]; char c[100]; struct Got *g; pair(SOCK_STREAM,v); IS(pipe(p),0);
    IS(send(v[0],"aa",2,0),2); IS(gives(v[0],"bb",2,&p[0],1,0,0),2); IS(gives(v[0],"cc",2,&p[1],1,0,0),2); IS(send(v[0],"dd",2,0),2);
    g=gets_(v[1],c,100,~0ul,NONE|MSG_PEEK); IS(g->n,4); IS(g->nfd,1); CHECK(!memcmp(c,"aabb",4)); a[0]=g->fd[0]; CHECK(same(a[0],p[0])); close(a[0]);
    g=gets_(v[1],c,3,~0ul,NONE); IS(g->n,3); IS(g->nfd,1); CHECK(same(g->fd[0],p[0])); close(g->fd[0]);
    g=gets_(v[1],c,100,~0ul,NONE|MSG_WAITALL); IS(g->n,3); IS(g->nfd,1); CHECK(!memcmp(c,"bcc",3)); CHECK(same(g->fd[0],p[1])); close(g->fd[0]);
    g=gets_(v[1],c,100,~0ul,NONE); IS(g->n,2); IS(g->nfd,0); IS(g->control,0); CHECK(!memcmp(c,"dd",2)); close(p[0]); close(p[1]); shut(v);
}
static void who(void) { /* SO_PASSCRED: who has written it */
    int v[2]; char c[100]; struct Got *g; pid_t p; struct ucred u;
    for (int type=SOCK_STREAM;type<=SOCK_SEQPACKET;type+=type==SOCK_STREAM?1:3) {
        pair(type,v); IS(option(v[1],PASSCRED),0); IS(write(v[0],"0",1),1); g=gets_(v[1],c,100,~0ul,NONE); IS(g->n,1); IS(g->told,0); IS(g->control,0);
        IS(sets(v[1],PASSCRED,1),0); IS(option(v[1],PASSCRED),1); IS(write(v[0],"1",1),1); g=gets_(v[1],c,100,~0ul,NONE); IS(g->n,1); IS(g->told,1); IS(g->who.pid,getpid()); IS(g->who.uid,0); IS(g->who.gid,0); IS(g->control,CMSG_SPACE(12)); IS(g->flags,0);
        if (!(p=starts())) { user(); IS(write(v[0],"2",1),1); ends(); } IS(ended(p),0);
        IS(write(v[0],"3",1),1); g=gets_(v[1],c,100,~0ul,NONE); IS(g->n,1); IS(c[0],'2'); IS(g->who.pid,p); IS(g->who.uid,1000); IS(g->who.gid,1000); /* (on a stream too: the next one is another's) */
        g=gets_(v[1],c,100,0,NONE); IS(g->n,1); IS(c[0],'3'); IS(g->told,0); IS(g->flags,MSG_CTRUNC);
        /* one may say it oneself, if it is so, or if one is root */
        u.pid=1; u.uid=77; u.gid=78; IS(gives(v[0],"4",1,0,0,&u,0),1); g=gets_(v[1],c,100,~0ul,NONE); IS(g->who.pid,1); IS(g->who.uid,77); IS(g->who.gid,78); u.pid=99999; FAILS(gives(v[0],"5",1,0,0,&u,NONE),ESRCH);
        if (!(p=starts())) {
            user(); u.pid=getpid(); u.uid=1000; u.gid=1000; IS(gives(v[0],"6",1,0,0,&u,0),1); u.pid=1; FAILS(gives(v[0],"7",1,0,0,&u,NONE),EPERM); u.pid=getpid(); u.uid=0; FAILS(gives(v[0],"7",1,0,0,&u,NONE),EPERM); u.uid=1000; u.gid=0; FAILS(gives(v[0],"7",1,0,0,&u,NONE),EPERM); ends();
        } IS(ended(p),0); g=gets_(v[1],c,100,~0ul,NONE); IS(g->n,1); IS(g->who.pid,p); IS(g->who.uid,1000);
        if (type!=SOCK_DGRAM) { close(v[0]); g=gets_(v[1],c,100,~0ul,NONE); IS(g->n,0); IS(g->told,type==SOCK_STREAM); IS(g->who.pid,0); close(v[1]); } else shut(v);
    }
    /* what is said without being asked for is told to nobody, and writers are not told apart then */
    pair(SOCK_STREAM,v); u.pid=1; u.uid=u.gid=0; IS(gives(v[0],"a",1,0,0,&u,0),1); IS(write(v[0],"b",1),1); g=gets_(v[1],c,100,~0ul,NONE); IS(g->n,2); IS(g->told,0); shut(v);
    /* who accepts has it from who listens, and is told who wrote before that */
    int l=sk(SOCK_STREAM), s=sk(SOCK_STREAM); IS(binds(l,"courier-who"),0); IS(listen(l,1),0); IS(conn(s,"courier-who"),0); IS(write(s,"x",1),1); IS(sets(l,PASSCRED,1),0); int a=accept(l,0,0); IS(option(a,PASSCRED),1); g=gets_(a,c,1,~0ul,NONE); IS(g->n,1); IS(g->who.pid,getpid()); close(a); close(l); close(s);
}
static void when(void) { /* SO_TIMESTAMP, SO_TIMESTAMPNS: when it was sent. And the order of all that comes along. */
    int v[2], p[2]; char c; struct Got *g; pair(SOCK_DGRAM,v); IS(pipe(p),0);
    for (int as=STAMP;as<=STAMPNS;as+=STAMPNS-STAMP) {
        struct timespec a,b; IS(sets(v[1],as,1),0); IS(option(v[1],as),1); IS(sets(v[1],PASSCRED,1),0);
        clock_gettime(CLOCK_REALTIME,&a); IS(gives(v[0],"x",1,p,1,0,0),1); clock_gettime(CLOCK_REALTIME,&b); nap(30);
        g=gets_(v[1],&c,1,~0ul,NONE); IS(g->n,1); IS(g->stamp,as); CHECK(!strcmp(g->order,"tcr"));
        long long from=a.tv_sec*1000000000LL+a.tv_nsec-(as==STAMP?1000:0), till=b.tv_sec*1000000000LL+b.tv_nsec; if (g->when<from || g->when>till) { printf("    WRONG %lld is not between %lld and %lld\n",g->when,from,till); bad=1; }
        close(g->fd[0]);
        g=gets_(v[1],&c,1,~0ul,NONE); IS(g->n,-EAGAIN);
    }
    IS(sets(v[1],STAMPNS,0),0); IS(sets(v[1],PASSCRED,0),0); IS(send(v[0],"x",1,0),1); g=gets_(v[1],&c,1,~0ul,NONE); IS(g->control,0); close(p[0]); close(p[1]); shut(v);
}
static int called(int s,char *n) { struct sockaddr_un a; socklen_t len=sizeof a; memset(&a,0,sizeof a); if (getsockname(s,(void *)&a,&len)) return -1; memcpy(n,a.sun_path,16); return (int)len; }
static int given(const char *n) { if (n[0]) return 0; for (int i=1;i<6;++i) if (!strchr("0123456789abcdef",n[i]) || !n[i]) return 0; return 1; }
static void no_name(void) { /* a name that nobody has asked for: five digits, another one for each */
    char n[2][108]={{0}}, c[8]; sa_family_t f=AF_UNIX; struct sockaddr_un a; socklen_t len;
    int s=sk(SOCK_DGRAM), t=sk(SOCK_DGRAM); IS(called(s,n[0]),2); IS(bind(s,(void *)&f,sizeof f),0); IS(called(s,n[0]),8); CHECK(given(n[0])); IS(bind(t,(void *)&f,sizeof f),0); IS(called(t,n[1]),8); CHECK(given(n[1]) && memcmp(n[0],n[1],6));
    IS(bind(s,(void *)&f,sizeof f),0); IS(called(s,n[1]),8); CHECK(!memcmp(n[0],n[1],6)); IS(to(t,n[0]+1,"hi",2,NONE),2); IS(recv(s,c,8,NONE),2); close(t);
    t=sk(SOCK_DGRAM); IS(to(t,n[0]+1,"hi",2,NONE),2); len=sizeof a; IS(recvfrom(s,c,8,NONE,(void *)&a,&len),2); IS(len,0); IS(called(t,n[1]),2);
    IS(sets(t,PASSCRED,1),0); IS(to(t,n[0]+1,"hi",2,NONE),2); IS(called(t,n[1]),8); len=sizeof a; memset(&a,0,sizeof a); IS(recvfrom(s,c,8,NONE,(void *)&a,&len),2); IS(len,8); CHECK(given(n[1]) && !memcmp(a.sun_path,n[1],6)); close(t); close(s);
    s=sk(SOCK_STREAM); IS(binds(s,"courier-n"),0); IS(listen(s,1),0); t=sk(SOCK_STREAM); IS(sets(t,PASSCRED,1),0); IS(conn(t,"courier-n"),0); IS(called(t,n[0]),8); CHECK(given(n[0])); close(t); close(s);
}
static void full_queue(void) { /* eleven datagrams wait in front of a socket; then the senders do */
    char c[8]; int r=sk(SOCK_DGRAM), s=sk(SOCK_DGRAM), t=sk(SOCK_DGRAM), n=0; pid_t p;
    IS(binds(r,"courier-q"),0); IS(conn(s,"courier-q"),0); while (n<100 && send(s,"x",1,NONE)==1) ++n; int why=errno; IS(why,EAGAIN); IS(n,11);
    FAILS(to(t,"courier-q","x",1,NONE),EAGAIN); IS(polls(s,POLLOUT),0); IS(polls(t,POLLOUT),POLLOUT); /* (nobody knows where t wants to go) */
    int e=epoll_create1(0); struct epoll_event ev={.events=EPOLLOUT|EPOLLET}, got; IS(epoll_ctl(e,EPOLL_CTL_ADD,s,&ev),0); IS(epoll_wait(e,&got,1,0),0);
    IS(recv(r,c,8,NONE),1); IS(epoll_wait(e,&got,1,2000),1); IS(got.events,EPOLLOUT); IS(polls(s,POLLOUT),POLLOUT); IS(send(s,"x",1,NONE),1); close(e);
    if (!(p=starts())) { IS(to(t,"courier-q","late",4,0),4); ends(); } CHECK(asleep(p)); for (int i=0;i<11;++i) IS(recv(r,c,8,NONE),1); IS(polled(r,POLLIN,3000),POLLIN); IS(recv(r,c,8,NONE),4); IS(ended(p),0);
    /* what one says to a socket that hears only this one, or to itself, has no such limit */
    IS(binds(s,"courier-s"),0); IS(conn(r,"courier-s"),0); for (n=0;n<100 && send(s,"x",1,NONE)==1;) ++n; IS(n,100); FAILS(to(t,"courier-q","x",1,NONE),EPERM); while (recv(r,c,8,NONE)==1) --n; IS(n,0);
    IS(binds(t,"courier-t"),0); IS(conn(t,"courier-t"),0); while (n<50 && send(t,"x",1,NONE)==1) ++n; IS(n,50);
    /* the one who waits hears that the other has gone */
    int u=sk(SOCK_DGRAM); IS(binds(u,"courier-u"),0); for (int i=0;i<11;++i) IS(to(s,"courier-u","x",1,NONE)<0?errno:0,0); int w=sk(SOCK_DGRAM); IS(conn(w,"courier-u"),0);
    if (!(p=starts())) { close(u); FAILS(send(w,"x",1,0),ECONNREFUSED); FAILS(send(w,"x",1,0),ENOTCONN); ends(); } CHECK(asleep(p)); close(u); IS(ended(p),0); close(w); close(r); close(s); close(t);
}
static void full_backlog(void) { /* listen(n) lets n + 1 wait */
    int l=sk(SOCK_STREAM), s[8]; pid_t p; IS(binds(l,"courier-b"),0); IS(listen(l,2),0);
    for (int i=0;i<8;++i) s[i]=sk(SOCK_STREAM|SOCK_NONBLOCK);
    for (int i=0;i<3;++i) IS(conn(s[i],"courier-b"),0);
    FAILS(conn(s[3],"courier-b"),EAGAIN); int a=accept(l,0,0); CHECK(a>=0); close(a); IS(conn(s[3],"courier-b"),0);
    for (int i=4;i<8;++i) fcntl(s[i],F_SETFL,0);
    if (!(p=starts())) { IS(conn(s[4],"courier-b"),0); ends(); } CHECK(asleep(p)); a=accept(l,0,0); close(a); IS(ended(p),0);
    if (!(p=starts())) { IS(conn(s[5],"courier-b"),0); ends(); } CHECK(asleep(p)); IS(listen(l,3),0); IS(ended(p),0);
    struct timeval t={0,200000}; IS(setsockopt(s[6],SOL_SOCKET,SO_SNDTIMEO,&t,sizeof t),0); double b=now(); FAILS(conn(s[6],"courier-b"),EAGAIN); b=now()-b; CHECK(b>0.19 && b<2);
    if (!(p=starts())) { on(SIGUSR1,0); FAILS(conn(s[7],"courier-b"),EINTR); IS(had,1); ends(); } CHECK(asleep(p)); kill(p,SIGUSR1); IS(ended(p),0);
    if (!(p=starts())) { close(l); FAILS(conn(s[7],"courier-b"),ECONNREFUSED); ends(); } CHECK(asleep(p)); close(l); IS(ended(p),0);
    for (int i=0;i<8;++i) close(s[i]);
    l=sk(SOCK_SEQPACKET); IS(binds(l,"courier-c"),0); IS(listen(l,0),0); s[0]=sk(SOCK_SEQPACKET|SOCK_NONBLOCK); s[1]=sk(SOCK_SEQPACKET|SOCK_NONBLOCK); IS(conn(s[0],"courier-c"),0); FAILS(conn(s[1],"courier-c"),EAGAIN); close(s[0]); close(s[1]); close(l);
}
static void in_itself(void) { /* sockets that only hold each other are collected, and what lies in them */
    int was=sockets(), v[2], w[2], p[2], x;
    IS(pipe(p),0); pair(SOCK_DGRAM,v); IS(gives(v[0],"b",1,&v[1],1,0,0),1); IS(gives(v[0],"p",1,&p[1],1,0,0),1); close(p[1]); close(v[0]); IS(polls(p[0],POLLIN),0); close(v[1]); CHECK(gone(p[0])); close(p[0]); IS(sockets(),was); /* in its own queue */
    IS(pipe(p),0); pair(SOCK_STREAM,v); pair(SOCK_SEQPACKET,w); IS(gives(v[0],"w",1,&w[1],1,0,0),1); IS(gives(w[0],"v",1,&v[1],1,0,0),1); IS(gives(w[0],"p",1,&p[1],1,0,0),1); close(p[1]); close(v[0]); close(w[0]); close(v[1]); IS(polls(p[0],POLLIN),0); close(w[1]); CHECK(gone(p[0])); close(p[0]); IS(sockets(),was); /* in each other's */
    int l=sk(SOCK_STREAM), c=sk(SOCK_STREAM); IS(pipe(p),0); IS(binds(l,"courier-l"),0); IS(listen(l,1),0); IS(conn(c,"courier-l"),0); IS(gives(c,"l",1,&l,1,0,0),1); IS(gives(c,"p",1,&p[1],1,0,0),1); close(p[1]); close(c); IS(polls(p[0],POLLIN),0); close(l); CHECK(gone(p[0])); close(p[0]); IS(sockets(),was); /* in one that waits to be accepted there */
    /* what somebody can still get at stays, however far away it is */
    pair(SOCK_DGRAM,v); pair(SOCK_DGRAM,w); IS(send(w[0],"deep",4,0),4); IS(gives(w[0],"w",1,&w[1],1,0,0),1); IS(gives(v[0],"w",1,&w[1],1,0,0),1); shut(w); char b[8]={0}; x=one_fd(v[1]); CHECK(x>=0); IS(recv(x,b,8,NONE),4); CHECK(!strcmp(b,"deep")); int y=one_fd(x); CHECK(same(x,y)); close(x); close(y); shut(v); IS(sockets(),was);
}
static void on_the_way(void) { /* an ordinary user has no more descriptors on their way than RLIMIT_NOFILE */
    int v[2], n=0; char c; pair(SOCK_DGRAM,v); pid_t p;
    if (!(p=starts())) {
        files(20); user(); int f=v[0]; while (n<100 && gives(v[0],"x",1,&f,1,0,NONE)==1) ++n;
        int why=errno; IS(why,ETOOMANYREFS); IS(n,21); IS(send(v[0],"x",1,NONE),1); struct Got *g=gets_(v[1],&c,1,~0ul,NONE); IS(g->nfd,1); close(g->fd[0]); IS(gives(v[0],"x",1,&f,1,0,NONE),1); FAILS(gives(v[0],"x",1,&f,1,0,NONE),ETOOMANYREFS); ends();
    } IS(ended(p),0);
    if (!(p=starts())) { files(20); for (n=0;n<50 && gives(v[0],"x",1,&v[0],1,0,NONE)==1;) ++n; IS(n,50); ends(); } IS(ended(p),0); shut(v);
}
static void looks(void) { /* SO_PEEK_OFF: where the next look begins */
    int v[2]; char c[16]={0}; pair(SOCK_STREAM,v); IS(option(v[1],PEEKOFF),-1); IS(send(v[0],"abc",3,0),3); IS(send(v[0],"defgh",5,0),5);
    IS(recv(v[1],c,2,NONE|MSG_PEEK),2); IS(recv(v[1],c,2,NONE|MSG_PEEK),2); CHECK(!memcmp(c,"ab",2)); IS(sets(v[1],PEEKOFF,1),0); IS(recv(v[1],c,3,NONE|MSG_PEEK),3); CHECK(!memcmp(c,"bcd",3)); IS(option(v[1],PEEKOFF),4); IS(recv(v[1],c,2,NONE),2); CHECK(!memcmp(c,"ab",2)); IS(option(v[1],PEEKOFF),2);
    IS(recv(v[1],c,16,NONE|MSG_PEEK),4); CHECK(!memcmp(c,"efgh",4)); FAILS(recv(v[1],c,16,NONE|MSG_PEEK),EAGAIN); IS(recv(v[1],c,16,NONE),6); IS(option(v[1],PEEKOFF),0); shut(v);
    pair(SOCK_DGRAM,v); IS(send(v[0],"abc",3,0),3); IS(send(v[0],"defgh",5,0),5); IS(sets(v[1],PEEKOFF,0),0); IS(recv(v[1],c,2,NONE|MSG_PEEK),2); IS(recv(v[1],c,2,NONE|MSG_PEEK),1); CHECK(c[0]=='c'); IS(recv(v[1],c,3,NONE|MSG_PEEK|MSG_TRUNC),5); CHECK(!memcmp(c,"def",3)); IS(recv(v[1],c,16,NONE),3); IS(option(v[1],PEEKOFF),3); IS(recv(v[1],c,16,NONE|MSG_PEEK),2); CHECK(!memcmp(c,"gh",2)); shut(v);
}
static void enough(void) { /* SO_RCVLOWAT, MSG_WAITALL: how much a call waits for */
    int v[2]; char c[64]; pid_t p;
    for (int k=0;k<2;++k) {
        pair(SOCK_STREAM,v); const int f=k?MSG_WAITALL:0; if (!k) IS(sets(v[1],SO_RCVLOWAT,10),0);
        IS(send(v[0],"0123",4,0),4); IS(polls(v[1],POLLIN),POLLIN); /* (poll() knows nothing of it) */ IS(recv(v[1],c,2,k?f:0),2); 
        if (!(p=starts())) { IS(recv(v[1],c,10,f),10); CHECK(!memcmp(c,"23456789ab",10)); ends(); } CHECK(asleep(p)); IS(send(v[0],"456",3,0),3); nap(50); IS(waitpid(p,0,WNOHANG),0); IS(send(v[0],"789ab",5,0),5); IS(ended(p),0);
        IS(send(v[0],"xyz",3,0),3); IS(recv(v[1],c,20,f|NONE),3); FAILS(recv(v[1],c,20,f|NONE),EAGAIN);
        if (!(p=starts())) { on(SIGUSR1,k?SA_RESTART:0); IS(recv(v[1],c,20,f),3); IS(had,1); ends(); } IS(send(v[0],"xyz",3,0),3); nap(30); CHECK(asleep(p)); kill(p,SIGUSR1); IS(ended(p),0);
        if (!(p=starts())) { close(v[0]); IS(recv(v[1],c,20,f),3); IS(recv(v[1],c,20,f),0); ends(); } IS(send(v[0],"xyz",3,0),3); nap(30); CHECK(asleep(p)); close(v[0]); IS(ended(p),0); close(v[1]);
    }
    pair(SOCK_STREAM,v); FAILS(recv(v[1],c,0,NONE),EAGAIN); IS(send(v[0],"x",1,0),1); IS(recv(v[1],c,0,NONE),0); IS(read(v[1],c,0),0); IS(recv(v[1],c,1,NONE),1); shut(v);
}
static void long_write(void) { /* ten megabytes in one call, and what a signal leaves of one */
    enum { N = 10<<20 }; int v[2]; pid_t p; char *b=mmap(0,N,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0); CHECK(b!=MAP_FAILED); fills(b,N,3); pair(SOCK_STREAM,v);
    if (!(p=starts())) {
        static char c[100000]; size_t at=0; close(v[0]);
        for (size_t want=1;;want=(want*7+1)%sizeof c) { ssize_t n=read(v[1],c,want+1); if (n<=0) { IS(n,0); break; } if (!filled(c,(size_t)n,at,3)) { printf("    WRONG other bytes at %zu\n",at); bad=1; break; } at+=(size_t)n; }
        IS(at,N); ends();
    }
    close(v[1]); IS(write(v[0],b,N),N); close(v[0]); IS(ended(p),0);
    pair(SOCK_STREAM,v); if (!(p=starts())) { on(SIGUSR1,SA_RESTART); long n=write(v[0],b,N); IS(had,1); IS(n,6*WHOLE); ends(); } CHECK(asleep(p)); kill(p,SIGUSR1); IS(ended(p),0); IS(queued(v[1],INQ),6*WHOLE); shut(v);
    /* and in one that has been stopped in the middle */
    pair(SOCK_STREAM,v); if (!(p=starts())) { setpgid(0,0); close(v[1]); IS(write(v[0],b,1<<20),1<<20); ends(); } CHECK(asleep(p)); kill(p,SIGSTOP); int st; waitpid(p,&st,WUNTRACED); CHECK(WIFSTOPPED(st)); kill(p,SIGCONT); close(v[0]);
    static char c[70000]; size_t at=0; for (ssize_t n;(n=read(v[1],c,sizeof c))>0;at+=(size_t)n) if (!filled(c,(size_t)n,at,3)) { printf("    WRONG other bytes at %zu\n",at); bad=1; break; } IS(at,1<<20); IS(ended(p),0); close(v[1]);
}
static void once(void) { /* a message whose sender has slept goes once, with what comes along */
    static char b[1<<20], c[WHOLE]; int v[2], q[2]; pid_t p; struct Got *g; pair(SOCK_STREAM,v); IS(pipe(q),0); IS(send(v[0],b,sizeof b,NONE),6*WHOLE);
    if (!(p=starts())) { IS(gives(v[0],"tail",4,&q[1],1,0,0),4); ends(); } CHECK(asleep(p)); kill(p,SIGSTOP); waitpid(p,0,WUNTRACED); kill(p,SIGCONT); CHECK(asleep(p)); close(q[1]);
    for (int i=0;i<6;++i) IS(recv(v[1],c,WHOLE,MSG_WAITALL),WHOLE);
    g=gets_(v[1],c,100,~0ul,0); IS(g->n,4); IS(g->nfd,1); IS(ended(p),0); FAILS(recv(v[1],c,1,NONE),EAGAIN); IS(polls(q[0],POLLIN),0); close(g->fd[0]); CHECK(gone(q[0])); close(q[0]); shut(v);
    int r=sk(SOCK_DGRAM), s=sk(SOCK_DGRAM); IS(pipe(q),0); IS(binds(r,"courier-o"),0); for (int i=0;i<11;++i) IS(to(s,"courier-o","x",1,NONE),1); IS(conn(s,"courier-o"),0);
    if (!(p=starts())) { on(SIGUSR1,SA_RESTART); IS(gives(s,"tail",4,&q[1],1,0,0),4); IS(had,1); ends(); } CHECK(asleep(p)); kill(p,SIGUSR1); nap(30); CHECK(asleep(p)); close(q[1]); for (int i=0;i<11;++i) IS(recv(r,c,8,NONE),1);
    g=gets_(r,c,100,~0ul,0); IS(g->n,4); IS(g->nfd,1); IS(ended(p),0); FAILS(recv(r,c,1,NONE),EAGAIN); close(g->fd[0]); CHECK(gone(q[0])); close(q[0]);
    /* one that gives up takes it along */
    IS(pipe(q),0); for (int i=0;i<11;++i) IS(send(s,"x",1,NONE),1); if (!(p=starts())) { on(SIGUSR1,0); FAILS(gives(s,"tail",4,&q[1],1,0,0),EINTR); close(q[1]); CHECK(gone(q[0])); ends(); } CHECK(asleep(p)); close(q[1]); kill(p,SIGUSR1); IS(ended(p),0); CHECK(gone(q[0])); close(q[0]);
    IS(pipe(q),0); if (!(p=starts())) { gives(s,"tail",4,&q[1],1,0,0); ends(); } CHECK(asleep(p)); close(q[1]); kill(p,SIGKILL); ended(p); CHECK(gone(q[0])); close(q[0]); close(r); close(s);
}
static void hangs_up(void) { /* what who writes is told, and that nobody dies of a datagram */
    int v[2]; char c[8]; on(SIGPIPE,0);
    for (int type=SOCK_STREAM;type<=SOCK_SEQPACKET;type+=4) {
        const int dies=type==SOCK_STREAM; had=0;
        pair(type,v); IS(send(v[0],"x",1,0),1); close(v[1]); IS(polls(v[0],POLLIN|POLLOUT),POLLIN|POLLOUT|POLLERR|POLLHUP); FAILS(send(v[0],"x",1,0),dies?EPIPE:ECONNRESET); IS(had,dies); FAILS(send(v[0],"x",1,0),EPIPE); IS(had,2*dies); FAILS(send(v[0],"x",1,MSG_NOSIGNAL),EPIPE); IS(had,2*dies); close(v[0]);
        pair(type,v); IS(send(v[1],"bye",3,0),3); IS(shutdown(v[1],SHUT_WR),0); IS(polls(v[0],POLLIN|POLLOUT|POLLRDHUP),POLLIN|POLLOUT|POLLRDHUP); IS(recv(v[0],c,8,0),3); IS(recv(v[0],c,8,0),0); IS(send(v[0],"ok",2,0),2); IS(recv(v[1],c,8,0),2); had=0; FAILS(send(v[1],"x",1,0),EPIPE); IS(had,dies); shut(v);
    }
}
static void in_numbers(void) { /* what /proc says */
    char b[4096]; int v[2], p[2]; pair(SOCK_DGRAM,v); IS(pipe(p),0); IS(gives(v[0],"x",1,p,2,0,0),1); IS(gives(v[0],"x",1,p,1,0,0),1);
    snprintf(b,64,"/proc/self/fdinfo/%d",v[1]); int f=open(b,O_RDONLY); ssize_t n=read(f,b,sizeof b-1); close(f); b[n>0?n:0]=0; CHECK(strstr(b,"\nscm_fds:\t3\n") || strstr(b,"\nscm_fds: 3\n")); if (bad) printf("    %s\n",b);
    f=open("/proc/sys/net/unix/max_dgram_qlen",O_RDONLY); n=read(f,b,8); close(f); IS(n,3); CHECK(!memcmp(b,"10\n",3));
    struct stat s; IS(fstat(v[0],&s),0); IS(s.st_mode&S_IFMT,S_IFSOCK); snprintf(b+2000,64," %lu\n",(unsigned long)s.st_ino); f=open("/proc/net/unix",O_RDONLY); int seen=0; char *all=malloc(1<<20); size_t at=0; while ((n=read(f,all+at,(1<<20)-1-at))>0) at+=(size_t)n; all[at]=0; close(f); seen=strstr(all,b+2000)!=0; IS(seen,1); free(all);
    uint64_t k[2]={0,0}; for (int i=0;i<2;++i) { socklen_t l=8; IS(getsockopt(v[i],SOL_SOCKET,57,&k[i],&l),0); } CHECK(k[0]!=k[1] && k[0] && k[1]);
    close(p[0]); close(p[1]); shut(v);
}
static void at_once(void) { /* many processes and one socket: every message once, and whole */
    enum { W = 4, N = 300 }; int r=sk(SOCK_DGRAM); pid_t p[W]; static char seen[W][N]; struct { int who, n; char pad[1400]; } m; IS(binds(r,"courier-m"),0);
    for (int w=0;w<W;++w) if (!(p[w]=starts())) { close(r); int s=sk(SOCK_DGRAM); IS(conn(s,"courier-m"),0); for (int i=0;i<N;++i) { m.who=w; m.n=i; memset(m.pad,w*31+i,sizeof m.pad); if (send(s,&m,sizeof m,0)!=sizeof m) { CHECK(!"send"); break; } } ends(); }
    int last[W]={0}; for (int i=0;i<W*N;++i) { if (recv(r,&m,sizeof m,0)!=sizeof m || m.who<0 || m.who>=W || m.n!=last[m.who]++ || m.pad[0]!=(char)(m.who*31+m.n) || m.pad[1399]!=m.pad[0]) { CHECK(!"another message"); break; } seen[m.who][m.n]++; }
    for (int w=0;w<W;++w) { if (bad) kill(p[w],SIGKILL); IS(ended(p[w]),0); IS(last[w],N); } close(r);
}

static const struct { const char *name; void (*f)(void); } all[]={
    {"many",many},{"large",large},{"holds",holds},{"descriptors",descriptors},{"some room",some_room},{"with its bytes",with_its_bytes},{"who",who},{"when",when},{"no name",no_name},{"full queue",full_queue},{"full backlog",full_backlog},
    {"in itself",in_itself},{"on the way",on_the_way},{"looks",looks},{"enough",enough},{"long write",long_write},{"once",once},{"hangs up",hangs_up},{"in numbers",in_numbers},{"at once",at_once}};
int main(int c,char **v) {
    setvbuf(stdout,0,_IOLBF,0);
    int wrong=0, ran=0;
    for (unsigned k=0;k<sizeof all/sizeof *all;k++) {
        if (c>1 && !strstr(all[k].name,v[1])) continue;
        fflush(stdout);
        const double t=now();
        pid_t pid=fork();
        if (!pid) { alarm(60); setpgid(0,0); all[k].f(); fflush(stdout); _exit(bad); }
        int st=0;
        waitpid(pid,&st,0); kill(-pid,SIGKILL);
        if (WIFSIGNALED(st)) printf("    WRONG ended by signal %d\n",WTERMSIG(st));
        printf("  %-20s %s %.2f s\n",all[k].name,st?"WRONG":"ok",now()-t);
        wrong+=!!st; ran++;
    }
    printf("COURIER %s cases=%d wrong=%d\n",wrong?"FAIL":"PASS",ran,wrong);
    return wrong!=0;
}
