/* sendmsg / recvmsg, and what sendto, recvfrom, read, write, readv and writev
 * share with them on a socket: datagrams with addresses, truncation, peeking,
 * long stream messages, descriptors in control messages, and the errors.
 * Each case runs in its own process under its own alarm, so a call that waits
 * when it must not shows up as that case failing, not as a stuck suite.
 * Success marker: MSGIO PASS. */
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
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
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
static unsigned char pattern(size_t i) { return (unsigned char)(i*7+(i>>8)*13+1); }

/* Raw calls: musl's wrappers copy and adjust the header. */
static long smsg(int fd,const struct msghdr *m,int flags) { return syscall(SYS_sendmsg,fd,m,flags); }
static long rmsg(int fd,struct msghdr *m,int flags) { return syscall(SYS_recvmsg,fd,m,flags); }

struct pair { int rx, tx; union { struct sockaddr_in in; struct sockaddr_un un; } to, from; socklen_t to_len, from_len; };

static int udp_pair(struct pair *p) {
    memset(p,0,sizeof *p);
    p->rx=socket(AF_INET,SOCK_DGRAM,0);
    p->tx=socket(AF_INET,SOCK_DGRAM,0);
    p->to.in=(struct sockaddr_in){.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    p->from.in=p->to.in;
    p->to_len=p->from_len=sizeof p->to.in;
    CHECK(p->rx>=0 && p->tx>=0);
    CHECK(!bind(p->rx,(void *)&p->to,p->to_len) && !getsockname(p->rx,(void *)&p->to,&p->to_len));
    CHECK(!bind(p->tx,(void *)&p->from,p->from_len) && !getsockname(p->tx,(void *)&p->from,&p->from_len));
    return 0;
}
static int unix_pair(struct pair *p,int named_sender) {
    memset(p,0,sizeof *p);
    p->rx=socket(AF_UNIX,SOCK_DGRAM,0);
    p->tx=socket(AF_UNIX,SOCK_DGRAM,0);
    p->to.un=(struct sockaddr_un){.sun_family=AF_UNIX,.sun_path="/tmp/msgio.rx"};
    p->from.un=(struct sockaddr_un){.sun_family=AF_UNIX,.sun_path="/tmp/msgio.tx"};
    p->to_len=p->from_len=offsetof(struct sockaddr_un,sun_path)+sizeof "/tmp/msgio.rx";
    unlink(p->to.un.sun_path); unlink(p->from.un.sun_path);
    CHECK(p->rx>=0 && p->tx>=0 && !bind(p->rx,(void *)&p->to,p->to_len));
    if (named_sender) CHECK(!bind(p->tx,(void *)&p->from,p->from_len));
    return 0;
}
static int make(int unix_dgram,struct pair *p) { return unix_dgram ? unix_pair(p,1) : udp_pair(p); }

static long send_text(struct pair *p,const char *s,int with_name) {
    struct iovec v={(void *)s,strlen(s)};
    struct msghdr m={.msg_iov=&v,.msg_iovlen=1};
    if (with_name) { m.msg_name=&p->to; m.msg_namelen=p->to_len; }
    return smsg(p->tx,&m,0);
}
static long recv_text(int fd,char *b,size_t n,int flags,int *out_flags) {
    struct iovec v={b,n};
    struct msghdr m={.msg_iov=&v,.msg_iovlen=1};
    long r=rmsg(fd,&m,flags);
    if (out_flags) *out_flags=m.msg_flags;
    return r;
}

/* ---- datagrams, the same for UDP and unix ---- */
static int d_name(int un) { /* gathered on one side, scattered on the other, with the sender's address */
    struct pair p;
    CHECK(!make(un,&p));
    struct iovec out[3]={{"ab",2},{NULL,0},{"cde",3}};
    struct msghdr m={.msg_name=&p.to,.msg_namelen=p.to_len,.msg_iov=out,.msg_iovlen=3};
    IS(smsg(p.tx,&m,0),5);
    char a[5]="....", b[5]="....";
    struct sockaddr_storage who;
    memset(&who,0xa5,sizeof who);
    struct iovec in[2]={{a,1},{b,4}};
    struct msghdr r={.msg_name=&who,.msg_namelen=sizeof who,.msg_iov=in,.msg_iovlen=2,.msg_flags=-1};
    IS(rmsg(p.rx,&r,0),5);
    CHECK(!memcmp(a,"a...",4) && !memcmp(b,"bcde",4));
    IS(r.msg_flags,0);
    IS(r.msg_controllen,0);
    if (un) {
        struct sockaddr_un *u=(void *)&who;
        CHECK(u->sun_family==AF_UNIX && !strcmp(u->sun_path,p.from.un.sun_path) && r.msg_namelen==p.from_len);
    } else {
        struct sockaddr_in *s=(void *)&who;
        IS(r.msg_namelen,sizeof *s);
        CHECK(s->sin_family==AF_INET && s->sin_port==p.from.in.sin_port && s->sin_addr.s_addr==htonl(INADDR_LOOPBACK));
    }
    return 0;
}
static int d_conn(int un) { /* connected: no address needed; none to give without one */
    struct pair p;
    CHECK(!make(un,&p));
    if (!un) FAILS(send_text(&p,"x",0),EDESTADDRREQ);
    else FAILS(send_text(&p,"x",0),ENOTCONN);
    CHECK(!connect(p.tx,(void *)&p.to,p.to_len));
    IS(send_text(&p,"hello",0),5);
    char b[16];
    int fl=-1;
    IS(recv_text(p.rx,b,sizeof b,0,&fl),5);
    CHECK(!memcmp(b,"hello",5) && !fl);
    return 0;
}
static int d_trunc(int un) { /* what does not fit is gone, and said so */
    struct pair p;
    CHECK(!make(un,&p));
    IS(send_text(&p,"0123456789",1),10);
    IS(send_text(&p,"second",1),6);
    IS(send_text(&p,"abcdefgh",1),8);
    char b[16];
    int fl=-1;
    memset(b,'.',sizeof b);
    IS(recv_text(p.rx,b,4,0,&fl),4);
    CHECK(!memcmp(b,"0123.",5));
    IS(fl,MSG_TRUNC);
    IS(recv_text(p.rx,b,sizeof b,0,&fl),6);
    CHECK(!memcmp(b,"second",6) && !fl);
    IS(recv_text(p.rx,b,3,MSG_TRUNC,&fl),8); /* asks for the real length */
    CHECK(!memcmp(b,"abc",3) && fl==MSG_TRUNC);
    return 0;
}
static int d_peek(int un) {
    struct pair p;
    CHECK(!make(un,&p));
    IS(send_text(&p,"first",1),5);
    IS(send_text(&p,"next",1),4);
    char b[16];
    int fl=-1;
    IS(recv_text(p.rx,b,sizeof b,MSG_PEEK,&fl),5);
    IS(recv_text(p.rx,b,2,MSG_PEEK|MSG_TRUNC,&fl),5);
    IS(recv(p.rx,b,sizeof b,MSG_PEEK),5);
    IS(recv_text(p.rx,b,sizeof b,0,&fl),5);
    CHECK(!memcmp(b,"first",5));
    IS(recv_text(p.rx,b,sizeof b,0,&fl),4);
    CHECK(!memcmp(b,"next",4));
    return 0;
}
static int d_empty(int un) { /* a message of no bytes is still a message */
    struct pair p;
    CHECK(!make(un,&p));
    struct msghdr m={.msg_name=&p.to,.msg_namelen=p.to_len};
    IS(smsg(p.tx,&m,0),0);
    IS(send_text(&p,"after",1),5);
    struct pollfd q={p.rx,POLLIN,0};
    IS(poll(&q,1,1000),1);
    char b[16];
    int fl=-1;
    IS(recv_text(p.rx,b,sizeof b,0,&fl),0);
    IS(recv_text(p.rx,b,sizeof b,0,&fl),5);
    IS(send_text(&p,"zz",1),2);
    struct msghdr none={0};                 /* no room at all: takes the message */
    IS(rmsg(p.rx,&none,0),0);
    IS(none.msg_flags,MSG_TRUNC);
    FAILS(recv_text(p.rx,b,sizeof b,MSG_DONTWAIT,&fl),EAGAIN);
    return 0;
}
static int d_short_name(int un) { /* the address is cut to the room given, its full length reported */
    struct pair p;
    CHECK(!make(un,&p));
    unsigned char who[128], b[8];
    for (int way=0;way<2;way++) {
        IS(send_text(&p,"x",1),1);
        memset(who,0xa5,sizeof who);
        socklen_t n=4;
        if (way) IS(recvfrom(p.rx,b,sizeof b,0,(void *)who,&n),1);
        else {
            struct iovec v={b,sizeof b};
            struct msghdr m={.msg_name=who,.msg_namelen=n,.msg_iov=&v,.msg_iovlen=1};
            IS(rmsg(p.rx,&m,0),1);
            n=m.msg_namelen;
        }
        IS(n,p.from_len);
        CHECK(!memcmp(who,&p.from,4) && who[4]==0xa5 && who[5]==0xa5);
    }
    IS(send_text(&p,"x",1),1);
    struct iovec v={b,sizeof b};
    struct msghdr m={.msg_namelen=77,.msg_iov=&v,.msg_iovlen=1}; /* no buffer: length left alone */
    IS(rmsg(p.rx,&m,0),1);
    IS(m.msg_namelen,77);
    IS(send_text(&p,"x",1),1);
    socklen_t negative=-1;
    FAILS(recvfrom(p.rx,b,sizeof b,0,(void *)who,&negative),EINVAL);
    return 0;
}
static int d_wait(int un) {
    struct pair p;
    CHECK(!make(un,&p));
    char b[16];
    int fl=-1;
    FAILS(recv_text(p.rx,b,sizeof b,MSG_DONTWAIT,&fl),EAGAIN);
    CHECK(!fcntl(p.rx,F_SETFL,O_NONBLOCK));
    FAILS(recv_text(p.rx,b,sizeof b,0,&fl),EAGAIN);
    CHECK(!fcntl(p.rx,F_SETFL,0));
    pid_t c=fork();
    CHECK(c>=0);
    if (!c) { nap(60); return send_text(&p,"late",1)!=4; }
    int64_t t=now_ms();
    IS(recv_text(p.rx,b,sizeof b,0,&fl),4);
    CHECK(now_ms()-t>=30 && !memcmp(b,"late",4));
    return reap(c);
}
static int d_rw(int un) { /* one read, write, readv or writev is one datagram */
    struct pair p;
    CHECK(!make(un,&p) && !connect(p.tx,(void *)&p.to,p.to_len));
    struct iovec w[3]={{"ab",2},{"cd",2},{"e",1}};
    IS(writev(p.tx,w,3),5);
    IS(write(p.tx,"next",4),4);
    IS(write(p.tx,"",0),0);                  /* an empty datagram */
    IS(write(p.tx,"last",4),4);
    char a[2], b[16];
    struct iovec r[2]={{a,2},{b,sizeof b}};
    IS(read(p.rx,b,0),0);                    /* asks for nothing, takes nothing */
    IS(readv(p.rx,r,2),5);
    CHECK(!memcmp(a,"ab",2) && !memcmp(b,"cde",3));
    IS(read(p.rx,b,2),2);                    /* the rest of it is gone */
    IS(read(p.rx,b,sizeof b),0);
    IS(read(p.rx,b,sizeof b),4);
    CHECK(!memcmp(b,"last",4));
    CHECK(!fcntl(p.rx,F_SETFL,O_NONBLOCK));
    FAILS(read(p.rx,b,sizeof b),EAGAIN);
    FAILS(readv(p.rx,r,2),EAGAIN);
    CHECK(!fcntl(p.rx,F_SETFL,0));
    pid_t c=fork();
    CHECK(c>=0);
    if (!c) { nap(60); return write(p.tx,"late",4)!=4; }
    int64_t t=now_ms();
    IS(read(p.rx,b,sizeof b),4);
    CHECK(now_ms()-t>=30 && !memcmp(b,"late",4));
    return reap(c);
}
static int d_long(int un) { /* arrives whole or is refused: never cut on the way in */
    struct pair p;
    CHECK(!make(un,&p));
    static unsigned char out[70000], in[70000];
    for (size_t i=0;i<sizeof out;i++) out[i]=pattern(i);
    static const int sizes[]={1000,3000,9000,65508};
    for (int i=0;i<4;i++) {
        struct iovec v[2]={{out,sizes[i]/3},{out+sizes[i]/3,sizes[i]-sizes[i]/3}};
        struct msghdr m={.msg_name=&p.to,.msg_namelen=p.to_len,.msg_iov=v,.msg_iovlen=2};
        errno=0;
        long r=smsg(p.tx,&m,MSG_DONTWAIT);
        if (r<0) { /* a limit of this system, but it has to say so */
            CHECK(errno==EMSGSIZE && sizes[i]>1000);
            FAILS(recv(p.rx,in,sizeof in,MSG_DONTWAIT),EAGAIN);
            continue;
        }
        IS(r,sizes[i]);
        IS(recv(p.rx,in,sizeof in,0),sizes[i]);
        CHECK(!memcmp(in,out,sizes[i]));
    }
    return 0;
}

/* ---- unix datagrams only ---- */
static int put_fds(struct msghdr *m,void *buf,const int *fds,int n) {
    m->msg_control=buf; m->msg_controllen=CMSG_SPACE(n*sizeof(int));
    memset(buf,0,m->msg_controllen);         /* (half of cmsg_len is a pad in musl's struct) */
    struct cmsghdr *c=CMSG_FIRSTHDR(m);
    c->cmsg_level=SOL_SOCKET; c->cmsg_type=SCM_RIGHTS; c->cmsg_len=CMSG_LEN(n*sizeof(int));
    memcpy(CMSG_DATA(c),fds,n*sizeof(int));
    return 0;
}
static int same_file(int a,int b) {
    char x=0;
    if (lseek(a,0,SEEK_SET) || write(a,"Q",1)!=1) return 0;
    return pread(b,&x,1,0)==1 && x=='Q';
}
static int scratch(void) {
    char name[]="/tmp/msgioXXXXXX";
    int fd=mkstemp(name);
    if (fd>=0) unlink(name);
    return fd;
}
static int un_anonymous(int x) { /* a sender without a name has no address to report */
    (void)x;
    struct pair p;
    CHECK(!unix_pair(&p,0));
    IS(send_text(&p,"x",1),1);
    unsigned char who[128], b[8];
    memset(who,0xa5,sizeof who);
    struct iovec v={b,sizeof b};
    struct msghdr m={.msg_name=who,.msg_namelen=sizeof who,.msg_iov=&v,.msg_iovlen=1};
    IS(rmsg(p.rx,&m,0),1);
    IS(m.msg_namelen,0);
    CHECK(who[0]==0xa5);
    return 0;
}
static int un_rights(int x) { /* a descriptor travels with its own message */
    (void)x;
    struct pair p;
    CHECK(!unix_pair(&p,0));
    int f=scratch();
    CHECK(f>=0);
    _Alignas(8) char cb[CMSG_SPACE(4*sizeof(int))];
    IS(send_text(&p,"plain",1),5);
    struct iovec v={"with",4};
    struct msghdr m={.msg_name=&p.to,.msg_namelen=p.to_len,.msg_iov=&v,.msg_iovlen=1};
    put_fds(&m,cb,&f,1);
    IS(smsg(p.tx,&m,0),4);
    char b[16];
    for (int i=0;i<2;i++) {
        struct iovec in={b,sizeof b};
        memset(cb,0,sizeof cb);
        struct msghdr r={.msg_iov=&in,.msg_iovlen=1,.msg_control=cb,.msg_controllen=sizeof cb};
        IS(rmsg(p.rx,&r,0),i?4:5);
        if (!i) { IS(r.msg_controllen,0); continue; }
        struct cmsghdr *c=CMSG_FIRSTHDR(&r);
        CHECK(c && c->cmsg_type==SCM_RIGHTS && c->cmsg_len==CMSG_LEN(sizeof(int)) && !r.msg_flags);
        int got;
        memcpy(&got,CMSG_DATA(c),sizeof got);
        CHECK(got!=f && same_file(f,got));
    }
    return 0;
}
static int un_names(int x) { /* an abstract name is all its bytes, a path ends at its NUL */
    (void)x;
    struct pair p;
    CHECK(!unix_pair(&p,0));
    struct sockaddr_un name={.sun_family=AF_UNIX,.sun_path="\0msgio.abstract"}, who, to=p.to.un;
    const socklen_t len=offsetof(struct sockaddr_un,sun_path)+sizeof "\0msgio.abstract"-1;
    CHECK(!bind(p.tx,(void *)&name,len));
    memset(to.sun_path+strlen(to.sun_path)+1,'Z',sizeof to.sun_path-strlen(to.sun_path)-1);
    char b[4];
    for (int i=0;i<2;i++) {
        if (i) CHECK(!connect(p.tx,(void *)&to,sizeof to));
        IS(i?send(p.tx,"x",1,0):sendto(p.tx,"x",1,0,(void *)&to,sizeof to),1);
        socklen_t n=sizeof who;
        IS(recvfrom(p.rx,b,sizeof b,0,(void *)&who,&n),1);
        CHECK(n==len && !memcmp(&who,&name,len));
    }
    to.sun_path[0]='!';
    FAILS(connect(p.tx,(void *)&to,1),EINVAL);
    return 0;
}
static int un_peer(int x) { /* a receiver that is connected takes messages from its peer only */
    (void)x;
    struct pair p;
    CHECK(!unix_pair(&p,1));
    int other=socket(AF_UNIX,SOCK_DGRAM,0);
    CHECK(other>=0 && !connect(p.rx,(void *)&p.from,p.from_len));
    FAILS(sendto(other,"x",1,0,(void *)&p.to,p.to_len),EPERM);
    IS(send_text(&p,"y",1),1);
    char b[4];
    IS(recv(p.rx,b,sizeof b,MSG_DONTWAIT),1);
    CHECK(b[0]=='y');
    return 0;
}
static int un_end(int x) { /* after SHUT_RD: the end for a receiver, EPIPE but no signal for a sender */
    (void)x;
    struct pair p;
    CHECK(!unix_pair(&p,0) && !connect(p.tx,(void *)&p.to,p.to_len));
    IS(send_text(&p,"x",0),1);
    CHECK(!shutdown(p.rx,SHUT_RD));
    char b[4];
    IS(recv(p.rx,b,sizeof b,0),1);
    IS(recv(p.rx,b,sizeof b,0),0);
    FAILS(recv(p.rx,b,sizeof b,MSG_DONTWAIT),EAGAIN);
    FAILS(send_text(&p,"x",0),EPIPE);
    FAILS(write(p.tx,"x",1),EPIPE);
    return 0;
}
static int un_full(int x) { /* a full receiver makes the sender wait; nothing is lost */
    (void)x;
    struct pair p;
    CHECK(!unix_pair(&p,0) && !connect(p.tx,(void *)&p.to,p.to_len));
    unsigned char msg[900], b[1000];
    int n=0;
    for (;;n++) {
        memset(msg,n,sizeof msg);
        errno=0;
        long r=send(p.tx,msg,sizeof msg,MSG_DONTWAIT);
        if (r<0) break;
        IS(r,sizeof msg);
        CHECK(n<10000);
    }
    CHECK(errno==EAGAIN && n>0);
    pid_t c=fork();
    CHECK(c>=0);
    if (!c) {
        for (int i=0;i<20;i++) {
            memset(msg,n+i,sizeof msg);
            struct iovec v={msg,sizeof msg};
            struct msghdr m={.msg_iov=&v,.msg_iovlen=1};
            IS(smsg(p.tx,&m,0),sizeof msg);
        }
        return 0;
    }
    nap(60);
    for (int i=0;i<n+20;i++) {
        IS(recv(p.rx,b,sizeof b,0),sizeof msg);
        CHECK(b[0]==(unsigned char)i && b[899]==(unsigned char)i);
    }
    return reap(c);
}

/* ---- streams: 0 = unix, 1 = TCP ---- */
static int stream(int tcp,int sv[2]) {
    if (!tcp) return socketpair(AF_UNIX,SOCK_STREAM,0,sv);
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    socklen_t n=sizeof a;
    int s=socket(AF_INET,SOCK_STREAM,0);
    sv[0]=socket(AF_INET,SOCK_STREAM,0);
    if (s<0 || sv[0]<0 || bind(s,(void *)&a,n) || getsockname(s,(void *)&a,&n) || listen(s,1) ||
        connect(sv[0],(void *)&a,n)) return -1;
    sv[1]=accept(s,NULL,NULL);
    close(s);
    return sv[1]<0 ? -1 : 0;
}
static int s_long(int tcp) { /* a blocking sendmsg returns once all of it is sent */
    enum { N=100000 };
    static unsigned char out[N], in[N];
    int sv[2], f=-1;
    CHECK(!stream(tcp,sv));
    for (size_t i=0;i<N;i++) out[i]=pattern(i);
    if (!tcp) CHECK((f=scratch())>=0);
    pid_t c=fork();
    CHECK(c>=0);
    if (!c) {
        close(sv[1]);
        struct iovec v[3]={{out,1},{out+1,50000},{out+50001,N-50001}};
        struct msghdr m={.msg_iov=v,.msg_iovlen=3};
        _Alignas(8) char cb[CMSG_SPACE(sizeof(int))];
        if (!tcp) put_fds(&m,cb,&f,1);
        IS(smsg(sv[0],&m,0),N);
        return 0;
    }
    close(sv[0]);
    size_t got=0;
    int fds=0;
    while (got<N) {
        struct iovec v[2]={{in+got,(N-got)/2},{in+got+(N-got)/2,N-got-(N-got)/2}};
        _Alignas(8) char cb[CMSG_SPACE(4*sizeof(int))];
        struct msghdr m={.msg_iov=v,.msg_iovlen=2,.msg_control=cb,.msg_controllen=sizeof cb};
        long r=rmsg(sv[1],&m,0);
        CHECK(r>0);
        if (m.msg_controllen) { CHECK(!got); fds++; }
        got+=r;
    }
    CHECK(!memcmp(in,out,N) && fds==(tcp?0:1));
    char e;
    IS(recv_text(sv[1],&e,1,0,NULL),0); /* then end of file */
    return reap(c);
}
static int s_waitall(int tcp) {
    int sv[2];
    CHECK(!stream(tcp,sv));
    pid_t c=fork();
    CHECK(c>=0);
    if (!c) {
        close(sv[1]);
        for (int i=0;i<4;i++) { nap(15); if (write(sv[0],"abcd",4)!=4) return 1; }
        return 0;
    }
    close(sv[0]);
    char a[7], b[20];
    struct iovec v[2]={{a,7},{b,5}};
    struct msghdr m={.msg_iov=v,.msg_iovlen=2};
    IS(rmsg(sv[1],&m,MSG_WAITALL),12);
    CHECK(!memcmp(a,"abcdabc",7) && !memcmp(b,"dabcd",5));
    v[0]=(struct iovec){b,sizeof b}; m.msg_iovlen=1;
    IS(rmsg(sv[1],&m,MSG_WAITALL),4); /* the stream ended first */
    return reap(c);
}
static int s_peek(int tcp) {
    int sv[2];
    CHECK(!stream(tcp,sv));
    IS(write(sv[0],"abcdef",6),6);
    char b[8];
    int fl=-1;
    IS(recv_text(sv[1],b,4,MSG_PEEK,&fl),4);
    CHECK(!memcmp(b,"abcd",4) && !fl);
    IS(recv_text(sv[1],b,8,MSG_PEEK,&fl),6);
    IS(recv_text(sv[1],b,8,0,&fl),6);
    CHECK(!memcmp(b,"abcdef",6));
    FAILS(recv_text(sv[1],b,8,MSG_PEEK|MSG_DONTWAIT,&fl),EAGAIN);
    return 0;
}
static void on_usr1(int s) { (void)s; }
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
static int s_signal(int tcp) { /* a handler ends MSG_WAITALL with what is there, SA_RESTART or not */
    int sv[2];
    struct sigaction sa={.sa_handler=on_usr1,.sa_flags=SA_RESTART};
    CHECK(!stream(tcp,sv) && !sigaction(SIGUSR1,&sa,NULL));
    pid_t me=getpid(), c=fork();
    CHECK(c>=0);
    if (!c) { nap(30); if (write(sv[0],"abcd",4)!=4) return 1; until_asleep(); return kill(me,SIGUSR1); }
    char b[12], who[32];
    _Alignas(8) char cb[64];
    struct iovec v={b,sizeof b};
    struct msghdr m={.msg_name=who,.msg_namelen=sizeof who,.msg_iov=&v,.msg_iovlen=1,
                     .msg_control=cb,.msg_controllen=sizeof cb,.msg_flags=-1};
    IS(rmsg(sv[1],&m,MSG_WAITALL),4);
    CHECK(!memcmp(b,"abcd",4) && !m.msg_namelen && !m.msg_controllen && !m.msg_flags);
    return reap(c);
}
static int s_deep(int x) { /* TCP: a peek sees everything that is queued */
    (void)x;
    enum { N=12000 };
    static unsigned char out[N], in[N];
    int sv[2];
    CHECK(!stream(1,sv));
    for (size_t i=0;i<N;i++) out[i]=pattern(i);
    pid_t c=fork();
    CHECK(c>=0);
    if (!c) return write(sv[0],out,N)!=N;
    long r=0;
    for (int i=0;i<400 && r!=N;i++) { nap(5); r=recv(sv[1],in,N,MSG_PEEK); }
    IS(r,N);
    CHECK(!memcmp(in,out,N));
    memset(in,0,N);
    IS(recv(sv[1],in,N,MSG_WAITALL),N);
    CHECK(!memcmp(in,out,N));
    return reap(c);
}
static int s_none(int tcp) { /* never connected */
    int s=socket(tcp?AF_INET:AF_UNIX,SOCK_STREAM,0);
    char b[4];
    CHECK(s>=0);
    FAILS(recv_text(s,b,sizeof b,0,NULL),tcp?ENOTCONN:EINVAL);
    FAILS(recv(s,b,sizeof b,0),tcp?ENOTCONN:EINVAL);
    FAILS(send(s,"x",1,MSG_NOSIGNAL),tcp?EPIPE:ENOTCONN);
    IS(read(s,b,0),0);                       /* asks for nothing: nothing is wrong */
    FAILS(read(s,b,1),tcp?ENOTCONN:EINVAL);
    return 0;
}
static int s_name(int tcp) { /* one peer: no address comes with the data */
    int sv[2];
    CHECK(!stream(tcp,sv));
    char b[8];
    unsigned char who[64];
    memset(who,0xa5,sizeof who);
    struct iovec v={"xy",2};
    struct msghdr m={.msg_iov=&v,.msg_iovlen=1,.msg_control=NULL,.msg_controllen=0};
    IS(smsg(sv[0],&m,0),2);
    v=(struct iovec){b,sizeof b};
    m.msg_name=who; m.msg_namelen=sizeof who; m.msg_flags=-1;
    IS(rmsg(sv[1],&m,0),2);
    CHECK(!m.msg_namelen && !m.msg_flags && who[0]==0xa5);
    struct sockaddr_in to={.sin_family=AF_INET,.sin_port=1};
    m=(struct msghdr){.msg_name=&to,.msg_namelen=sizeof to,.msg_iov=&v,.msg_iovlen=1};
    if (tcp) { IS(smsg(sv[0],&m,0),sizeof b); IS(recv(sv[1],b,sizeof b,MSG_WAITALL),sizeof b); } /* ignored */
    else FAILS(smsg(sv[0],&m,0),EISCONN);
    struct msghdr none={0};
    IS(smsg(sv[0],&none,0),0);               /* nothing to send is not an error */
    FAILS(rmsg(sv[1],&none,MSG_DONTWAIT),EAGAIN); /* asking for nothing still waits for something */
    IS(read(sv[1],b,0),0);                   /* (read() does not) */
    IS(write(sv[0],"q",1),1);
    nap(20);
    IS(rmsg(sv[1],&none,0),0);
    IS(recv(sv[1],b,sizeof b,0),1);
    CHECK(!close(sv[1]));
    signal(SIGPIPE,SIG_IGN);
    m=(struct msghdr){.msg_iov=&v,.msg_iovlen=1};
    long r=0;
    for (int i=0;i<50 && r>=0;i++) { r=smsg(sv[0],&m,MSG_NOSIGNAL); nap(2); }
    CHECK(r==-1 && (errno==EPIPE || errno==ECONNRESET));
    return 0;
}

/* ---- descriptors over a unix stream ---- */
static int count_fds(struct msghdr *m,int *out) {
    int n=0;
    for (struct cmsghdr *c=CMSG_FIRSTHDR(m);c;c=CMSG_NXTHDR(m,c)) {
        if (c->cmsg_level!=SOL_SOCKET || c->cmsg_type!=SCM_RIGHTS) return -1;
        int k=(c->cmsg_len-CMSG_LEN(0))/sizeof(int);
        memcpy(out+n,CMSG_DATA(c),k*sizeof(int));
        n+=k;
    }
    return n;
}
static int f_two(int x) { /* two control messages in one send: all of both arrive */
    (void)x;
    int sv[2], f[3], got[8];
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,sv));
    for (int i=0;i<3;i++) CHECK((f[i]=scratch())>=0);
    _Alignas(8) char cb[CMSG_SPACE(sizeof(int))+CMSG_SPACE(2*sizeof(int))], rb[256];
    memset(cb,0,sizeof cb);
    struct iovec v={"m",1};
    struct msghdr m={.msg_iov=&v,.msg_iovlen=1,.msg_control=cb,.msg_controllen=sizeof cb};
    struct cmsghdr *c=CMSG_FIRSTHDR(&m);
    c->cmsg_level=SOL_SOCKET; c->cmsg_type=SCM_RIGHTS; c->cmsg_len=CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c),f,sizeof(int));
    c=CMSG_NXTHDR(&m,c);
    CHECK(c);
    c->cmsg_level=SOL_SOCKET; c->cmsg_type=SCM_RIGHTS; c->cmsg_len=CMSG_LEN(2*sizeof(int));
    memcpy(CMSG_DATA(c),f+1,2*sizeof(int));
    IS(smsg(sv[0],&m,0),1);
    char b;
    v.iov_base=&b;
    m=(struct msghdr){.msg_iov=&v,.msg_iovlen=1,.msg_control=rb,.msg_controllen=sizeof rb};
    IS(rmsg(sv[1],&m,0),1);
    IS(count_fds(&m,got),3);
    for (int i=0;i<3;i++) CHECK(same_file(f[i],got[i]));
    return 0;
}
static int f_bad(int x) { /* refused as a whole: no byte and no descriptor gets through */
    (void)x;
    int sv[2], f=scratch(), closed;
    CHECK(f>=0 && !socketpair(AF_UNIX,SOCK_STREAM,0,sv) && (closed=dup(f))>=0 && !close(closed));
    _Alignas(8) char cb[CMSG_SPACE(2*sizeof(int))];
    int two[2]={f,closed};
    struct iovec v={"m",1};
    struct msghdr m={.msg_iov=&v,.msg_iovlen=1};
    put_fds(&m,cb,two,2);
    FAILS(smsg(sv[0],&m,0),EBADF);
    put_fds(&m,cb,&f,1);
    CMSG_FIRSTHDR(&m)->cmsg_type=99;
    FAILS(smsg(sv[0],&m,0),EINVAL);
    CMSG_FIRSTHDR(&m)->cmsg_type=SCM_RIGHTS;
    CMSG_FIRSTHDR(&m)->cmsg_len=8;           /* shorter than its own header */
    FAILS(smsg(sv[0],&m,0),EINVAL);
    CMSG_FIRSTHDR(&m)->cmsg_len=400;         /* longer than the buffer */
    FAILS(smsg(sv[0],&m,0),EINVAL);
    char b;
    FAILS(recv(sv[1],&b,1,MSG_DONTWAIT),EAGAIN);
    return 0;
}
static int f_many(int x) { /* more than can be in flight: an error, never a silent subset */
    (void)x;
    int sv[2], f[40], got[64], sent=0, seen=0;
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,sv));
    for (int i=0;i<40;i++) CHECK((f[i]=i?dup(f[0]):scratch())>=0);
    _Alignas(8) char cb[CMSG_SPACE(40*sizeof(int))];
    static const int counts[]={1,2,3,4,8,40};
    for (int i=0;i<6;i++) {
        char b='m';
        struct iovec v={&b,1};
        struct msghdr m={.msg_iov=&v,.msg_iovlen=1};
        put_fds(&m,cb,f,counts[i]);
        errno=0;
        long r=smsg(sv[0],&m,MSG_DONTWAIT);
        if (r<0) { CHECK(i>=4 && (errno==ETOOMANYREFS || errno==EINVAL || errno==EMFILE)); continue; }
        IS(r,1);
        sent+=counts[i];
        m=(struct msghdr){.msg_iov=&v,.msg_iovlen=1,.msg_control=cb,.msg_controllen=sizeof cb};
        IS(rmsg(sv[1],&m,0),1);
        int k=count_fds(&m,got);
        IS(k,counts[i]);
        CHECK(!m.msg_flags);
        seen+=k;
        while (k) close(got[--k]);
    }
    CHECK(sent==seen && seen>=10);
    return 0;
}
static int f_queue(int x) { /* messages queued back to back: each keeps its own descriptors */
    (void)x;
    int sv[2], f=scratch(), got[8];
    CHECK(f>=0 && !socketpair(AF_UNIX,SOCK_STREAM,0,sv));
    pid_t c=fork();
    CHECK(c>=0);
    _Alignas(8) char cb[CMSG_SPACE(4*sizeof(int))];
    if (!c) {
        close(sv[1]);
        for (int i=0;i<12;i++) { /* blocks when no more can be in flight */
            char b='a'+i;
            struct iovec v={&b,1};
            struct msghdr m={.msg_iov=&v,.msg_iovlen=1};
            put_fds(&m,cb,&f,1);
            IS(smsg(sv[0],&m,0),1);
        }
        return 0;
    }
    close(sv[0]);
    nap(60);
    for (int i=0;i<12;i++) {
        char b=0;
        struct iovec v={&b,1};
        struct msghdr m={.msg_iov=&v,.msg_iovlen=1,.msg_control=cb,.msg_controllen=sizeof cb};
        IS(rmsg(sv[1],&m,0),1);
        IS(b,'a'+i);
        IS(count_fds(&m,got),1);
        CHECK(same_file(f,got[0]) && !close(got[0]));
    }
    return reap(c);
}
static int f_poll(int x) { /* a refused sender is told by poll when it is worth trying again */
    (void)x;
    int sv[2], f=scratch(), got[8], refused=0;
    CHECK(f>=0 && !socketpair(AF_UNIX,SOCK_STREAM,0,sv) && !fcntl(sv[0],F_SETFL,O_NONBLOCK));
    _Alignas(8) char cb[CMSG_SPACE(4*sizeof(int))];
    char b='m';
    struct iovec v={&b,1};
    pid_t c=fork();
    CHECK(c>=0);
    if (!c) {
        close(sv[0]);
        for (int i=0;i<12;i++) {
            nap(15);
            struct msghdr m={.msg_iov=&v,.msg_iovlen=1,.msg_control=cb,.msg_controllen=sizeof cb};
            IS(rmsg(sv[1],&m,0),1);
            IS(count_fds(&m,got),1);
            CHECK(!close(got[0]));
        }
        return 0;
    }
    close(sv[1]);
    for (int i=0;i<12;) {
        struct pollfd q={sv[0],POLLOUT,0};
        IS(poll(&q,1,5000),1);
        struct msghdr m={.msg_iov=&v,.msg_iovlen=1};
        put_fds(&m,cb,&f,1);
        errno=0;
        if (smsg(sv[0],&m,0)==1) { i++; continue; }
        CHECK(errno==EAGAIN && ++refused<40);
    }
    return reap(c);
}
static int f_room(int x) { /* what the receiver has no room for is dropped, and said so */
    (void)x;
    int sv[2], f=scratch(), two[2]={f,f}, got[8];
    CHECK(f>=0 && !socketpair(AF_UNIX,SOCK_STREAM,0,sv));
    _Alignas(8) char cb[CMSG_SPACE(2*sizeof(int))];
    char b='m';
    struct iovec v={&b,1};
    for (int way=0;way<3;way++) {
        struct msghdr m={.msg_iov=&v,.msg_iovlen=1};
        put_fds(&m,cb,two,2);
        IS(smsg(sv[0],&m,0),1);
        m=(struct msghdr){.msg_iov=&v,.msg_iovlen=1};
        if (way) { m.msg_control=cb; m.msg_controllen=way==1?CMSG_LEN(sizeof(int)):sizeof cb; }
        IS(rmsg(sv[1],&m,way==2?MSG_CMSG_CLOEXEC:0),1);
        if (!way) { CHECK(!m.msg_controllen); IS(m.msg_flags,MSG_CTRUNC); continue; }
        IS(m.msg_flags,way==1?MSG_CTRUNC:MSG_CMSG_CLOEXEC);
        IS(count_fds(&m,got),way);
        IS(fcntl(got[0],F_GETFD),way==2?FD_CLOEXEC:0);
    }
    return 0;
}

/* ---- arguments ---- */
static int e_args(int x) {
    (void)x;
    struct pair p;
    int pfd[2];
    CHECK(!udp_pair(&p) && !pipe(pfd));
    char b[8]="abcdefg";
    struct iovec v={b,4};
    struct msghdr m={.msg_name=&p.to,.msg_namelen=p.to_len,.msg_iov=&v,.msg_iovlen=1};
    FAILS(smsg(-1,&m,0),EBADF);
    FAILS(rmsg(63,&m,0),EBADF);
    FAILS(smsg(pfd[1],&m,0),ENOTSOCK);
    FAILS(rmsg(pfd[0],&m,0),ENOTSOCK);
    FAILS(smsg(p.tx,NULL,0),EFAULT);
    FAILS(rmsg(p.rx,NULL,MSG_DONTWAIT),EFAULT);
    m.msg_iov=NULL;
    FAILS(smsg(p.tx,&m,0),EFAULT);
    m.msg_iov=&v; m.msg_iovlen=1025;
    FAILS(smsg(p.tx,&m,0),EMSGSIZE);
    FAILS(rmsg(p.rx,&m,MSG_DONTWAIT),EMSGSIZE);
    m.msg_iovlen=1; v.iov_len=(size_t)-1;
    FAILS(smsg(p.tx,&m,0),EINVAL);
    v=(struct iovec){NULL,4};
    FAILS(smsg(p.tx,&m,0),EFAULT);
    v=(struct iovec){b,4}; m.msg_name=(void *)8;
    FAILS(smsg(p.tx,&m,0),EFAULT);
    m.msg_name=&p.to; m.msg_namelen=4;       /* too short for an address */
    FAILS(smsg(p.tx,&m,0),EINVAL);
    m.msg_namelen=p.to_len; p.to.in.sin_family=AF_UNIX;
    FAILS(smsg(p.tx,&m,0),EAFNOSUPPORT);
    p.to.in.sin_family=AF_INET;
    FAILS(recv(p.rx,b,sizeof b,MSG_DONTWAIT),EAGAIN); /* none of those sent anything */
    return 0;
}
static int e_copyout(int x) { /* results only go where the caller may write */
    (void)x;
    struct pair p;
    CHECK(!udp_pair(&p));
    size_t pg=sysconf(_SC_PAGESIZE);
    unsigned char *q=mmap(NULL,2*pg,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(q!=MAP_FAILED);
    memset(q,'k',2*pg);
    CHECK(!mprotect(q+pg,pg,PROT_READ));
    IS(send_text(&p,"0123",1),4);
    struct iovec v={q+pg,8};
    struct msghdr m={.msg_iov=&v,.msg_iovlen=1};
    FAILS(rmsg(p.rx,&m,0),EFAULT);
    CHECK(q[pg]=='k');
    char b[8];
    v=(struct iovec){b,sizeof b};
    IS(send_text(&p,"4567",1),4);
    m.msg_name=q+pg; m.msg_namelen=16;
    FAILS(rmsg(p.rx,&m,0),EFAULT);
    struct msghdr *ro=(void *)(q+pg);
    CHECK(!mprotect(q+pg,pg,PROT_READ|PROT_WRITE));
    m.msg_name=NULL;
    *ro=m;
    ro->msg_flags=0x55;
    CHECK(!mprotect(q+pg,pg,PROT_READ));
    IS(send_text(&p,"89",1),2);
    FAILS(rmsg(p.rx,ro,0),EFAULT);           /* the header itself is read-only */
    IS(ro->msg_flags,0x55);
    return 0;
}

static int e_flags(int x) { /* no urgent data, no queued errors */
    (void)x;
    struct pair p;
    int sv[2];
    char b[4];
    CHECK(!udp_pair(&p) && !stream(1,sv));
    FAILS(recv(p.rx,b,sizeof b,MSG_ERRQUEUE),EAGAIN);
    FAILS(recv(sv[1],b,sizeof b,MSG_ERRQUEUE),EAGAIN);
    FAILS(recv(sv[1],b,sizeof b,MSG_OOB),EINVAL);
    FAILS(sendto(p.tx,"x",1,MSG_OOB,(void *)&p.to,p.to_len),EOPNOTSUPP);
    return 0;
}
static int n_dump(int x) { /* netlink: ask for the length, then take the whole answer */
    (void)x;
    int s=socket(AF_NETLINK,SOCK_RAW,NETLINK_ROUTE);
    CHECK(s>=0);
    struct { struct nlmsghdr h; struct rtgenmsg g; } q={
        .h={.nlmsg_len=sizeof q,.nlmsg_type=RTM_GETLINK,.nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP,.nlmsg_seq=7}};
    struct sockaddr_nl kernel={.nl_family=AF_NETLINK}, who;
    static char b[32768];
    struct iovec v={&q,sizeof q};
    struct msghdr m={.msg_name=&kernel,.msg_namelen=sizeof kernel,.msg_iov=&v,.msg_iovlen=1};
    IS(smsg(s,&m,0),sizeof q);
    v=(struct iovec){NULL,0};
    m=(struct msghdr){.msg_iov=&v,.msg_iovlen=1};
    long n=rmsg(s,&m,MSG_PEEK|MSG_TRUNC);
    CHECK(n>=(long)sizeof(struct nlmsghdr) && n<=(long)sizeof b && m.msg_flags==MSG_TRUNC);
    v=(struct iovec){b,sizeof b};
    memset(&who,0xa5,sizeof who);
    m=(struct msghdr){.msg_name=&who,.msg_namelen=sizeof who,.msg_iov=&v,.msg_iovlen=1};
    IS(rmsg(s,&m,0),n);
    CHECK(!m.msg_flags && m.msg_namelen==sizeof who && who.nl_family==AF_NETLINK && !who.nl_pid);
    CHECK(((struct nlmsghdr *)b)->nlmsg_type==RTM_NEWLINK && ((struct nlmsghdr *)b)->nlmsg_seq==7);
    return 0;
}

static int total, bad;
static void run(const char *name,int (*fn)(int),int arg) {
    pid_t c=fork();
    if (!c) { alarm(20); _exit(fn(arg)); }
    int st=-1;
    int ok=c>0 && waitpid(c,&st,0)==c && WIFEXITED(st) && !WEXITSTATUS(st);
    printf("  %s %d %s status=%x\n",name,arg,ok?"ok":"WRONG",st);
    total++; bad+=!ok;
}
#define ONE(f) run(#f,f,1)
#define BOTH(f) do { run(#f,f,0); run(#f,f,1); } while (0)
int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    BOTH(d_name); BOTH(d_conn); BOTH(d_trunc); BOTH(d_peek); BOTH(d_empty); BOTH(d_short_name);
    BOTH(d_wait); BOTH(d_long); run("d_rw",d_rw,0);
    ONE(un_anonymous); ONE(un_rights); ONE(un_names); ONE(un_peer); ONE(un_end); ONE(un_full);
    BOTH(s_long); BOTH(s_waitall); BOTH(s_signal); BOTH(s_peek); ONE(s_deep); BOTH(s_none); BOTH(s_name);
    ONE(f_two); ONE(f_bad); ONE(f_many); ONE(f_queue); ONE(f_poll); ONE(f_room);
    ONE(e_args); ONE(e_copyout); ONE(e_flags); ONE(n_dump);
    ONE(d_rw); /* last: a read() of a queued unix datagram used to take the CPU with it */
    printf("MSGIO %s cases=%d failures=%d\n",bad?"FAIL":"PASS",total,bad);
    return !!bad;
}
