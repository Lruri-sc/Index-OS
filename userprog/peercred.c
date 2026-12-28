/* SO_PEERCRED: who is at the other end of a unix socket, as recorded when the
 * connection was made (listen / connect / socketpair), and the parts of
 * listen() that recording depends on. Each case runs in its own process.
 * Success marker: PEERCRED PASS. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(t) do { if (!(t)) { \
    printf("    WRONG line=%d errno=%d\n",__LINE__,errno); return 1; } } while (0)
/* The call must fail with exactly this errno. */
#define FAILS(call,e) do { errno=0; long r_=(call); if (r_!=-1 || errno!=(e)) { \
    printf("    WRONG line=%d rc=%ld errno=%d want=%d\n",__LINE__,r_,errno,(e)); return 1; } } while (0)

static struct ucred self(void) {
    return (struct ucred){getpid(),geteuid(),getegid()};
}
static int get(int fd,void *value,socklen_t *len) {
    return syscall(SYS_getsockopt,fd,SOL_SOCKET,SO_PEERCRED,value,len);
}
static int verify(int fd,struct ucred want) {
    struct ucred u={-1,-1,-1};
    socklen_t len=sizeof u;
    int r=get(fd,&u,&len);
    int bad=r || len!=sizeof u || u.pid!=want.pid || u.uid!=want.uid || u.gid!=want.gid;
    if (bad) printf("    rc=%d len=%u pid=%d uid=%u gid=%u want=%d/%u/%u\n",
                    r,len,u.pid,u.uid,u.gid,want.pid,want.uid,want.gid);
    return bad;
}
/* Real ids stay 0; the effective ones are what the peer has to see. */
static int changed(void) {
    return setresgid(-1,1001,-1) || setresuid(-1,1000,-1) ||
           getegid()!=1001 || geteuid()!=1000 || getgid()==getegid() || getuid()==geteuid();
}
static int put(const char *path,const char *text) {
    int f=open(path,O_WRONLY), ok=f>=0 && write(f,text,strlen(text))==(ssize_t)strlen(text);
    return close(f)==0 && ok;
}
static int reap(pid_t c) {
    int st=-1;
    return c<=0 || waitpid(c,&st,0)!=c || !WIFEXITED(st) || WEXITSTATUS(st);
}
static void *in_thread(void *arg) {
    int *v=arg;
    v[2]=getpid()!=gettid() && socketpair(AF_UNIX,SOCK_STREAM,0,v)==0;
    return NULL;
}
static int listening(int fd) {
    int v=-1; socklen_t n=sizeof v;
    return getsockopt(fd,SOL_SOCKET,SO_ACCEPTCONN,&v,&n) ? -1 : v;
}
enum test { STREAM, DGRAM, TCP, PAIR, EFFECTIVE, CHANGE, COPY, INHERIT, THREAD,
            REUSE, SERVER, CLIENT, QUEUED, USER_MAP, PID_VIEW, SHORT, EDGE,
            CROSS, RO_VALUE, RO_LEN, ZERO, NEG_LEN, NO_LEN, BAD_FD, PIPE, SET,
            DGRAM_CONN, RELISTEN, UNKNOWN, GROUPS, LISTEN_BAD, TCP_TWICE, TCP_NOBIND };

static const struct sockaddr_un addr={.sun_family=AF_UNIX,.sun_path="/tmp/peercred"};
static const struct sockaddr *const sa=(const void *)&addr;

/* A second listen() is allowed, keeps the socket listening, and makes the new
 * caller the one that clients see. */
static int relisten(struct ucred before) {
    int ls=socket(AF_UNIX,SOCK_STREAM,0);
    CHECK(ls>=0 && !bind(ls,sa,sizeof addr) && !listen(ls,1));
    int first=socket(AF_UNIX,SOCK_STREAM,0);
    CHECK(first>=0 && !connect(first,sa,sizeof addr) && !verify(first,before));
    pid_t c=fork();
    CHECK(c>=0);
    if (!c) return changed() || listen(ls,4);
    CHECK(!reap(c) && listening(ls)==1);
    int second=socket(AF_UNIX,SOCK_STREAM,0);
    CHECK(second>=0 && !connect(second,sa,sizeof addr)); /* the backlog is 4 now */
    CHECK(!verify(second,(struct ucred){c,1000,1001}));
    CHECK(!verify(first,before));                        /* already recorded */
    for (int i=0;i<2;i++) {
        int s=accept(ls,NULL,NULL);
        CHECK(s>=0 && !verify(s,before) && !listening(s));
    }
    return 0;
}

static int tcp_listen(int bound) {
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    socklen_t n=sizeof a;
    int s=socket(AF_INET,SOCK_STREAM,0), c=socket(AF_INET,SOCK_STREAM,0);
    CHECK(s>=0 && c>=0);
    if (bound) CHECK(!bind(s,(void *)&a,sizeof a) && !listen(s,1) && listening(s)==1);
    CHECK(!listen(s,4) && listening(s)==1);
    CHECK(!getsockname(s,(void *)&a,&n) && a.sin_port);
    a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    CHECK(!connect(c,(void *)&a,sizeof a));
    int d=accept(s,NULL,NULL);
    char b=0;
    CHECK(d>=0 && write(c,"x",1)==1 && read(d,&b,1)==1 && b=='x');
    FAILS(listen(c,1),EINVAL);                           /* connected */
    CHECK(!verify(d,(struct ucred){0,-1,-1}));           /* no identity over TCP */
    return 0;
}

static int listen_bad(void) {
    int p[2],sv[2];
    CHECK(!pipe(p) && !socketpair(AF_UNIX,SOCK_STREAM,0,sv));
    int udp=socket(AF_INET,SOCK_DGRAM,0), un=socket(AF_UNIX,SOCK_STREAM,0), dg=socket(AF_UNIX,SOCK_DGRAM,0);
    CHECK(udp>=0 && un>=0 && dg>=0);
    FAILS(listen(p[0],1),ENOTSOCK);
    FAILS(listen(udp,1),EOPNOTSUPP);
    FAILS(listen(dg,1),EOPNOTSUPP);
    FAILS(listen(un,1),EINVAL);                          /* no name to be found by */
    FAILS(listen(sv[0],1),EINVAL);
    CHECK(!close(un));
    FAILS(listen(un,1),EBADF);
    return 0;
}

/* Identity questions without an answer must be refused, not answered with
 * zeros: SO_PEERSEC without a security module, and SO_PEERPIDFD. */
static int unknown(int fd) {
    static const int opts[]={31,77};
    for (unsigned i=0;i<2;i++) {
        unsigned char b[16];
        memset(b,0xa5,sizeof b);
        socklen_t n=sizeof b;
        FAILS(getsockopt(fd,SOL_SOCKET,opts[i],b,&n),ENOPROTOOPT);
        for (unsigned j=0;j<sizeof b;j++) CHECK(b[j]==0xa5);
        CHECK(n==sizeof b);
    }
    return 0;
}

/* SO_PEERGROUPS: the creator's supplementary groups, as getgroups() has them. */
static int groups(int fd) {
    enum { OPT=59 };
    gid_t mine[64], got[64];
    int count=getgroups(64,mine);
    CHECK(count>=0);
    memset(got,0xa5,sizeof got);
    socklen_t n=sizeof got;
    CHECK(!getsockopt(fd,SOL_SOCKET,OPT,got,&n) && n==count*sizeof(gid_t) && !memcmp(got,mine,n));
    CHECK(((unsigned char *)got)[n]==0xa5);
    FAILS(setsockopt(fd,SOL_SOCKET,OPT,got,sizeof(int)),ENOPROTOOPT);
    int alone=socket(AF_UNIX,SOCK_STREAM,0);
    CHECK(alone>=0);
    n=sizeof got;
    FAILS(getsockopt(alone,SOL_SOCKET,OPT,got,&n),ENODATA);
    return 0;
}

static int check_one(enum test t) {
    struct ucred want=self(),none={0,-1,-1},value={-1,-1,-1};
    int sv[3]={-1,-1,-1};
    unlink(addr.sun_path);
    if (t<=TCP) {
        int s=socket(t==TCP?AF_INET:AF_UNIX,t==DGRAM?SOCK_DGRAM:SOCK_STREAM,0);
        CHECK(s>=0);
        return verify(s,none);
    }
    if (t==DGRAM_CONN) { /* connect() on a datagram socket only sets an address */
        int a=socket(AF_UNIX,SOCK_DGRAM,0), b=socket(AF_UNIX,SOCK_DGRAM,0);
        CHECK(a>=0 && b>=0 && !bind(a,sa,sizeof addr) && !connect(b,sa,sizeof addr));
        return verify(b,none) | verify(a,none);
    }
    if (t==RELISTEN) return relisten(want);
    if (t==LISTEN_BAD) return listen_bad();
    if (t==TCP_TWICE || t==TCP_NOBIND) return tcp_listen(t==TCP_TWICE);
    if (t==SERVER || t==CLIENT || t==QUEUED) {
        int ls=socket(AF_UNIX,SOCK_STREAM,0);
        /* (Who may write to that file may connect.) */
        CHECK(ls>=0 && !bind(ls,sa,sizeof addr) && !chmod(addr.sun_path,0777) && !listen(ls,4));
        if (t==SERVER) return verify(ls,want);
        pid_t c=fork();
        CHECK(c>=0);
        if (!c) {
            close(ls);
            int fd=socket(AF_UNIX,SOCK_STREAM,0);
            CHECK(fd>=0 && !changed() && !connect(fd,sa,sizeof addr));
            return t==CLIENT ? verify(fd,want) : 0;
        }
        /* The client's credentials on the queued endpoint must survive its
         * exit. Its getpid is the fork return seen by this listener. */
        CHECK(!reap(c));
        if (t==CLIENT) return 0;
        int fd=accept(ls,NULL,NULL);
        CHECK(fd>=0);
        return verify(fd,(struct ucred){c,1000,1001});
    }
    if (t==EFFECTIVE) {
        CHECK(!changed());
        want=self();
    }
    if (t==THREAD) {
        pthread_t worker;
        CHECK(!pthread_create(&worker,NULL,in_thread,sv) && !pthread_join(worker,NULL) && sv[2]==1);
    } else CHECK(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,sv));
    int fd=sv[0];
    if (t==UNKNOWN) return unknown(fd);
    if (t==GROUPS) return groups(fd);
    if (t==CHANGE) CHECK(!changed());
    if (t==COPY || t==REUSE) {
        fd=dup(sv[0]);
        CHECK(fd>=0 && !close(sv[0]) && !close(sv[1]));
        if (t==REUSE) CHECK(!changed() && !socketpair(AF_UNIX,SOCK_STREAM,0,sv));
    }
    if (t==INHERIT || t==PID_VIEW) {
        if (t==PID_VIEW) CHECK(!unshare(CLONE_NEWPID));
        pid_t c=fork();
        CHECK(c>=0);
        if (!c) {
            if (t==PID_VIEW) {
                CHECK(getpid()==1);
                /* made inside: visible under the number it has in here */
                int in[2];
                CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,in) && !verify(in[0],self()));
                want.pid=0;
            }
            return verify(fd,want);
        }
        return reap(c);
    }
    if (t==USER_MAP) {
        CHECK(!setgid(1001) && !setuid(1000) && !prctl(PR_SET_DUMPABLE,1) && !unshare(CLONE_NEWUSER));
        /* until it is written who they are in there, they are nobody (65534) */
        CHECK(put("/proc/self/uid_map","0 1000 1") && put("/proc/self/setgroups","deny") && put("/proc/self/gid_map","0 1001 1"));
        CHECK(getuid()==0 && getgid()==0);
        int in[2];
        CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,in) && !verify(in[0],self()));
        want.uid=want.gid=65534;
    }
    if (t<SHORT) return verify(fd,want);
    socklen_t n=sizeof value;
    size_t page=sysconf(_SC_PAGESIZE);
    unsigned char *m=mmap(NULL,2*page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(m!=MAP_FAILED && !mprotect(m+page,page,PROT_NONE));
    socklen_t *ro=(void *)m;
    *ro=n;
    switch (t) {
    case SHORT:
        for (n=1;n<sizeof want;n++) {
            unsigned char buf[sizeof want+1];
            memset(buf,0xa5,sizeof buf);
            socklen_t cap=n;
            CHECK(!get(fd,buf,&cap) && cap==n && !memcmp(buf,&want,n) && buf[n]==0xa5);
        }
        break;
    case EDGE:
        n=sizeof value+1;
        CHECK(!get(fd,m+page-sizeof value,&n) && n==sizeof value && !memcmp(m+page-n,&want,n));
        break;
    case CROSS:
        FAILS(get(fd,m+page-sizeof value+1,&n),EFAULT);
        CHECK(n==sizeof value);
        break;
    case RO_VALUE:
        CHECK(!mprotect(m,page,PROT_READ));
        FAILS(get(fd,m,&n),EFAULT);
        CHECK(*ro==sizeof value);
        break;
    case RO_LEN:
        CHECK(!mprotect(m,page,PROT_READ));
        FAILS(get(fd,&value,ro),EFAULT);
        CHECK(!memcmp(&value,&want,sizeof want));
        break;
    case ZERO: n=0; CHECK(!get(fd,NULL,&n) && !n); break;
    case NEG_LEN: n=(socklen_t)-1; FAILS(get(fd,&value,&n),EINVAL); break;
    case NO_LEN: FAILS(get(fd,&value,NULL),EFAULT); break;
    case BAD_FD: CHECK(!close(fd)); FAILS(get(fd,NULL,NULL),EBADF); break;
    case PIPE: {
        int p[2];
        CHECK(!pipe(p));
        FAILS(get(p[0],&value,&n),ENOTSOCK);
        break;
    }
    case SET:
        FAILS(setsockopt(fd,SOL_SOCKET,SO_PEERCRED,&value,n),ENOPROTOOPT);
        FAILS(setsockopt(fd,SOL_SOCKET,SO_PEERCRED,&value,sizeof(int)),ENOPROTOOPT);
        FAILS(setsockopt(fd,SOL_SOCKET,SO_PEERCRED,&value,3),EINVAL);
        FAILS(setsockopt(fd,SOL_SOCKET,SO_PEERCRED,NULL,n),EFAULT);
        return verify(fd,want);
    default: return 1;
    }
    return 0;
}

#define CASE(t) {#t,t}
int main(void) {
    static const struct {const char *name; enum test t;} cases[]={
        CASE(STREAM),CASE(DGRAM),CASE(TCP),CASE(PAIR),CASE(EFFECTIVE),CASE(CHANGE),CASE(COPY),
        CASE(INHERIT),CASE(THREAD),CASE(REUSE),CASE(SERVER),CASE(CLIENT),CASE(QUEUED),
        CASE(USER_MAP),CASE(PID_VIEW),CASE(SHORT),CASE(EDGE),CASE(CROSS),CASE(RO_VALUE),
        CASE(RO_LEN),CASE(ZERO),CASE(NEG_LEN),CASE(NO_LEN),CASE(BAD_FD),CASE(PIPE),CASE(SET),
        CASE(DGRAM_CONN),CASE(RELISTEN),CASE(UNKNOWN),CASE(GROUPS),CASE(LISTEN_BAD),CASE(TCP_TWICE),CASE(TCP_NOBIND)
    };
    setvbuf(stdout,NULL,_IONBF,0);
    unsigned n=sizeof cases/sizeof cases[0],bad=0;
    for (unsigned i=0;i<n;i++) {
        pid_t c=fork();
        if (!c) { alarm(60); _exit(check_one(cases[i].t)); }
        int failed=reap(c);
        printf("  %s %s status=%d\n",cases[i].name,failed?"WRONG":"ok",failed);
        bad+=failed;
    }
    printf("PEERCRED %s cases=%u failures=%u\n",bad?"FAIL":"PASS",n,bad);
    return !!bad;
}
