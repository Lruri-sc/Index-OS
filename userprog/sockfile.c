/* The name of a unix socket is a file: made by bind(), found by connect() and sendto(), with
 * an owner and permissions, renamed, linked and removed like others. And the sockets behind it:
 * streams, packets, datagrams. The answers are those of Linux 6.12 (net/unix/af_unix.c).
 *   sockfile [part of a name]                            Marker: SOCKFILE PASS */
#define _GNU_SOURCE
#include <dirent.h>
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
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(t) do { if (!(t)) { printf("    WRONG line=%d errno=%d\n",__LINE__,errno); bad=1; } } while (0)
#define IS(got,want) do { errno=0; long g_=(long)(got), w_=(long)(want); if (g_!=w_) { \
    printf("    WRONG line=%d got=%ld want=%ld errno=%d\n",__LINE__,g_,w_,errno); bad=1; } } while (0)
#define FAILS(call,e) do { errno=0; long r_=(long)(call); if (r_!=-1 || errno!=(e)) { \
    printf("    WRONG line=%d rc=%ld errno=%d want=%d\n",__LINE__,r_,r_==-1?errno:0,(e)); bad=1; } } while (0)
#define SAYS(got,want) do { const char *g_=(got); if (!g_ || strcmp(g_,want)) { \
    printf("    WRONG line=%d \"%.200s\" instead of \"%.200s\"\n",__LINE__,g_?g_:"(none)",want); bad=1; } } while (0)
static int bad;
static char T[32], name_[8][160];
static const char *in(const char *leaf) { static int k; k=(k+1)%8; snprintf(name_[k],sizeof name_[k],"%s/%s",T,leaf); return name_[k]; }
static int makes(const char *p) { int f=open(p,O_WRONLY|O_CREAT|O_EXCL,0644); if (f<0) return -1; if (write(f,"text",4)<0) {} return close(f); }
static mode_t mode(const char *p) { struct stat s; return lstat(p,&s)?0:s.st_mode; }
static void clear(void) { char c[120]; if (chdir("/")) {} snprintf(c,sizeof c,"/bin/busybox rm -rf %s",T); if (system(c)) printf("    (rm)\n"); }
static void set_up(void) {
    clear();
    if (mkdir(T,0755) || chdir(T)) { printf("    no %s: %s\n",T,strerror(errno)); exit(3); }
}
static void user(void) { if (setgid(1000) || setuid(1000)) { printf("    no user\n"); _exit(3); } }
static int in_child(void (*f)(void),int how) { /* f in a process of its own; `how` for clone() */
    fflush(stdout);
    pid_t c=(pid_t)syscall(SYS_clone,(long)how|SIGCHLD,0L,0L,0L,0L);
    if (!c) { bad=0; alarm(60); f(); fflush(stdout); _exit(bad); }
    int st=-1;
    if (c<0 || waitpid(c,&st,0)!=c) printf("    (clone: %s)\n",strerror(errno));
    return st;
}
static void asleep(pid_t p) { /* until it sleeps */
    char b[256];
    for (time_t end=time(0)+20;time(0)<end;sched_yield()) {
        snprintf(b,sizeof b,"/proc/%d/stat",p); int f=open(b,O_RDONLY); ssize_t n=read(f,b,sizeof b-1); close(f);
        b[n>0?n:0]=0; char *e=strrchr(b,')'); if (e && e[2]=='S') return;
    }
}

#define NONE MSG_DONTWAIT
static int sk(int type) { return socket(AF_UNIX,type,0); }
static socklen_t at(struct sockaddr_un *a,const char *p,size_t n) { memset(a,0,sizeof *a); a->sun_family=AF_UNIX; memcpy(a->sun_path,p,n); return offsetof(struct sockaddr_un,sun_path)+n; }
static int binds(int s,const char *p) { struct sockaddr_un a={0}; return bind(s,(void *)&a,at(&a,p,strlen(p)+1)); }
static int conn(int s,const char *p) { struct sockaddr_un a={0}; return connect(s,(void *)&a,at(&a,p,strlen(p)+1)); }
static long to(int s,const char *p,const char *what,size_t n) { struct sockaddr_un a={0}; return sendto(s,what,n,NONE,(void *)&a,at(&a,p,strlen(p)+1)); }
static int hidden(int s,const char *p,int (*how)(int,const struct sockaddr *,socklen_t)) { struct sockaddr_un a={0}; char n[64]={0}; strcpy(n+1,p); return how(s,(void *)&a,at(&a,n,strlen(p)+1)); }
static int server(int type,const char *p) { int s=sk(type); if (s>=0 && !binds(s,p) && (type==SOCK_DGRAM || !listen(s,4))) return s; int e=errno; close(s); errno=e; return -1; }
static int client(int type,const char *p) { int s=sk(type); if (s>=0 && !conn(s,p)) return s; int e=errno; close(s); errno=e; return -1; }
static const char *called(int s,int peer) { static struct sockaddr_un a; socklen_t n=sizeof a; memset(&a,0,sizeof a); if ((peer?getpeername:getsockname)(s,(void *)&a,&n)) return "(none)"; if (n>2 && !a.sun_path[0]) a.sun_path[0]='@'; return a.sun_path; }
static int option(int s,int o) { int v=-1; socklen_t n=sizeof v; return getsockopt(s,SOL_SOCKET,o,&v,&n)?-errno:v; }
static int polls(int s,int what) { struct pollfd p={s,(short)what,0}; return poll(&p,1,0)<0?-errno:p.revents; }
static long gets_(int s,char *b,size_t n) { memset(b,0,n); return recv(s,b,n-1,NONE); }
static int meets(int ls,const char *p,int type) { /* somebody who connects to p comes out at ls */
    int c=client(type,p); if (c<0) return -errno;
    int a=accept(ls,0,0), ok=0; char b[8];
    if (a>=0 && send(c,"hi",2,0)==2 && gets_(a,b,sizeof b)==2 && !strcmp(b,"hi")) ok=1;
    close(a); close(c); return ok;
}
static int passes(int s,int fd) {
    char c='x', room[CMSG_SPACE(sizeof(int))]={0}; struct iovec v={&c,1}; struct msghdr m={.msg_iov=&v,.msg_iovlen=1,.msg_control=room,.msg_controllen=sizeof room};
    struct cmsghdr *h=CMSG_FIRSTHDR(&m); h->cmsg_level=SOL_SOCKET; h->cmsg_type=SCM_RIGHTS; h->cmsg_len=CMSG_LEN(sizeof fd); memcpy(CMSG_DATA(h),&fd,sizeof fd);
    return (int)sendmsg(s,&m,NONE);
}
static int passed(int s) {
    char c, room[CMSG_SPACE(sizeof(int))]={0}; struct iovec v={&c,1}; struct msghdr m={.msg_iov=&v,.msg_iovlen=1,.msg_control=room,.msg_controllen=sizeof room}; int fd=-1;
    if (recvmsg(s,&m,NONE)<0) return -1;
    struct cmsghdr *h=CMSG_FIRSTHDR(&m); if (h) memcpy(&fd,CMSG_DATA(h),sizeof fd);
    return fd;
}

static void the_file(void) { /* what bind() makes, and what closing the socket leaves */
    struct stat s;
    umask(022);
    for (int type=SOCK_STREAM;type<=SOCK_SEQPACKET;type+=type==SOCK_STREAM?1:3) {
        int f=server(type,"x"); CHECK(f>=0); IS(lstat("x",&s),0); IS(s.st_mode,S_IFSOCK|0755); IS(s.st_uid,0); IS(s.st_nlink,1); IS(s.st_size,0);
        DIR *d=opendir("."); int seen=0; for (struct dirent *e;(e=readdir(d));) if (!strcmp(e->d_name,"x")) seen=e->d_type; closedir(d); IS(seen,DT_SOCK);
        close(f); IS(mode("x"),S_IFSOCK|0755); FAILS(client(type,"x"),ECONNREFUSED); FAILS(server(type,"x"),EADDRINUSE);
        IS(unlink("x"),0); FAILS(client(type,"x"),ENOENT); CHECK((f=server(type,"x"))>=0); IS(unlink("x"),0); close(f); IS(mode("x"),0);
    }
    IS(system("s=$(/bin/busybox ls -l | /bin/busybox wc -l); exit $s"),256); /* ("total 0") */
}
static void its_mode(void) { /* the umask, fchmod() on the socket, the directory's group */
    struct stat s;
    umask(077); int f=server(SOCK_STREAM,"a"); IS(mode("a"),S_IFSOCK|0700); close(f);
    umask(022); f=sk(SOCK_STREAM); IS(fstat(f,&s),0); IS(s.st_mode,S_IFSOCK|0777); IS(fchmod(f,0620),0); IS(fstat(f,&s),0); IS(s.st_mode,S_IFSOCK|0620); IS(binds(f,"b"),0); IS(mode("b"),S_IFSOCK|0600);
    IS(fchmod(f,0777),0); IS(mode("b"),S_IFSOCK|0600); IS(chmod("b",0666),0); IS(mode("b"),S_IFSOCK|0666); IS(chown("b",5,6),0); IS(lstat("b",&s),0); IS(s.st_uid,5); IS(s.st_gid,6); close(f);
    IS(mkdir("g",0755),0); IS(chown("g",0,77),0); IS(chmod("g",02775),0); f=server(SOCK_DGRAM,"g/c"); IS(lstat("g/c",&s),0); IS(s.st_gid,77); close(f);
}
static void other_names(void) { /* the file is what counts, whatever it is called */
    int s=server(SOCK_STREAM,in("a")); CHECK(s>=0);
    IS(link("a","b"),0); IS(rename("a","c"),0); IS(symlink("c","l"),0); IS(mkdir("d",0755),0); IS(symlink("../l","d/l"),0);
    FAILS(client(SOCK_STREAM,"a"),ENOENT); IS(meets(s,"b",SOCK_STREAM),1); IS(meets(s,in("c"),SOCK_STREAM),1); IS(meets(s,"l",SOCK_STREAM),1); IS(meets(s,"d/l",SOCK_STREAM),1); IS(meets(s,"d/../c",SOCK_STREAM),1); IS(meets(s,"./c",SOCK_STREAM),1);
    IS(rename("c","d/c"),0); FAILS(client(SOCK_STREAM,"l"),ENOENT); IS(meets(s,"d/c",SOCK_STREAM),1); SAYS(called(s,0),in("a"));
    int c=client(SOCK_STREAM,"b"), a=accept(s,0,0); CHECK(c>=0 && a>=0); SAYS(called(c,1),in("a")); SAYS(called(a,0),in("a")); SAYS(called(a,1),"");
    IS(unlink("b"),0); IS(unlink("d/c"),0); FAILS(client(SOCK_STREAM,"d/c"),ENOENT); char b[8]; IS(send(c,"on",2,0),2); IS(gets_(a,b,sizeof b),2); close(c); close(a); close(s);
}
static void in_use(void) { /* a name can be had once, whatever has it; removed, it is free, the old socket or not */
    char b[8];
    int s=server(SOCK_STREAM,"x"), t=sk(SOCK_STREAM), u=sk(SOCK_DGRAM); FAILS(binds(t,"x"),EADDRINUSE); FAILS(binds(u,"x"),EADDRINUSE);
    IS(unlink("x"),0); IS(binds(t,"x"),0); IS(listen(t,4),0); IS(meets(t,"x",SOCK_STREAM),1); fcntl(s,F_SETFL,O_NONBLOCK); FAILS(accept(s,0,0),EAGAIN); close(s); IS(meets(t,"x",SOCK_STREAM),1); close(t);
    IS(makes("f"),0); FAILS(binds(u,"f"),EADDRINUSE); int f=open("f",O_RDONLY); IS(read(f,b,8),4); close(f); IS(mkdir("d",0755),0); FAILS(binds(u,"d"),EADDRINUSE);
    IS(symlink("nowhere","l"),0); FAILS(binds(u,"l"),EADDRINUSE); IS(mode("nowhere"),0); IS(mkfifo("p",0644),0); FAILS(binds(u,"p"),EADDRINUSE); IS(binds(u,"free"),0); close(u);
}
static void user_binds(void) { user(); int s=sk(SOCK_STREAM); FAILS(binds(s,"mine"),EACCES); FAILS(binds(s,"shut/x"),EACCES); IS(binds(s,"open/x"),0); struct stat st; IS(lstat("open/x",&st),0); IS(st.st_uid,1000); }
static void no_name(void) { /* what bind() refuses, and then nothing is left behind */
    struct sockaddr_un a={0};
    char path[128]={0};
    int s=sk(SOCK_STREAM);
    IS(makes("f"),0); IS(mkdir("d",0755),0); IS(mkdir("shut",0700),0); IS(mkdir("open",0777),0); IS(chmod("open",0777),0);
    FAILS(binds(s,"none/x"),ENOENT); FAILS(binds(s,"f/x"),ENOTDIR); FAILS(binds(s,"x/"),ENOENT); FAILS(binds(s,"d/"),EADDRINUSE); FAILS(binds(s,"d/.."),EADDRINUSE); FAILS(binds(s,"/"),EADDRINUSE);
    FAILS(bind(s,(void *)&a,at(&a,"x",2)+200),EINVAL); a.sun_family=AF_INET; FAILS(bind(s,(void *)&a,sizeof a),EINVAL); IS(mode("x"),0);
    IS(binds(s,"d/x"),0); FAILS(binds(s,"d/y"),EINVAL); IS(mode("d/y"),0); FAILS(binds(s,"d/x"),EADDRINUSE); FAILS(hidden(s,"sockfile",bind),EINVAL); FAILS(bind(s,(void *)&a,2),EINVAL); close(s);
    IS(in_child(user_binds,0),0);
    /* all of sun_path, without a NUL */
    snprintf(path,sizeof path,"%s/",T); memset(path+strlen(path),'n',108-strlen(path)); s=sk(SOCK_DGRAM); IS(bind(s,(void *)&a,at(&a,path,108)),0); IS(mode(path),S_IFSOCK|0755); int c=sk(SOCK_DGRAM); IS(connect(c,(void *)&a,at(&a,path,108)),0);
    struct { struct sockaddr_un un; char more[8]; } got; socklen_t n=sizeof got; memset(&got,0,sizeof got); IS(getsockname(s,(void *)&got,&n),0); IS(n,111); SAYS(got.un.sun_path,path); close(c); close(s);
    /* none at all: one is chosen, and it is no file */
    s=sk(SOCK_STREAM); a.sun_family=AF_UNIX; IS(bind(s,(void *)&a,2),0); n=sizeof got; IS(getsockname(s,(void *)&got,&n),0); IS(n,8); CHECK(!got.un.sun_path[0]); IS(bind(s,(void *)&a,2),0); close(s);
}
static void user_connects(void) {
    user(); FAILS(client(SOCK_STREAM,"x"),EACCES); FAILS(client(SOCK_STREAM,"shut/y"),EACCES); int d=sk(SOCK_DGRAM); FAILS(to(d,"g",".",1),EACCES); FAILS(conn(d,"g"),EACCES);
    IS(chmod("x",0777),-1); int c=client(SOCK_STREAM,"w"); CHECK(c>=0);
}
static void no_way(void) { /* what connect() refuses, and why */
    umask(022);
    int s=server(SOCK_STREAM,"x"), y=server(SOCK_STREAM,"y"), g=server(SOCK_DGRAM,"g"), w=server(SOCK_STREAM,"w"), c=sk(SOCK_STREAM);
    IS(mkdir("shut",0700),0); IS(rename("y","shut/y"),0); IS(chmod("w",0722),0); IS(makes("f"),0); IS(mkdir("d",0755),0); IS(symlink("m","l"),0); IS(symlink("l","m"),0); IS(mknod("made",S_IFSOCK|0755,0),0); IS(mode("made"),S_IFSOCK|0755);
    FAILS(conn(c,"none"),ENOENT); FAILS(conn(c,"f/x"),ENOTDIR); FAILS(conn(c,"x/"),ENOTDIR); FAILS(conn(c,"f"),ECONNREFUSED); FAILS(conn(c,"d"),ECONNREFUSED); FAILS(conn(c,"made"),ECONNREFUSED); FAILS(conn(c,"l"),ELOOP); FAILS(conn(c,"g"),EPROTOTYPE);
    int d=sk(SOCK_DGRAM), q=sk(SOCK_SEQPACKET), only=sk(SOCK_STREAM); FAILS(conn(d,"x"),EPROTOTYPE); FAILS(to(d,"x",".",1),EPROTOTYPE); FAILS(conn(q,"x"),EPROTOTYPE); IS(binds(only,"only"),0); FAILS(conn(c,"only"),ECONNREFUSED);
    IS(in_child(user_connects,0),0); IS(conn(c,"x"),0); FAILS(conn(c,"x"),EISCONN); FAILS(conn(c,"none"),ENOENT); FAILS(conn(s,"x"),EINVAL); FAILS(conn(s,"only"),ECONNREFUSED); FAILS(listen(c,1),EINVAL); FAILS(listen(sk(SOCK_STREAM),1),EINVAL); FAILS(listen(d,1),EOPNOTSUPP);
    close(s); close(y); close(g); close(w); close(c); close(d); close(q); close(only);
}
static void as_a_file(void) { /* what else can be done with it, and what cannot */
    struct stat s;
    char b[8], *v[]={(char *)"x",0};
    int f=server(SOCK_STREAM,"x"), p;
    FAILS(open("x",O_RDONLY),ENXIO); FAILS(open("x",O_RDWR|O_NONBLOCK),ENXIO); FAILS(open("x",O_WRONLY|O_CREAT|O_TRUNC,0644),ENXIO); FAILS(open("x",O_RDONLY|O_CREAT|O_EXCL,0644),EEXIST); FAILS(truncate("x",0),EINVAL); FAILS(execv("x",v),EACCES); FAILS(readlink("x",b,8),EINVAL); FAILS(open("x",O_RDONLY|O_DIRECTORY),ENOTDIR); FAILS(chdir("x"),ENOTDIR);
    CHECK((p=open("x",O_PATH))>=0); IS(fstat(p,&s),0); IS(s.st_mode&S_IFMT,S_IFSOCK); FAILS(read(p,b,1),EBADF); struct stat t; IS(lstat("x",&t),0); IS(s.st_ino,t.st_ino); IS(unlink("x"),0); IS(fstat(p,&s),0); IS(s.st_nlink,0); close(p);
    FAILS(mknod("none/x",S_IFSOCK|0600,0),ENOENT); IS(mknod("m",S_IFSOCK|0600,0),0); FAILS(mknod("m",S_IFSOCK|0600,0),EEXIST); IS(access("m",R_OK|W_OK),0); struct timespec when[2]={{1000,0},{2000,0}}; IS(utimensat(AT_FDCWD,"m",when,0),0); IS(lstat("m",&s),0); IS(s.st_mtime,2000); IS(rename("m","n"),0); IS(unlink("n"),0); close(f);
}
static void net_of_its_own(void) {
    int s=sk(SOCK_STREAM), c=sk(SOCK_STREAM); FAILS(hidden(c,"sockfile",connect),ECONNREFUSED); IS(hidden(s,"sockfile",bind),0); IS(listen(s,1),0); IS(hidden(c,"sockfile",connect),0); close(c);
    c=client(SOCK_STREAM,"x"); CHECK(c>=0); IS(send(c,"in",2,0),2); char b[8]; IS(recv(c,b,8,0),3);
}
static void no_file(void) { /* names that begin with a zero byte */
    int s=sk(SOCK_STREAM), d=sk(SOCK_DGRAM), t=sk(SOCK_STREAM), q=sk(SOCK_SEQPACKET), c=sk(SOCK_STREAM);
    IS(hidden(s,"sockfile",bind),0); IS(hidden(d,"sockfile",bind),0); FAILS(hidden(t,"sockfile",bind),EADDRINUSE); FAILS(hidden(t,"sockfile",connect),ECONNREFUSED); FAILS(hidden(q,"sockfile",connect),ECONNREFUSED); IS(listen(s,1),0); IS(hidden(c,"sockfile",connect),0); SAYS(called(c,1),"@sockfile");
    close(c); close(t); close(q); int x=server(SOCK_STREAM,"x"); fflush(stdout);
    pid_t p=(pid_t)syscall(SYS_clone,(long)CLONE_NEWNET|SIGCHLD,0L,0L,0L,0L); if (!p) { bad=0; alarm(60); net_of_its_own(); fflush(stdout); _exit(bad); }
    int a=accept(x,0,0), st; char b[8]; CHECK(a>=0); IS(recv(a,b,8,0),2); IS(send(a,"out",3,0),3); IS(waitpid(p,&st,0),p); IS(st,0); close(a); close(x);
    close(s); s=sk(SOCK_STREAM); IS(hidden(s,"sockfile",bind),0); close(s); close(d);
}
static void datagrams(void) { /* a connected one has its peer, and is had by it */
    char b[8];
    struct sockaddr none={.sa_family=AF_UNSPEC};
    int r=server(SOCK_DGRAM,"r"), s=sk(SOCK_DGRAM); IS(conn(s,"r"),0); IS(rename("r","r2"),0); IS(send(s,"1",1,NONE),1); IS(gets_(r,b,8),1); SAYS(called(s,1),"r"); close(r); IS(polls(s,POLLOUT),POLLOUT); FAILS(send(s,"2",1,NONE),ECONNREFUSED); FAILS(send(s,"3",1,NONE),ENOTCONN); SAYS(called(s,1),"(none)"); close(s);
    int x=server(SOCK_DGRAM,"x"), y=server(SOCK_DGRAM,"y"), z=server(SOCK_DGRAM,"z"); IS(conn(x,"y"),0); IS(conn(y,"x"),0); FAILS(conn(z,"x"),EPERM); FAILS(to(z,"x",".",1),EPERM); IS(to(x,"z","o",1),1); IS(gets_(z,b,8),1);
    /* what the old peer has sent is dropped, and it hears of that */
    IS(send(y,"lost",4,NONE),4); IS(option(y,SO_ERROR),0); IS(conn(x,"z"),0); FAILS(gets_(x,b,8),EAGAIN); IS(polls(y,0),POLLERR); IS(option(y,SO_ERROR),ECONNRESET); IS(option(y,SO_ERROR),0); FAILS(send(y,".",1,NONE),EPERM);
    IS(connect(x,&none,sizeof none),0); IS(send(y,"back",4,NONE),4); IS(gets_(x,b,8),4); IS(conn(x,"y"),0); IS(send(y,"lost",4,NONE),4); IS(connect(x,&none,sizeof none),0); FAILS(gets_(x,b,8),EAGAIN); FAILS(recv(y,b,8,NONE),ECONNRESET); FAILS(recv(y,b,8,NONE),EAGAIN);
    IS(conn(x,"x"),0); IS(send(x,"me",2,NONE),2); IS(gets_(x,b,8),2); IS(polls(x,POLLOUT),POLLOUT); close(x); close(y); close(z);
}
static void what_first(void) { /* of two reasons, the one that Linux gives */
    static char big[300000];
    struct sockaddr_un a;
    int s=sk(SOCK_DGRAM), r=server(SOCK_DGRAM,"r"); FAILS(send(s,big,sizeof big,NONE),ENOTCONN); FAILS(to(s,"none",big,sizeof big),EMSGSIZE); FAILS(to(s,"none",(char *)8,4),EFAULT); FAILS(to(s,"none",".",1),ENOENT); socklen_t n=at(&a,"r",2); a.sun_family=AF_INET; FAILS(sendto(s,big,sizeof big,NONE,(void *)&a,n),EINVAL); a.sun_family=AF_UNIX; FAILS(sendto(s,".",1,NONE|MSG_OOB,(void *)&a,n),EOPNOTSUPP);
    IS(shutdown(r,SHUT_RD),0); FAILS(to(s,"r",".",1),EPIPE); IS(shutdown(s,SHUT_WR),0); FAILS(to(s,"none",".",1),EPIPE); close(s); close(r);
    s=sk(SOCK_STREAM); FAILS(to(s,"none",".",1),EOPNOTSUPP); FAILS(send(s,".",1,NONE),ENOTCONN); FAILS(recv(s,big,1,NONE),EINVAL); close(s); int p[2]; IS(socketpair(AF_UNIX,SOCK_STREAM,0,p),0); FAILS(to(p[0],"none",".",1),EISCONN); close(p[0]); close(p[1]);
}
static void pairs(void) { /* socketpair() of messages */
    char b[8];
    int p[2];
    IS(socketpair(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0,p),0); IS(option(p[0],SO_TYPE),SOCK_DGRAM); IS(fcntl(p[1],F_GETFD),FD_CLOEXEC); IS(send(p[0],"ab",2,0),2); IS(send(p[0],"c",1,0),1); IS(send(p[1],"",0,0),0); IS(gets_(p[1],b,8),2); IS(gets_(p[1],b,8),1); IS(gets_(p[0],b,8),0); FAILS(gets_(p[0],b,8),EAGAIN);
    SAYS(called(p[0],1),""); struct ucred u; socklen_t n=sizeof u; IS(getsockopt(p[0],SOL_SOCKET,SO_PEERCRED,&u,&n),0); IS(u.pid,getpid()); IS(send(p[0],"xyz",3,0),3); close(p[0]); IS(gets_(p[1],b,8),3); FAILS(gets_(p[1],b,8),EAGAIN); FAILS(send(p[1],".",1,0),ECONNREFUSED); FAILS(send(p[1],".",1,0),ENOTCONN); close(p[1]);
    int f=open("/dev/null",O_RDONLY); IS(socketpair(AF_UNIX,SOCK_DGRAM,0,p),0); IS(passes(p[0],f),1); int g=passed(p[1]); CHECK(g>=0); IS(read(g,b,1),0); close(f); close(g); close(p[0]); close(p[1]);
    FAILS(socketpair(AF_INET,SOCK_STREAM,0,p),EOPNOTSUPP); FAILS(socketpair(AF_UNIX,SOCK_RDM,0,p),ESOCKTNOSUPPORT); FAILS(socketpair(AF_UNIX,SOCK_STREAM,6,p),EPROTONOSUPPORT); FAILS(socketpair(AF_UNIX,SOCK_STREAM,0,(int *)8),EFAULT);
    FAILS(sk(SOCK_RDM),ESOCKTNOSUPPORT); FAILS(sk(12),EINVAL); FAILS(socket(AF_UNIX,SOCK_STREAM,6),EPROTONOSUPPORT); FAILS(socket(99,SOCK_STREAM,0),EAFNOSUPPORT); FAILS(socket(AF_INET,SOCK_SEQPACKET,0),ESOCKTNOSUPPORT); int r=socket(AF_UNIX,SOCK_RAW,1); IS(option(r,SO_TYPE),SOCK_DGRAM); close(r);
}
static volatile sig_atomic_t pipes;
static void count(int n) { (void)n; pipes++; }
static void packets(void) { /* SOCK_SEQPACKET: connections that carry messages */
    char b[1100], c4[4];
    int n=-1;
    signal(SIGPIPE,count);
    int q=sk(SOCK_SEQPACKET); IS(option(q,SO_TYPE),SOCK_SEQPACKET); FAILS(send(q,".",1,0),ENOTCONN); FAILS(recv(q,b,1,0),ENOTCONN); IS(polls(q,POLLIN|POLLOUT),POLLHUP|POLLOUT); FAILS(accept(q,0,0),EINVAL);
    int s=server(SOCK_SEQPACKET,"q"); CHECK(s>=0); IS(polls(s,POLLIN|POLLOUT),0); IS(conn(q,"q"),0); IS(option(s,SO_ACCEPTCONN),1); IS(polls(s,POLLIN|POLLOUT),POLLIN); int a=accept(s,0,0); CHECK(a>=0); IS(option(a,SO_TYPE),SOCK_SEQPACKET); SAYS(called(q,1),"q");
    IS(send(q,"one",3,0),3); IS(send(q,"",0,0),0); IS(write(q,b,700),700); IS(to(q,"nobody","three",5),5); IS(ioctl(a,FIONREAD,&n),0); IS(n,708); IS(recv(a,b,sizeof b,0),3); IS(recv(a,b,sizeof b,0),0);
    struct iovec v={c4,4}; struct msghdr m={.msg_iov=&v,.msg_iovlen=1}; IS(recvmsg(a,&m,0),4); IS(m.msg_flags&MSG_TRUNC,MSG_TRUNC); IS(recv(a,c4,4,MSG_TRUNC),5); FAILS(recv(a,b,1,NONE),EAGAIN); FAILS(send(q,b,300000,0),EMSGSIZE);
    int f=open("/dev/null",O_RDONLY), g; IS(passes(a,f),1); CHECK((g=passed(q))>=0); close(f); close(g); IS(send(a,"last",4,0),4); close(a); IS(polls(q,POLLIN|POLLRDHUP),POLLIN|POLLRDHUP|POLLHUP); IS(recv(q,b,sizeof b,0),4); IS(recv(q,b,sizeof b,0),0); IS(recv(q,b,sizeof b,NONE),0); FAILS(send(q,".",1,0),EPIPE); IS(pipes,0); close(q);
    int p[2]; IS(socketpair(AF_UNIX,SOCK_SEQPACKET,0,p),0); IS(shutdown(p[0],SHUT_WR),0); IS(recv(p[1],b,1,NONE),0); IS(send(p[1],"yes",3,0),3); IS(recv(p[0],b,8,0),3); FAILS(send(p[0],".",1,0),EPIPE); close(p[0]); close(p[1]);
    close(s); IS(meets(s=server(SOCK_SEQPACKET,"q2"),"q2",SOCK_SEQPACKET),1); close(s);
}
static void unread(void) { /* what is thrown away with a socket: the one who had sent it is told, once */
    char b[8];
    int p[2];
    IS(socketpair(AF_UNIX,SOCK_STREAM,0,p),0); IS(send(p[0],"abc",3,0),3); IS(send(p[1],"xy",2,0),2); close(p[0]); IS(polls(p[1],POLLIN|POLLOUT),POLLIN|POLLOUT|POLLERR|POLLHUP); IS(gets_(p[1],b,8),3); FAILS(gets_(p[1],b,8),ECONNRESET); IS(gets_(p[1],b,8),0); FAILS(send(p[1],".",1,MSG_NOSIGNAL),EPIPE); close(p[1]);
    IS(socketpair(AF_UNIX,SOCK_STREAM,0,p),0); IS(send(p[1],"xy",2,0),2); close(p[0]); IS(option(p[1],SO_ERROR),ECONNRESET); IS(option(p[1],SO_ERROR),0); IS(gets_(p[1],b,8),0); close(p[1]);
    IS(socketpair(AF_UNIX,SOCK_STREAM,0,p),0); IS(send(p[1],"xy",2,0),2); IS(gets_(p[0],b,8),2); close(p[0]); IS(polls(p[1],POLLIN),POLLIN|POLLHUP); IS(gets_(p[1],b,8),0); close(p[1]);
    IS(socketpair(AF_UNIX,SOCK_SEQPACKET,0,p),0); IS(send(p[0],"abc",3,0),3); IS(send(p[1],"xy",2,0),2); close(p[0]); FAILS(gets_(p[1],b,8),ECONNRESET); IS(gets_(p[1],b,8),3); IS(gets_(p[1],b,8),0); close(p[1]);
    int s=server(SOCK_STREAM,"x"), c=client(SOCK_STREAM,"x"), d=client(SOCK_STREAM,"x"); CHECK(c>=0 && d>=0); int a=accept(s,0,0); close(s); FAILS(gets_(d,b,8),ECONNRESET); IS(gets_(d,b,8),0); FAILS(gets_(c,b,8),EAGAIN); IS(send(a,"on",2,0),2); IS(gets_(c,b,8),2); close(a); close(c); close(d);
}
static void queue(void) { /* connect() waits for a place, unless it must not */
    int s=sk(SOCK_STREAM), c[8], n=0, st;
    IS(binds(s,"x"),0); IS(listen(s,1),0);
    for (;n<8;n++) { c[n]=sk(SOCK_STREAM|SOCK_NONBLOCK); if (conn(c[n],"x")) { int e=errno; IS(e,EAGAIN); close(c[n]); break; } }
    CHECK(n>=1 && n<=2);
    for (int way=0;way<3;way++) {
        fflush(stdout); pid_t p=fork(); if (!p) { alarm(30); close(s); int f=client(SOCK_STREAM,"x"); _exit(way==2 ? f<0 && errno==ECONNREFUSED ? 0 : 1 : f<0); }
        asleep(p); if (way==0) close(accept(s,0,0)); else if (way==1) IS(listen(s,4),0); else { listen(s,1); close(s); }
        IS(waitpid(p,&st,0),p); IS(st,0);
        if (way==1) { while (n<8) { int f=sk(SOCK_STREAM|SOCK_NONBLOCK); if (conn(f,"x")) { close(f); break; } c[n++]=f; } }
    }
    while (n) close(c[--n]);
}
static void mount_kept(void) { /* its file system stays as long as the socket has a name in there */
    if (unshare(CLONE_NEWNS) || mount("none","/",0,MS_REC|MS_PRIVATE,0)) { printf("    no namespace of mounts\n"); bad=1; return; }
    IS(mkdir("m",0755),0); IS(mount("t","m","tmpfs",0,0),0); int s=server(SOCK_STREAM,"m/x"); CHECK(s>=0); FAILS(umount2("m",0),EBUSY); IS(meets(s,"m/x",SOCK_STREAM),1); IS(unlink("m/x"),0); FAILS(umount2("m",0),EBUSY); close(s); IS(umount2("m",0),0);
    /* where nothing can be written nothing can be bound, but those who are there are reached */
    IS(mkdir("d",0755),0); s=server(SOCK_STREAM,"d/x"); IS(mkdir("ro",0755),0); IS(mount("d","ro",0,MS_BIND,0),0); IS(mount(0,"ro",0,MS_REMOUNT|MS_BIND|MS_RDONLY,0),0); int t=sk(SOCK_STREAM); FAILS(binds(t,"ro/y"),EROFS); IS(mode("d/y"),0); IS(meets(s,"ro/x",SOCK_STREAM),1); close(t); close(s); IS(umount2("ro",0),0);
    /* and through an overlay */
    IS(mkdir("lo",0755),0); IS(mkdir("up",0755),0); IS(mkdir("wk",0755),0); IS(mkdir("ov",0755),0); char o[200]; snprintf(o,sizeof o,"lowerdir=%s/lo,upperdir=%s/up,workdir=%s/wk",T,T,T); IS(mount("o","ov","overlay",0,o),0); s=server(SOCK_STREAM,"ov/x"); CHECK(s>=0); IS(mode("up/x"),S_IFSOCK|0755); IS(meets(s,"ov/x",SOCK_STREAM),1); close(s); IS(umount2("ov",0),0);
}
static void jailed(void) { /* the same file from inside a chroot and from outside */
    int s=server(SOCK_STREAM,"x"), st; IS(mkdir("jail",0755),0); fflush(stdout); int up[2]; IS(pipe(up),0);
    pid_t p=fork(); if (!p) { alarm(60); bad=0; if (chroot("jail") || chdir("/")) _exit(9); FAILS(client(SOCK_STREAM,in("x")),ENOENT); int t=server(SOCK_STREAM,"/x"); CHECK(t>=0); if (write(up[1],"1",1)) {} int a=accept(t,0,0); IS(send(a,"jail",4,0),4); fflush(stdout); _exit(bad); }
    char b[8]; IS(read(up[0],b,1),1); int c=client(SOCK_STREAM,"jail/x"); CHECK(c>=0); IS(recv(c,b,8,0),4); IS(waitpid(p,&st,0),p); IS(st,0); IS(mode("jail/x"),S_IFSOCK|0755); FAILS(client(SOCK_STREAM,"jail/x"),ECONNREFUSED); close(c); close(s); close(up[0]); close(up[1]);
}
static void nothing_left(void) { /* names and numbers come back */
    struct statvfs a, b;
    IS(mkdir("d",0755),0); IS(statvfs("d",&a),0);
    for (int i=0;i<150 && !bad;i++) {
        int type=i%3==0?SOCK_STREAM:i%3==1?SOCK_DGRAM:SOCK_SEQPACKET, s=server(type,"d/x"), c=client(type,"d/x"); CHECK(s>=0 && c>=0);
        if (i&1) IS(unlink("d/x"),0);
        IS(send(c,"x",1,0),1); if (i&2) { close(s); close(c); } else { close(c); close(s); }
        if (!(i&1)) IS(unlink("d/x"),0);
    }
    IS(statvfs("d",&b),0); IS(b.f_ffree,a.f_ffree); IS(b.f_bfree,a.f_bfree);
}
static void told(void) { /* inotify */
    char b[1024]; int f=inotify_init1(IN_NONBLOCK); IS(inotify_add_watch(f,".",IN_CREATE|IN_DELETE|IN_ATTRIB|IN_MOVE),1);
    int s=server(SOCK_STREAM,"x"); FAILS(server(SOCK_STREAM,"x"),EADDRINUSE); IS(chmod("x",0600),0); close(s); IS(unlink("x"),0); IS(mknod("y",S_IFSOCK|0600,0),0);
    ssize_t n=read(f,b,sizeof b); int k=0; static const unsigned want[]={IN_CREATE,IN_ATTRIB,IN_DELETE,IN_CREATE}; for (char *q=b;q<b+n;q+=sizeof(struct inotify_event)+((struct inotify_event *)q)->len,k++) if (k<4) IS(((struct inotify_event *)q)->mask,want[k]); IS(k,4); close(f);
}
static void listed(void) { /* /proc/net/unix */
    int s=server(SOCK_STREAM,"s"), d=server(SOCK_DGRAM,"d"), q=server(SOCK_SEQPACKET,"q"), seen=0, h=sk(SOCK_DGRAM); IS(hidden(h,"sockfile",bind),0);
    char line[256], p[128]; unsigned flags, type, state; FILE *f=fopen("/proc/net/unix","r"); CHECK(f!=0);
    while (f && fgets(line,sizeof line,f)) if (sscanf(line,"%*x: %*x %*x %x %x %x %*u %127s",&flags,&type,&state,p)==4) {
        if (!strcmp(p,"s")) { seen|=1; IS(type,1); IS(flags,0x10000); IS(state,1); } if (!strcmp(p,"d")) { seen|=2; IS(type,2); IS(flags,0); } if (!strcmp(p,"q")) { seen|=4; IS(type,5); } if (!strcmp(p,"@sockfile")) seen|=8; }
    if (f) fclose(f); IS(seen,15); close(s); close(d); close(q); close(h);
}
static void nested(void) { /* sockets in the queues of sockets, and only the outermost is closed */
    int i_[7], o[7]; char c;
    for (int i=0;i<7;i++) { int p[2]; IS(socketpair(AF_UNIX,SOCK_STREAM,0,p),0); i_[i]=p[0]; o[i]=p[1]; }
    for (int i=0;i<6;i++) { IS(passes(o[i],i_[i+1]),1); close(i_[i+1]); }
    close(i_[0]); FAILS(recv(o[0],&c,1,NONE),ECONNRESET); for (int i=1;i<7;i++) { if (i<6) FAILS(recv(o[i],&c,1,NONE),ECONNRESET); IS(recv(o[i],&c,1,NONE),0); }
    for (int i=0;i<7;i++) close(o[i]);
}
static void restarted(void) { /* a server that comes and goes, and those who want something of it */
    int *go=mmap(0,4096,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0), st; pid_t p[3];
    fflush(stdout);
    for (int k=0;k<3;k++) if (!(p[k]=fork())) {
        long met=0; char b[8]; alarm(60); bad=0;
        while (!*go) {
            int c=sk(SOCK_STREAM|(k==2?SOCK_NONBLOCK:0)); if (c<0) { sched_yield(); continue; }
            if (conn(c,"x")) { if (errno!=ENOENT && errno!=ECONNREFUSED && !(k==2 && errno==EAGAIN)) { printf("    WRONG connect errno=%d\n",errno); bad=1; } }
            else { long n; fcntl(c,F_SETFL,0); errno=0; n=recv(c,b,8,0); if (n==2) met++; else if (n>0 || (n<0 && errno!=ECONNRESET)) { printf("    WRONG recv %ld errno=%d\n",n,errno); bad=1; } }
            close(c);
        }
        __atomic_fetch_add(go+1,(int)met,__ATOMIC_SEQ_CST); fflush(stdout); _exit(bad);
    }
    for (int i=0;i<400;i++) {
        int s=server(SOCK_STREAM,"x"); if (s<0) { if (errno!=ENFILE) { printf("    WRONG bind errno=%d round %d\n",errno,i); bad=1; } sched_yield(); continue; }
        fcntl(s,F_SETFL,O_NONBLOCK); for (int k=0;k<4;k++) { int a=accept(s,0,0); if (a>=0) { if (send(a,"hi",2,MSG_NOSIGNAL)<0) {} close(a); } else sched_yield(); }
        if (i&1) { close(s); unlink("x"); } else { unlink("x"); close(s); }
    }
    *go=1; for (int k=0;k<3;k++) { waitpid(p[k],&st,0); IS(st,0); }
    printf("    %d of them were answered\n",go[1]); CHECK(go[1]>0);
}

static const struct { const char *name; void (*f)(void); } all[]={
    {"the file",the_file},{"its mode",its_mode},{"other names",other_names},{"in use",in_use},{"no name",no_name},{"no way",no_way},{"as a file",as_a_file},{"no file",no_file},{"datagrams",datagrams},{"what first",what_first},
    {"pairs",pairs},{"packets",packets},{"unread",unread},{"queue",queue},{"mount kept",mount_kept},{"jailed",jailed},{"nothing left",nothing_left},{"told",told},{"listed",listed},{"nested",nested},{"restarted",restarted}};
int main(int c,char **v) {
    setvbuf(stdout,0,_IOLBF,0);
    int wrong=0, ran=0;
    for (int fs=0;fs<2;fs++) {
        strcpy(T,fs?"/tmp/sockfile":"/sockfile.d");
        printf("  %s\n",fs?"tmpfs":"the disk");
        for (unsigned k=0;k<sizeof all/sizeof *all;k++) {
            if (c>1 && !strstr(all[k].name,v[1])) continue;
            fflush(stdout);
            pid_t pid=fork();
            if (!pid) { alarm(90); umask(022); set_up(); all[k].f(); fflush(stdout); _exit(bad); }
            int st=0;
            waitpid(pid,&st,0);
            if (WIFSIGNALED(st)) printf("    WRONG ended by signal %d\n",WTERMSIG(st));
            printf("  %-24s %s\n",all[k].name,st?"WRONG":"ok");
            wrong+=!!st; ran++;
        }
        clear();
    }
    printf("SOCKFILE %s cases=%d wrong=%d\n",wrong?"FAIL":"PASS",ran,wrong);
    return wrong!=0;
}
