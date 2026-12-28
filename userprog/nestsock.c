/* nestsock: a socket in the queue of a socket in the queue of a socket, and the outermost is
 * closed. All of them go with it, however deep they sit. The kernel does that by closing one from
 * inside the closing of the other; it used to copy 11 KiB onto its stack for each, and six of
 * them were more than the stack has. Any user can do this.
 *   nestsock [part of a name]                            Marker: NESTSOCK PASS */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SLOTS 16 /* unix sockets there are in all */
static int bad;
#define CHECK(t) do { if (!(t)) { printf("    WRONG line=%d errno=%d\n",__LINE__,errno); bad=1; } } while (0)

static int give(int to,int fd) { /* the socket `fd` into the queue at the other end of `to` */
    char c='x', room[CMSG_SPACE(sizeof(int))]={0}; struct iovec v={&c,1};
    struct msghdr m={.msg_iov=&v,.msg_iovlen=1,.msg_control=room,.msg_controllen=sizeof room};
    struct cmsghdr *h=CMSG_FIRSTHDR(&m);
    h->cmsg_level=SOL_SOCKET; h->cmsg_type=SCM_RIGHTS; h->cmsg_len=CMSG_LEN(sizeof fd); memcpy(CMSG_DATA(h),&fd,sizeof fd);
    return sendmsg(to,&m,0)==1;
}
static int ended(int s) { char c; ssize_t n=recv(s,&c,1,MSG_DONTWAIT); return n==0 || (n<0 && errno==ECONNRESET); }
static socklen_t named(struct sockaddr_un *a,int i) { /* (a name that is no file) */
    memset(a,0,sizeof *a); a->sun_family=AF_UNIX;
    return offsetof(struct sockaddr_un,sun_path)+1+(socklen_t)snprintf(a->sun_path+1,40,"nestsock.%d",i);
}
static int all_free(void) { /* every socket is to be had again (those of a killed process within a moment) */
    for (time_t end=time(0)+10;;usleep(20000)) {
        int s[SLOTS], n=0;
        while (n<SLOTS && (s[n]=socket(AF_UNIX,SOCK_STREAM,0))>=0) n++;
        for (int i=0;i<n;i++) close(s[i]);
        if (n==SLOTS) return 1;
        if (time(0)>end) { printf("    %d of %d sockets are free\n",n,SLOTS); return 0; }
    }
}

/* socketpairs: one end of each in the queue of the one before */
static int pairs(int depth,int *out) {
    int in[SLOTS/2];
    for (int i=0;i<depth;i++) { int p[2]; if (socketpair(AF_UNIX,SOCK_STREAM,0,p)) return -1; in[i]=p[0]; out[i]=p[1]; }
    for (int i=0;i+1<depth;i++) { if (!give(out[i],in[i+1])) return -1; close(in[i+1]); }
    return in[0];
}
static void connected(void) {
    for (int depth=1;depth<=SLOTS/2;depth++) {
        int out[SLOTS/2], first=pairs(depth,out), over=0;
        CHECK(first>=0);
        for (int i=0;i<depth;i++) CHECK(!ended(out[i]));
        printf("    %d deep\n",depth); /* (if this is the last line, it was too deep) */
        close(first);
        for (int i=0;i<depth;i++) { over+=ended(out[i]); close(out[i]); }
        if (over!=depth) { printf("    WRONG only %d of %d other ends saw the end\n",over,depth); bad=1; }
    }
    CHECK(all_free());
}
/* listeners: each in the queue of a connection that the one before has not accepted yet */
static void unaccepted(void) {
    enum { N=7 };
    struct sockaddr_un a;
    int l[N];
    for (int i=0;i<N;i++) { socklen_t n=named(&a,i); l[i]=socket(AF_UNIX,SOCK_STREAM,0); CHECK(l[i]>=0 && !bind(l[i],(void *)&a,n) && !listen(l[i],1)); }
    for (int i=0;i+1<N;i++) {
        socklen_t n=named(&a,i); int c=socket(AF_UNIX,SOCK_STREAM,0);
        CHECK(c>=0 && !connect(c,(void *)&a,n) && give(c,l[i+1])); close(c); close(l[i+1]);
    }
    printf("    %d listeners, %d connections\n",N,N-1);
    close(l[0]);
    for (int i=0;i<N;i++) { socklen_t n=named(&a,i); int c=socket(AF_UNIX,SOCK_STREAM,0); CHECK(connect(c,(void *)&a,n)==-1 && errno==ECONNREFUSED); close(c); }
    CHECK(all_free());
}
/* and the same when nobody closes anything: the process ends */
static void left(void) {
    for (int how=0;how<3;how++) {
        fflush(stdout);
        pid_t p=fork();
        if (!p) {
            int out[SLOTS/2], first=pairs(SLOTS/2,out);
            if (first<0) _exit(1);
            if (how==0) _exit(0);
            if (how==1) raise(SIGKILL);
            for (volatile long i=0;;i++) {} /* on a core when it is killed */
        }
        int st=-1;
        if (how==2) { usleep(50000); kill(p,SIGKILL); }
        CHECK(waitpid(p,&st,0)==p && (how ? WIFSIGNALED(st) : st==0));
        printf("    a process %s\n",how==0?"that has exited":how==1?"that has killed itself":"that was killed");
        CHECK(all_free());
    }
}
int main(int argc,char **argv) {
    static const struct { const char *name; void (*f)(void); } all[]={{"connected",connected},{"unaccepted",unaccepted},{"left behind",left}};
    int wrong=0, cases=0;
    setvbuf(stdout,0,_IOLBF,0); alarm(100);
    for (unsigned k=0;k<sizeof all/sizeof *all;k++) {
        if (argc>1 && !strstr(all[k].name,argv[1])) continue;
        bad=0; all[k].f(); cases++; wrong+=bad; printf("  %-14s %s\n",all[k].name,bad?"WRONG":"ok");
    }
    printf("NESTSOCK %s cases=%d wrong=%d\n",wrong?"FAIL":"PASS",cases,wrong);
    return wrong!=0;
}
