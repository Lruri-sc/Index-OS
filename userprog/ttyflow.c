/* Exercise PTY software flow control using the same fixtures as ttyecho. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/uio.h>
#include <sys/ttydefaults.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { int e_=errno; \
    printf("    line=%d %s errno=%d\n",__LINE__,#c,e_); return 1; } } while (0)

static int m,s;
static struct termios t;
static int setup(void) {
    CHECK(!openpty(&m,&s,NULL,NULL,NULL));
    CHECK(!fcntl(m,F_SETFL,O_NONBLOCK) && !fcntl(s,F_SETFL,O_NONBLOCK));
    CHECK(!tcgetattr(s,&t));
    return 0;
}
static int reap(pid_t c) {
    int st;
    return c>0 && waitpid(c,&st,0)==c && WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}
static int send_bytes(int fd,const char *p) {
    return write(fd,p,strlen(p))==(ssize_t)strlen(p);
}
static int queued(int fd,int want) {
    int n=-1;
    return !ioctl(fd,FIONREAD,&n) && n==want;
}
static int ready(int fd,short event) {
    struct pollfd p={fd,event,0};
    return poll(&p,1,0)==1 && (p.revents&event);
}
/* NULL means no read possible. An empty string is one successful EOF. */
static int take(int fd,const char *want) {
    char b[128];
    ssize_t n=read(fd,b,sizeof b);
    if(!want) return n==-1 && errno==EAGAIN;
    if(n==(ssize_t)strlen(want) && !memcmp(b,want,n)) return 1;
    printf("    %s want=%zu got=%zd bytes=",fd==m?"master":"slave",strlen(want),n);
    for(ssize_t i=0;i<n;i++) printf("%02x",(unsigned char)b[i]);
    puts("");
    return 0;
}
static int fill(void) {
    char b[1024]; memset(b,'#',sizeof b);
    int count=0;
    for(;;) {
        int n=write(s,b,sizeof b);
        if(n<=0) return n==-1 && errno==EAGAIN ? count : -1;
        count+=n;
    }
}
static int drain(int remaining) {
    char b[1024];
    while(remaining>0) {
        int n=read(m,b,(size_t)remaining<sizeof b?(size_t)remaining:sizeof b);
        CHECK(n>0);
        for(int j=0;j<n;j++) CHECK(b[j]=='#');
        remaining-=n;
    }
    return 0;
}
static int mode(tcflag_t input,tcflag_t local) {
    t.c_iflag=input; t.c_lflag=local; t.c_oflag=0;
    t.c_cc[VMIN]=1; t.c_cc[VTIME]=0;
    t.c_cc[VSTOP]=CSTOP; t.c_cc[VSTART]=CSTART;
    return !tcsetattr(s,TCSANOW,&t);
}
static int paused(int fd) {
    if(ready(fd,POLLOUT)) return 0;
    ssize_t n=write(fd,"!",1);
    return n==-1 && errno==EAGAIN;
}
static int initial(void) {
    CHECK((t.c_iflag&IXON) && t.c_cc[VSTOP]==CSTOP && t.c_cc[VSTART]==CSTART);
    CHECK(send_bytes(m,"\23") && paused(s) && take(m,NULL));
    CHECK(send_bytes(m,"\21") && ready(s,POLLOUT) && take(m,NULL));
    return 0;
}
static int keys(void) {
    CHECK(mode(IXON,0) && send_bytes(m,"\23"));
    CHECK(paused(s) && !ready(s,POLLIN) && take(s,NULL));
    CHECK(send_bytes(m,"abc") && take(s,"abc") && paused(s));
    CHECK(send_bytes(m,"\21") && take(s,NULL) && ready(s,POLLOUT));
    CHECK(send_bytes(s,"P") && take(m,"P"));
    return 0;
}
static int any(void) {
    CHECK(mode(IXON|IXANY,0) && send_bytes(m,"\23\23") && paused(s));
    CHECK(send_bytes(m,"x") && ready(s,POLLOUT) && take(s,"x"));
    return 0;
}
static int off(void) {
    CHECK(mode(IXANY,0) && send_bytes(m,"\23!\21") && take(s,"\23!\21"));
    CHECK(ready(s,POLLOUT));
    return 0;
}
static int disable(void) {
    CHECK(mode(IXON,ECHO) && send_bytes(m,"\23a"));
    CHECK(take(s,"a") && take(m,NULL));
    t.c_iflag&=~IXON;
    CHECK(!tcsetattr(s,TCSANOW,&t) && ready(s,POLLOUT));
    CHECK(send_bytes(s,"P") && take(m,"aP"));
    return 0;
}
static int remap(void) {
    CHECK(mode(IXON,0));
    t.c_cc[VSTOP]='s'; t.c_cc[VSTART]='g';
    CHECK(!tcsetattr(s,TCSANOW,&t) && send_bytes(m,"\23s\21") && paused(s));
    CHECK(take(s,"\23\21") && send_bytes(m,"g") && take(s,NULL) && ready(s,POLLOUT));
    return 0;
}
static int zero(void) {
    CHECK(mode(IXON,0));
    t.c_cc[VSTART]=t.c_cc[VSTOP]=0;
    CHECK(!tcsetattr(s,TCSANOW,&t));
    char b=1;
    CHECK(write(m,"\0",1)==1 && read(s,&b,1)==1 && b==0);
    CHECK(!tcflow(s,TCION) && !tcflow(s,TCIOFF) && take(m,NULL));
    return 0;
}
static int strip(void) {
    CHECK(mode(IXON|ISTRIP,0));
    CHECK(send_bytes(m,"\223") && paused(s) && take(s,NULL));
    CHECK(send_bytes(m,"\221") && ready(s,POLLOUT) && take(s,NULL));
    return 0;
}
static int literal(void) {
    CHECK(mode(IXON,ICANON|IEXTEN));
    CHECK(send_bytes(m,"\26\23\26\21\n") && take(s,"\23\21\n") && ready(s,POLLOUT));
    CHECK(send_bytes(m,"\23\26\21\n") && paused(s) && take(s,"\21\n"));
    CHECK(send_bytes(m,"\21") && ready(s,POLLOUT));
    return 0;
}
static int canon(void) {
    CHECK(mode(IXON|ICRNL,ICANON|ECHO|ECHOE));
    t.c_oflag=OPOST|ONLCR;
    CHECK(!tcsetattr(s,TCSANOW,&t));
    CHECK(send_bytes(m,"a\23b\177c\r"));
    CHECK(take(m,"a") && take(m,NULL) && take(s,"ac\n") && paused(s));
    CHECK(send_bytes(m,"\21") && send_bytes(s,"P\n") && take(m,"b\b \bc\r\nP\r\n"));
    return 0;
}
static int burst(void) {
    CHECK(mode(IXON,ECHO));
    struct iovec v[]={{"a\23b",3},{"\21c\23",3},{"d\21e",3}};
    CHECK(writev(m,v,3)==9 && take(m,"abcde") && take(s,"abcde"));
    CHECK(ready(s,POLLOUT) && take(m,NULL));
    return 0;
}
static int silent(void) {
    CHECK(mode(IXON,0) && send_bytes(m,"\23hidden"));
    t.c_lflag=ECHO;
    CHECK(!tcsetattr(s,TCSANOW,&t) && send_bytes(m,"x"));
    CHECK(take(m,NULL) && take(s,"hiddenx"));
    CHECK(send_bytes(m,"\21") && take(m,"x"));
    return 0;
}
static int manual(void) {
    CHECK(mode(0,0));
    CHECK(!tcflow(s,TCOOFF) && !tcflow(s,TCOOFF) && paused(s));
    CHECK(send_bytes(m,"a") && take(s,"a") && paused(s));
    CHECK(!tcflow(s,TCOON) && !tcflow(s,TCOON) && send_bytes(s,"r") && take(m,"r"));
    return 0;
}
static int forced(void) {
    CHECK(mode(IXON|IXANY,ECHO) && !tcflow(s,TCOOFF));
    CHECK(send_bytes(m,"\21x") && paused(s) && take(m,NULL) && take(s,"x"));
    CHECK(mode(0,0) && paused(s) && !tcflow(s,TCOON) && take(m,"x"));
    CHECK(ready(s,POLLOUT));
    return 0;
}
static int separate(void) {
    CHECK(mode(IXON,0) && send_bytes(m,"\23"));
    CHECK(!tcflow(s,TCOON) && paused(s));
    CHECK(send_bytes(m,"\21") && ready(s,POLLOUT));
    return 0;
}
static int xchar(void) {
    CHECK(mode(0,0));
    CHECK(!tcflow(s,TCIOFF) && !tcflow(s,TCION) && take(m,"\23\21"));
    t.c_cc[VSTOP]='\n'; t.c_cc[VSTART]='x'; t.c_oflag=OPOST|ONLCR;
    CHECK(!tcsetattr(s,TCSANOW,&t) && !tcflow(s,TCIOFF) && !tcflow(s,TCION));
    CHECK(take(m,"\nx") && take(s,NULL));
    return 0;
}
static int priority(void) {
    CHECK(mode(IXON,0) && send_bytes(m,"\23") && paused(s));
    CHECK(!tcflow(s,TCIOFF) && take(m,"\23") && paused(s));
    CHECK(!tcflow(s,TCION) && take(m,"\21") && paused(s));
    CHECK(send_bytes(m,"\21") && ready(s,POLLOUT));
    return 0;
}
static int invalid(void) {
    CHECK(tcflow(s,-1)==-1 && errno==EINVAL);
    CHECK(tcflow(s,4)==-1 && errno==EINVAL && ready(s,POLLOUT));
    int p[2]; CHECK(!pipe(p) && tcflow(p[1],TCOOFF)==-1 && errno==ENOTTY);
    return 0;
}
static int master(void) {
    CHECK(mode(IXON,0) && !tcflow(m,TCOOFF) && paused(m));
    CHECK(send_bytes(s,"a") && take(m,"a") && paused(m));
    CHECK(!tcflow(m,TCOON) && ready(m,POLLOUT) && send_bytes(m,"b") && take(s,"b"));
    CHECK(!tcflow(m,TCIOFF) && paused(s) && take(s,NULL));
    CHECK(!tcflow(m,TCION) && ready(s,POLLOUT) && take(s,NULL));
    return 0;
}
static int flush(void) {
    CHECK(mode(IXON,ECHO) && send_bytes(m,"\23x"));
    CHECK(!tcflush(m,TCIFLUSH) && paused(s) && take(s,"x"));
    CHECK(send_bytes(m,"\21") && take(m,NULL) && ready(s,POLLOUT));
    CHECK(!tcflow(s,TCOOFF) && send_bytes(m,"y") && !tcflush(s,TCIFLUSH));
    CHECK(take(s,NULL) && !tcflow(s,TCOON) && take(m,"y"));
    return 0;
}
static int edges(void) {
    int ep=epoll_create1(0);
    struct epoll_event e={.events=EPOLLOUT|EPOLLET,.data.fd=s};
    CHECK(mode(IXON,0) && ep>=0 && !epoll_ctl(ep,EPOLL_CTL_ADD,s,&e));
    CHECK(epoll_wait(ep,&e,1,0)==1 && !epoll_wait(ep,&e,1,0));
    CHECK(send_bytes(m,"\23") && paused(s) && !epoll_wait(ep,&e,1,0));
    CHECK(send_bytes(m,"\21") && epoll_wait(ep,&e,1,0)==1 && (e.events&EPOLLOUT));
    CHECK(send_bytes(m,"\21") && !epoll_wait(ep,&e,1,0));
    CHECK(send_bytes(m,"\23\21") && epoll_wait(ep,&e,1,0)==1);
    CHECK(!tcflow(s,TCOOFF) && !tcflow(s,TCOON) && epoll_wait(ep,&e,1,0)==1);
    CHECK(send_bytes(m,"\23") && mode(0,0) && epoll_wait(ep,&e,1,0)==1);
    CHECK(!epoll_wait(ep,&e,1,0));
    return 0;
}
static int producer(void) {
    CHECK(mode(IXON,ECHO) && send_bytes(m,"\23a") && paused(s));
    int d=dup(s); CHECK(d>=0 && !fcntl(d,F_SETFL,0));
    pid_t c=fork(); CHECK(c>=0);
    if(!c) {
        usleep(100000);
        int early=ready(m,POLLIN);
        _exit(!send_bytes(m,"\21") || early);
    }
    CHECK(send_bytes(d,"p") && !reap(c) && take(m,"ap"));
    return 0;
}
static int delayed(void) {
    CHECK(mode(IXON,ECHO) && send_bytes(m,"\23x") && take(m,NULL));
    pid_t c=fork(); CHECK(c>=0);
    if(!c) {
        usleep(100000);
        _exit(!send_bytes(m,"\21"));
    }
    struct pollfd p={m,POLLIN,0};
    CHECK(poll(&p,1,2000)==1 && (p.revents&POLLIN) && take(m,"x"));
    CHECK(!reap(c));
    return 0;
}
static int hangup(void) {
    CHECK(mode(IXON,0) && send_bytes(m,"\23") && paused(s));
    close(m);
    CHECK(write(s,"x",1)==-1 && errno==EIO);
    return 0;
}
static int full_output(void) {
    CHECK(mode(IXON,ECHO));
    int full=fill(); CHECK(full>0 && send_bytes(m,"\23q"));
    CHECK(!drain(full) && take(m,NULL) && paused(s) && take(s,"q"));
    CHECK(send_bytes(m,"\21") && take(m,"q") && ready(s,POLLOUT));
    return 0;
}
static int full_input(void) {
    CHECK(mode(IXON,0) && send_bytes(m,"\23") && paused(s));
    char b[1024]; memset(b,'a',sizeof b);
    int count=0,n;
    while((n=write(m,b,sizeof b))>0) count+=n;
    CHECK(count>0 && n==-1 && errno==EAGAIN && !ready(m,POLLOUT));
    CHECK(send_bytes(m,"\21") && ready(s,POLLOUT) && queued(s,count));
    CHECK(!tcflow(m,TCOOFF) && !tcflush(s,TCIFLUSH) && paused(m));
    CHECK(!tcflow(m,TCOON) && ready(m,POLLOUT));
    return 0;
}
int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    static const struct { const char *name; int (*run)(void); } tests[]={
        {"initial",initial},{"keys",keys},{"any",any},{"off",off},{"disable",disable},
        {"remap",remap},{"zero",zero},{"strip",strip},{"literal",literal},
        {"canon",canon},{"burst",burst},{"silent",silent},{"manual",manual},
        {"forced",forced},{"separate",separate},{"xchar",xchar},{"priority",priority},
        {"invalid",invalid},{"master",master},{"flush",flush},{"edges",edges},
        {"producer",producer},{"delayed",delayed},{"hangup",hangup},
        {"full output",full_output},{"full input",full_input}
    };
    int total=sizeof tests/sizeof *tests,bad=0;
    for(int i=0;i<total;i++) {
        pid_t c=fork();
        if(!c) {
            alarm(90);
            if(setup()) _exit(1);
            _exit(tests[i].run());
        }
        int status=reap(c);
        printf("  %s: %s status=%d\n",tests[i].name,status?"WRONG":"ok",status);
        bad+=status!=0;
    }
    printf("TTYFLOW %s cases=%d failures=%d\n",bad?"FAIL":"PASS",total,bad);
    return bad!=0;
}
