/* Observe the master independently of the bytes delivered to a PTY slave.
 * Use musl openpty and the stock terminal utilities in the test image. */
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
static int flags(tcflag_t local,tcflag_t input,tcflag_t output) {
    t.c_lflag=local; t.c_iflag=input; t.c_oflag=output;
    t.c_cc[VMIN]=1; t.c_cc[VTIME]=0;
    return !tcsetattr(s,TCSANOW,&t);
}
#define OUT (OPOST|ONLCR)
#define LINE (ICANON|IEXTEN|ECHO)
#define RUB "\b \b"
struct row {
    const char *name;
    tcflag_t local,input,output;
    const char *typed,*display,*line;
};
static int row(const struct row *r) {
    t.c_cc[VEOL]=';';
    CHECK(flags(r->local,r->input,r->output));
    CHECK(send_bytes(m,r->typed));
    CHECK(take(m,r->display) && take(m,NULL));
    CHECK(take(s,r->line) && take(s,NULL));
    return 0;
}
static int first(void) {
    CHECK(t.c_lflag&ECHO);
    CHECK(send_bytes(m,"ok\n") && take(m,"ok\r\n") && take(s,"ok\n"));
    return 0;
}
static int binary(void) {
    char b[8];
    const char data[]={0,'\r','\n',127,3,4,(char)255};
    cfmakeraw(&t);
    t.c_lflag=(t.c_lflag&~ECHOCTL)|ECHO; /* a new terminal has it: \0 would be shown as ^@ */
    CHECK(!tcsetattr(s,TCSANOW,&t) && write(m,data,sizeof data)==sizeof data);
    CHECK(read(m,b,sizeof b)==sizeof data && !memcmp(b,data,sizeof data));
    CHECK(read(s,b,sizeof b)==sizeof data && !memcmp(b,data,sizeof data));
    return 0;
}
static int toggle(void) {
    CHECK(flags(ICANON,ICRNL,OUT) && send_bytes(m,"hidden"));
    CHECK(flags(LINE,ICRNL,OUT) && send_bytes(m,"x"));
    CHECK(take(m,"x") && take(s,NULL));
    CHECK(flags(ICANON,ICRNL,OUT) && send_bytes(m,"secret\r") && take(m,NULL));
    CHECK(take(s,"hiddenxsecret\n"));
    return 0;
}
static int edges(void) {
    int ep=epoll_create1(0);
    struct epoll_event e={.events=EPOLLIN|EPOLLET,.data.fd=m};
    CHECK(ep>=0 && !epoll_ctl(ep,EPOLL_CTL_ADD,m,&e));
    CHECK(send_bytes(m,"a") && queued(m,1) && queued(s,0));
    CHECK(ready(m,POLLIN) && !ready(s,POLLIN));
    CHECK(epoll_wait(ep,&e,1,0)==1 && e.data.fd==m && (e.events&EPOLLIN));
    CHECK(!epoll_wait(ep,&e,1,0));
    CHECK(send_bytes(m,"b") && queued(m,2) && epoll_wait(ep,&e,1,0)==1);
    CHECK(take(m,"ab") && !ready(m,POLLIN));
    CHECK(send_bytes(m,"\4") && !epoll_wait(ep,&e,1,0) && take(s,"ab"));
    CHECK(send_bytes(m,"\n") && queued(m,2) && epoll_wait(ep,&e,1,0)==1);
    CHECK(take(m,"\r\n") && take(s,"\n"));
    return 0;
}
static int wake(void) {
    int p[2]; CHECK(!pipe(p) && !fcntl(m,F_SETFL,0));
    pid_t c=fork(); CHECK(c>=0);
    if(!c) {
        usleep(100000);
        struct pollfd ack={p[0],POLLIN,0};
        _exit(!send_bytes(m,"p") || poll(&ack,1,2000)!=1 || !(ack.revents&POLLIN));
    }
    /* Close the parent's slave. A missing echo yields hangup instead of
       letting a broken baseline wait indefinitely. */
    close(s);
    int ok=take(m,"p") && send_bytes(p[1],"r");
    CHECK(!reap(c) && ok);
    return 0;
}
static int tab(void) {
    CHECK(flags(LINE|ECHOE,0,OUT));
    CHECK(send_bytes(s,"> ") && send_bytes(m,"a\t\177b\n"));
    CHECK(take(m,"> a\t\b\b\b\b\bb\r\n") && take(s,"ab\n"));
    CHECK(send_bytes(m,"\t\t\177\177x\n"));
    CHECK(take(m,"\t\t\b\b\b\b\b\b\b\b\b\b\b\b\b\b\b\bx\r\n") && take(s,"x\n"));
    return 0;
}
static int vectors(void) {
    struct iovec v[]={{"ab",2},{"\177",1},{"c\r",2}};
    CHECK(flags(LINE|ECHOE,ICRNL,OUT) && send_bytes(s,"$ "));
    CHECK(writev(m,v,3)==5 && send_bytes(s,"ok\n"));
    CHECK(take(m,"$ ab" RUB "c\r\nok\r\n") && take(s,"ac\n"));
    return 0;
}
static int flush(void) {
    CHECK(send_bytes(m,"a") && !tcflush(s,TCIFLUSH) && take(m,"a"));
    CHECK(send_bytes(m,"b\n") && !tcflush(m,TCIFLUSH));
    CHECK(take(s,"b\n") && take(m,NULL) && send_bytes(m,"c") && take(m,"c"));
    return 0;
}
static int cat(void) {
    CHECK(flags(LINE|ECHOE,ICRNL,OUT) && !fcntl(s,F_SETFL,0));
    CHECK(send_bytes(m,"ax\177b\r\4"));
    pid_t c=fork(); CHECK(c>=0);
    if(!c) {
        close(m);
        if(dup2(s,0)<0 || dup2(s,1)<0) _exit(2);
        close(s);
        execl("/bin/cat","cat",(char *)NULL);
        _exit(3);
    }
    CHECK(!reap(c) && take(m,"ax" RUB "b\r\nab\r\n") && take(m,NULL));
    return 0;
}
static volatile sig_atomic_t got;
static void caught(int signo) { got=signo; }
static int interrupt(void) {
    struct sigaction sa={.sa_handler=caught};
    /* Only who sits at a terminal says which group is in front. */
    CHECK(setsid()>0 && !ioctl(s,TIOCSCTTY,0) && !sigaction(SIGINT,&sa,NULL));
    CHECK(!tcsetpgrp(s,getpgrp()));
    CHECK(flags(LINE|ISIG|NOFLSH|ECHOCTL,0,OUT));
    CHECK(send_bytes(m,"a\3b\n") && got==SIGINT);
    CHECK(take(m,"a^Cb\r\n") && take(s,"ab\n"));
    return 0;
}
/* Saturating slave output must not consume the master's input capacity.
 * Measure the existing output capacity rather than assuming a buffer size. */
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
static int pressure(void) {
    int full=fill(); CHECK(full>0 && !ready(s,POLLOUT) && ready(m,POLLOUT));
    CHECK(send_bytes(m,"abc\r") && take(s,"abc\n"));
    CHECK(!drain(2) && !ready(s,POLLOUT));
    CHECK(!drain(full-2) && ready(s,POLLOUT));
    CHECK(send_bytes(s,"!") && take(m,"abc\r\n!"));
    return 0;
}
static int pressure_flush(void) {
    int full=fill(); CHECK(full>0);
    CHECK(send_bytes(m,"seen\r") && !tcflush(m,TCIFLUSH) && take(m,NULL));
    CHECK(take(s,"seen\n") && ready(s,POLLOUT));
    CHECK(send_bytes(m,"x") && take(m,"x"));
    return 0;
}
static int split_pair(void) {
    int full=fill(); CHECK(full>0 && !drain(1));
    CHECK(send_bytes(m,"\n") && take(s,"\n"));
    CHECK(queued(m,full-1)); /* keep CR and LF together */
    CHECK(!drain(full-1) && take(m,"\r\n"));
    return 0;
}
static int wrap(void) {
    CHECK(flags(LINE|ECHOCTL,0,OUT));
    int full=fill(); CHECK(full>0);
    for(int i=0;i<full;i++) {
        CHECK(send_bytes(m,"\1\n") && take(s,"\1\n"));
    }
    CHECK(!drain(full));
    char b[128],last=0;
    int n,bytes=0;
    while((n=read(m,b,sizeof b))>0) for(int i=0;i<n;i++) {
        char c=b[i];
        if(last=='^') CHECK(c=='A');
        else if(last=='\r') CHECK(c=='\n');
        else CHECK(c=='^' || c=='\r');
        last=c; bytes++;
    }
    CHECK(bytes>0 && last=='\n' && n==-1 && errno==EAGAIN);
    CHECK(send_bytes(m,"ok\n") && take(m,"ok\r\n") && take(s,"ok\n"));
    return 0;
}
static int zero(void) {
    const char b[]={0,'\n'};
    CHECK(flags(LINE|ECHOCTL,0,OUT) && write(m,b,2)==2);
    char r[2];
    CHECK(take(m,"^@\r\n") && read(s,r,2)==2 && !memcmp(b,r,2));
    return 0;
}
static int pressure_edges(void) {
    int full=fill(); CHECK(full>0);
    int ep=epoll_create1(0);
    struct epoll_event e={.events=EPOLLOUT|EPOLLET,.data.fd=s};
    CHECK(ep>=0 && !epoll_ctl(ep,EPOLL_CTL_ADD,s,&e));
    CHECK(flags(LINE|ECHOCTL,ICRNL,OUT) && send_bytes(m,"\1\r") && take(s,"\1\n"));
    CHECK(flags(ICANON,0,0) && send_bytes(m,"hidden\n") && take(s,"hidden\n"));
    CHECK(!epoll_wait(ep,&e,1,0));
    CHECK(!drain(5) && !epoll_wait(ep,&e,1,0));
    CHECK(write(s,"x",1)==-1 && errno==EAGAIN);
    CHECK(!drain(1) && epoll_wait(ep,&e,1,0)==1 && e.data.fd==s && (e.events&EPOLLOUT));
    CHECK(!epoll_wait(ep,&e,1,0) && send_bytes(s,"x\n"));
    CHECK(!drain(full-6) && take(m,"^A\r\nx\n") && take(m,NULL));
    return 0;
}
static int delayed_edit(void) {
    int full=fill();
    CHECK(full>0 && flags(LINE|ECHOE,0,OUT));
    CHECK(send_bytes(m,"x\177\n") && take(s,"\n"));
    CHECK(!drain(3) && !ready(s,POLLOUT) && queued(m,full-2));
    CHECK(!drain(1) && queued(m,full));
    CHECK(!drain(full-4) && take(m,"x" RUB "\r\n"));
    return 0;
}
static int shared(void) {
    CHECK(flags(ECHO,0,OUT));
    pid_t c=fork(); CHECK(c>=0);
    for(int i=0;i<512;i++) {
        if(!send_bytes(c?m:s,c?"x\n":"y\n")) {
            if(!c) _exit(1);
            return 1;
        }
    }
    if(!c) _exit(0);
    CHECK(!reap(c));
    char b[3*1024];
    CHECK(read(m,b,sizeof b)==sizeof b);
    int x=0,y=0;
    for(unsigned i=0;i<sizeof b;i+=3) {
        x+=b[i]=='x'; y+=b[i]=='y';
        CHECK(b[i+1]=='\r' && b[i+2]=='\n');
    }
    CHECK(x==512 && y==512 && take(m,NULL));
    return 0;
}

int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    static const struct row rows[]={
        {"partial",LINE,0,OUT,"a","a",NULL},
        {"mapped",LINE,ICRNL,OUT,"go\r","go\r\n","go\n"},
        {"no post",LINE,ICRNL,ONLCR,"go\r","go\n","go\n"},
        {"no onlcr",LINE,0,OPOST,"ab\n","ab\n","ab\n"},
        {"ignore",LINE,IGNCR,OUT,"a\rb\n","ab\r\n","ab\n"},
        {"strip",LINE,ISTRIP,OUT,"\301\n","A\r\n","A\n"},
        {"silent",ICANON|ECHOE,ICRNL,OUT,"ab\177\r",NULL,"a\n"},
        {"nl only",ICANON|ECHONL,ICRNL,OUT,"hide\r","\r\n","hide\n"},
        {"nl raw",ECHONL,0,OUT,"x\n",NULL,"x\n"},
        {"raw",ECHO,0,OUT,"x\n","x\r\n","x\n"},
        {"raw ctl",ECHO|ECHOCTL,0,OUT,"x\n","x^J","x\n"},
        {"raw mapped",ECHO|ECHOCTL,ICRNL,OUT,"x\r","x\r\n","x\n"},
        {"quote nl",LINE|ECHOCTL,0,OUT,"\26\nx\n","^\b^Jx\r\n","\nx\n"},
        {"empty eof",LINE|ECHOCTL,0,OUT,"\4",NULL,""},
        {"text eof",LINE|ECHOCTL,0,OUT,"ab\4","ab","ab"},
        {"eol",LINE,0,OUT,"x;","x;","x;"},
        {"erase",LINE|ECHOE,0,OUT,"ab\177c\n","ab" RUB "c\r\n","ac\n"},
        {"erase empty",LINE|ECHOE,0,OUT,"\177x\n","x\r\n","x\n"},
        {"erase key",LINE,0,OUT,"a\177b\n","a\177b\r\n","b\n"},
        {"erase caret",LINE|ECHOCTL,0,OUT,"a\177b\n","a^?b\r\n","b\n"},
        {"erase ctl",LINE|ECHOCTL|ECHOE,0,OUT,"\1\177x\n","^A" RUB RUB "x\r\n","x\n"},
        {"erase utf8",LINE|ECHOE,IUTF8,OUT,"\303\251\177\n","\303\251" RUB "\r\n","\n"},
        {"kill",LINE|ECHOCTL,0,OUT,"ab\25x\n","ab^Ux\r\n","x\n"},
        {"kill nl",LINE|ECHOCTL|ECHOK,0,OUT,"ab\25x\n","ab^U\r\nx\r\n","x\n"},
        {"kill rub",LINE|ECHOE|ECHOK|ECHOKE,0,OUT,"ab\25x\n","ab" RUB RUB "x\r\n","x\n"},
        {"word",LINE|ECHOE,0,OUT,"a b!\27x\n","a b!" RUB RUB "x\r\n","a x\n"},
        {"quote",LINE|ECHOCTL,0,OUT,"\26\4\n","^\b^D\r\n","\4\n"},
        {"ctl tab",LINE|ECHOCTL,0,OUT,"\1\t\n","^A\t\r\n","\1\t\n"}
    };
    static const struct {const char *name; int (*run)(void);} more[]={
        {"openpty",first},{"binary",binary},{"toggle",toggle},{"edges",edges},
        {"wake",wake},{"tab",tab},{"vectors",vectors},{"flush",flush},
        {"cat",cat},{"interrupt",interrupt},{"pressure",pressure},
        {"pressure flush",pressure_flush},{"split crlf",split_pair},{"wrap",wrap},{"shared",shared},
        {"zero",zero},{"pressure edges",pressure_edges},{"delayed edit",delayed_edit}
    };
    int nr=sizeof rows/sizeof *rows, total=nr+sizeof more/sizeof *more, bad=0;
    for(int i=0;i<total;i++) {
        pid_t c=fork();
        if(!c) {
            alarm(90);
            if(setup()) _exit(1);
            _exit(i<nr ? row(&rows[i]) : more[i-nr].run());
        }
        int status=reap(c);
        printf("  %s: %s status=%d\n",i<nr?rows[i].name:more[i-nr].name,
               status?"WRONG":"ok",status);
        bad+=status!=0;
    }
    printf("TTYECHO %s cases=%d failures=%d\n",bad?"FAIL":"PASS",total,bad);
    return bad!=0;
}
