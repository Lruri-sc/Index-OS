/* PTY canonical input. Use the same Linux/musl interface as ttymin. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/ttydefaults.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { int e_=errno; \
    printf("    line=%d %s errno=%d\n",__LINE__,#c,e_); return 1; } } while (0)

static int m,s;
static struct termios t;
static int setup(void) {
    m=posix_openpt(O_RDWR|O_NOCTTY|O_NONBLOCK);
    CHECK(m>=0 && !grantpt(m) && !unlockpt(m));
    s=open(ptsname(m),O_RDWR|O_NOCTTY|O_NONBLOCK);
    CHECK(s>=0 && !tcgetattr(s,&t) && (t.c_lflag&ICANON));
    t.c_lflag=ICANON|IEXTEN;
    t.c_iflag=ICRNL;
    t.c_cc[VMIN]=1; t.c_cc[VTIME]=0;
    CHECK(!tcsetattr(s,TCSANOW,&t));
    return 0;
}
static int reap(pid_t c) {
    int st;
    return c>0 && waitpid(c,&st,0)==c && WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}
static int send_bytes(const char *p) {
    return write(m,p,strlen(p))==(ssize_t)strlen(p);
}
static int take(const char *want,size_t cap) {
    char b[32];
    ssize_t n=read(s,b,cap);
    if (n==(ssize_t)strlen(want) && !memcmp(b,want,n)) return 1;
    printf("    want=%zu n=%zd errno=%d\n",strlen(want),n,errno);
    return 0;
}
static int empty(void) {
    char b;
    return read(s,&b,1)==-1 && errno==EAGAIN;
}
static int queued(int fd,int n) {
    int v=-1;
    return !ioctl(fd,FIONREAD,&v) && n==v;
}
static int ready(int fd) {
    struct pollfd p={fd,POLLIN,0};
    return poll(&p,1,0);
}

struct row { const char *name,*input,*first,*second; size_t cap; };
static int lines(const struct row *r) {
    t.c_cc[VEOL]=';'; t.c_cc[VEOL2]=':';
    CHECK(!tcsetattr(s,TCSANOW,&t));
    CHECK(send_bytes(r->input));
    if (!r->first) { CHECK(empty()); return 0; }
    CHECK(take(r->first,r->cap));
    if (r->second) CHECK(take(r->second,32));
    CHECK(empty());
    return 0;
}
static int controls(void) {
    CHECK(t.c_cc[VKILL]==CKILL && t.c_cc[VLNEXT]==CLNEXT &&
          t.c_cc[VWERASE]==CWERASE && t.c_cc[VEOF]==CEOF && t.c_cc[VERASE]==CERASE);
    t.c_cc[VERASE]='~'; t.c_cc[VKILL]='-'; t.c_cc[VEOF]='*';
    CHECK(!tcsetattr(s,TCSANOW,&t) && send_bytes("a-bc~*\4\n"));
    t.c_cc[VEOF]=CEOF;
    CHECK(!tcsetattr(s,TCSANOW,&t) && take("b",32) && take("\4\n",32));
    return 0;
}
static int literal(void) {
    t.c_lflag|=ISIG;
    CHECK(!tcsetattr(s,TCSANOW,&t) && send_bytes("a\26"));
    CHECK(send_bytes("\n\26\4\26\177\26\3\26\rz\n"));
    CHECK(take("a\n\4\177\3\rz\n",32));
    return 0;
}
static int disabled(void) {
    t.c_lflag=ICANON;
    t.c_cc[VEOL2]=':'; t.c_cc[VEOF]=t.c_cc[VKILL]=0;
    CHECK(!tcsetattr(s,TCSANOW,&t));
    char b[16];
    const char in[]={'a',0,':',4,22,'\n'};
    CHECK(write(m,in,sizeof in)==sizeof in && send_bytes("q\n"));
    CHECK(read(s,b,sizeof b)==sizeof in && !memcmp(b,in,sizeof in));
    CHECK(take("q\n",32));
    return 0;
}
static int mapping(void) {
    t.c_iflag=IGNCR|ICRNL;
    CHECK(!tcsetattr(s,TCSANOW,&t) && send_bytes("a\rb\n") && take("ab\n",32));
    t.c_iflag=INLCR|ICRNL|ISTRIP;
    CHECK(!tcsetattr(s,TCSANOW,&t) && send_bytes("a\n\302\r") && take("a\rB\n",32));
    return 0;
}
static int utf8(void) {
    t.c_iflag=IUTF8;
    CHECK(!tcsetattr(s,TCSANOW,&t) && send_bytes("x\344\270\255\177y\n") && take("xy\n",32));
    return 0;
}
static int counts(void) {
    CHECK(send_bytes("a") && queued(s,0));
    CHECK(send_bytes("\nb\4\4zz") && queued(s,3));
    CHECK(take("a",1) && queued(s,2) && take("\n",8) && queued(s,1));
    CHECK(take("b",8) && queued(s,0) && ready(s)==1 && take("",8));
    CHECK(ready(s)==0 && queued(s,0));
    CHECK(write(s,"q\n",2)==2 && queued(m,3));
    int r=ioctl(s,FIONREAD,(void *)1);
    CHECK(r==-1 && errno==14 && queued(m,3));
    return 0;
}
static int edges(void) {
    int ep=epoll_create1(0);
    struct epoll_event ev={.events=EPOLLIN|EPOLLET,.data.fd=s};
    CHECK(ep>=0 && !epoll_ctl(ep,EPOLL_CTL_ADD,s,&ev));
    const char *in[]={"a","b","\n","c","\177","\4"};
    for (int i=0;i<6;i++) {
        CHECK(send_bytes(in[i]));
        CHECK(ready(s)==(i>=2));
        fd_set set; FD_ZERO(&set); FD_SET(s,&set);
        struct timeval tv={0};
        CHECK(select(s+1,&set,0,0,&tv)==(i>=2));
        CHECK(epoll_wait(ep,&ev,1,0)==(i==2 || i==5));
        CHECK(!epoll_wait(ep,&ev,1,0));
    }
    CHECK(take("ab\n",32) && ready(s)==1 && take("",32) && !ready(s));
    return 0;
}
static int vector(void) {
    char b[10]={0};
    struct iovec v[]={{b,1},{(void *)1,0},{b+1,2},{b+3,3}};
    CHECK(send_bytes("xy\nab\4c\n"));
    CHECK(readv(s,v,4)==3 && !memcmp(b,"xy\n",3));
    CHECK(readv(s,v,4)==2 && !memcmp(b,"ab",2) && take("c\n",32));
    return 0;
}
static int exact(void) {
    char b[3]={0};
    struct iovec v[]={{b,1},{b+1,1}};
    CHECK(send_bytes("ab\4\4x\n"));
    CHECK(readv(s,v,2)==2 && !memcmp(b,"ab",2));
    CHECK(read(s,b,0)==0 && readv(s,v,0)==0 && ready(s)==1);
    CHECK(readv(s,v,2)==0 && take("x\n",32));
    return 0;
}
static int destinations(void) {
    char b[4];
    struct iovec v[]={{b,2},{(void *)1,1}};
    CHECK(send_bytes("1\nabc\n"));
    CHECK(readv(s,v,2)==2 && !memcmp(b,"1\n",2));
    CHECK(readv(s,v,2)==2 && !memcmp(b,"ab",2));
    CHECK(take("c\n",32));
    CHECK(send_bytes("ok\n") && readv(s,v+1,1)==-1 && errno==14 && take("ok\n",32));
    return 0;
}
static int page_end(void) {
    size_t size=sysconf(_SC_PAGESIZE);
    char *buf=mmap(0,2*size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(buf!=MAP_FAILED && !mprotect(buf+size,size,PROT_NONE));
    struct iovec v={buf+size-2,3};
    CHECK(send_bytes("a\nb\n"));
    CHECK(readv(s,&v,1)==2 && !memcmp(v.iov_base,"a\n",2));
    CHECK(read(s,v.iov_base,3)==2 && !memcmp(v.iov_base,"b\n",2));
    return 0;
}
static int cat(void) {
    int p[2];
    CHECK(!pipe(p) && send_bytes("ax\177b\r\4"));
    pid_t c=fork();
    if (!c) {
        if (dup2(s,0)!=0 || dup2(p[1],1)!=1) _exit(2);
        close(m); close(s); close(p[0]); close(p[1]);
        execl("/bin/cat","cat",(char *)0);
        _exit(3);
    }
    close(p[1]);
    CHECK(!reap(c));
    char out[16];
    CHECK(read(p[0],out,sizeof out)==3 && !memcmp(out,"ab\n",3));
    CHECK(read(p[0],out,sizeof out)==0 && empty());
    return 0;
}
static int master_flush(void) {
    CHECK(send_bytes("a\n") && write(s,"b\n",2)==2);
    CHECK(!tcflush(m,TCIFLUSH) && queued(m,0) && ready(m)==0 && take("a\n",16));
    return 0;
}
static int to_raw(void) {
    CHECK(send_bytes("a") && !ready(s));
    t.c_lflag=0;
    CHECK(!tcsetattr(s,TCSANOW,&t) && ready(s)==1 && queued(s,1) && take("a",32));
    CHECK(send_bytes("x\ny") && take("x\ny",32));
    return 0;
}
static int to_canon(void) {
    t.c_lflag=0;
    CHECK(!tcsetattr(s,TCSANOW,&t) && write(m,"a\n\0",3)==3);
    t.c_lflag=ICANON;
    CHECK(!tcsetattr(s,TCSANOW,&t) && send_bytes("b\n"));
    char b[8];
    CHECK(read(s,b,sizeof b)==3 && !memcmp(b,"a\n\0",3) && take("b\n",32));
    return 0;
}
static int flush(void) {
    CHECK(send_bytes("a\nb\26") && !tcflush(s,TCIFLUSH) && empty());
    CHECK(send_bytes("\n") && take("\n",32));
    CHECK(send_bytes("c\n") && !tcflush(s,TCOFLUSH) && take("c\n",32));
    CHECK(send_bytes("d\n") && !tcflush(s,TCIOFLUSH) && empty());
    CHECK(ioctl(s,TCFLSH,3)==-1 && errno==EINVAL);
    return 0;
}
static int setflush(void) {
    CHECK(send_bytes("a\nb") && !tcsetattr(s,TCSADRAIN,&t));
    CHECK(!tcsetattr(s,TCSAFLUSH,&t) && empty());
    CHECK(send_bytes("c") && !tcsetattr(s,TCSANOW,&t) && send_bytes("d\n") && take("cd\n",32));
    return 0;
}
static int hungup(void) {
    CHECK(send_bytes("abc") && !close(m));
    struct pollfd p={s,POLLIN,0};
    CHECK(poll(&p,1,0)==1 && (p.revents&POLLHUP) && take("",32));
    return 0;
}
static int delayed(int mode) {
    CHECK(!fcntl(s,F_SETFL,0) && send_bytes("a") && !ready(s));
    pid_t c=fork();
    if (!c) {
        usleep(80000);
        if (mode==2) { t.c_lflag=0; _exit(tcsetattr(s,TCSANOW,&t)!=0); }
        _exit(!send_bytes(mode ? "\4" : "b\nnext\n"));
    }
    CHECK(c>0);
    char b[8];
    struct iovec v[]={{b,1},{b+1,sizeof b-1}};
    ssize_t n=readv(s,v,2);
    CHECK(!reap(c));
    if (!mode) CHECK(n==3 && !memcmp(b,"ab\n",3) && take("next\n",16));
    else CHECK(n==1 && b[0]=='a' && ready(s)==0);
    return 0;
}
static int wait_line(void) {return delayed(0);}
static int wait_eof(void) {return delayed(1);}
static int wait_mode(void) {return delayed(2);}
static int wrap(void) {
    for (int i=0;i<400;i++) {
        CHECK(send_bytes("0123456789\177\4a\n") && take("012345678",32));
        CHECK(take("a\n",32) && empty());
    }
    return 0;
}
static int long_line(void) {
    char b[4096]; memset(b,'x',sizeof b);
    CHECK(!fcntl(m,F_SETFL,0) && write(m,b,sizeof b)==sizeof b);
    CHECK(!ready(s) && send_bytes("more\n"));
    CHECK(read(s,b,sizeof b)==sizeof b && b[sizeof b-1]=='\n');
    for (size_t i=0;i<sizeof b-1;i++) CHECK(b[i]=='x');
    CHECK(empty() && send_bytes("z\n") && take("z\n",32));
    return 0;
}
static int backpressure(void) {
    char b[4096]; memset(b,'x',sizeof b); b[0]='\n';
    CHECK(write(m,b,sizeof b)==sizeof b);
    CHECK(write(m,"\n",1)==-1 && errno==EAGAIN);
    CHECK(take("\n",32) && send_bytes("\n"));
    CHECK(read(s,b,sizeof b)==sizeof b && b[sizeof b-1]=='\n');
    CHECK(write(m,b,sizeof b)==sizeof b && !tcflush(s,TCIFLUSH));
    struct pollfd p={m,POLLOUT,0};
    CHECK(poll(&p,1,0)==1 && (p.revents&POLLOUT) && empty());
    return 0;
}
static int shared(void) {
    /* Two readers must not split one line at an iovec boundary. */
    char lines[4096];
    for (size_t i=0;i<sizeof lines;i+=4) memcpy(lines+i,"aBC\n",4);
    CHECK(write(m,lines,sizeof lines)==sizeof lines);
    int p[2]; CHECK(!pipe(p));
    pid_t c=fork(); CHECK(c>=0);
    int n=0;
    for (;;) {
        char b[8];
        struct iovec v[]={{b,1},{b+1,7}};
        int r=readv(s,v,2);
        if(r==-1 && errno==EAGAIN) break;
        if(r!=4 || memcmp(b,"aBC\n",4)) { n=-1; break; }
        ++n;
    }
    if (!c) _exit(write(p[1],&n,sizeof n)!=sizeof n || n<0);
    int other=-1;
    CHECK(!reap(c) && read(p[0],&other,sizeof other)==sizeof other);
    CHECK(n>=0 && other>=0 && n+other==1024);
    return 0;
}
int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    static const struct row rows[]={
        {"incomplete","ab",NULL,NULL,32},{"two lines","a\nb\np","a\n","b\n",32},
        {"short read","abc\nxy","ab","c\n",2},{"empty line","\nfoo","\n",NULL,32},
        {"first eof","\4x\n","","x\n",32},{"text eof","ab\4c\n","ab","c\n",32},
        {"exact eof","ab\4c\n","ab","c\n",2},{"two eof","\4\4","","",32},
        {"eol","a;b:p","a;","b:",32},{"erase","ab\177c\n","ac\n",NULL,32},
        {"kill","a\nbc\25d\n","a\n","d\n",32},
        {"line limit","a\n\177b\n","a\n","b\n",32},
        {"word","one two_2! \27x\n","one x\n",NULL,32},
        {"return","a\rb\n","a\n","b\n",32}
    };
    static const struct { const char *name; int (*run)(void); } more[]={
        {"controls",controls},{"literal",literal},{"disabled",disabled},
        {"mapping",mapping},{"utf8",utf8},{"counts",counts},{"edges",edges},
        {"vector",vector},{"exact vector",exact},{"destinations",destinations},
        {"page end",page_end},{"cat",cat},{"master flush",master_flush},
        {"to raw",to_raw},{"to canon",to_canon},{"flush",flush},
        {"set flush",setflush},{"hangup",hungup},{"wait line",wait_line},
        {"wait eof",wait_eof},{"wait mode",wait_mode},{"wrap",wrap},
        {"long line",long_line},{"backpressure",backpressure},{"shared",shared}
    };
    int nr=sizeof rows/sizeof *rows, total=nr+sizeof more/sizeof *more, bad=0;
    for(int i=0;i<total;i++) {
        pid_t c=fork();
        if(!c) {
            alarm(90);
            if(setup()) _exit(1);
            _exit(i<nr ? lines(&rows[i]) : more[i-nr].run());
        }
        int status=reap(c);
        printf("  %s: %s status=%d\n",i<nr?rows[i].name:more[i-nr].name,
               status?"WRONG":"ok",status);
        bad+=status!=0;
    }
    printf("TTYCANON %s cases=%d failures=%d\n",bad?"FAIL":"PASS",total,bad);
    return bad!=0;
}
