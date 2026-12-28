/* Whose turn it is at a terminal: a job in the background that reads, prints with `stty
 * tostop` or changes the settings is stopped until it is brought to the front; what the
 * keys do that send signals; who hears that the window has another size; the rest of what
 * tty_ioctl() answers. What Linux does: __tty_check_change(), n_tty.c, tty_do_resize().
 *                                                            Marker: TTYJOBS PASS */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static struct { int cases, bad; } *score;
static const char *only;
static void check(int ok, const char *what, ...) {
    va_list a;
    va_start(a,what);
    printf("  %s  ",ok?"ok   ":"WRONG");
    vprintf(what,a);
    printf("\n");
    fflush(stdout);
    va_end(a);
    score->cases++;
    score->bad+=!ok;
}
static void die(const char *what) { printf("    %s: %s\n",what,strerror(errno)); fflush(stdout); _exit(3); }

/* Bytes in the way a terminal shows them. */
static const char *show(const char *b, ssize_t n) {
    static char text[8][200];
    static int turn;
    char *t=text[turn++&7];
    int k=0;
    if (n<0) { snprintf(t,200,"(%s)",strerror(errno)); return t; }
    for (ssize_t i=0;i<n && k<190;i++) {
        unsigned char c=b[i];
        if (c=='\n') k+=sprintf(t+k,"\\n");
        else if (c=='\r') k+=sprintf(t+k,"\\r");
        else if (c<32 || c>126) k+=sprintf(t+k,"\\%o",c);
        else t[k++]=c;
    }
    t[k]=0;
    return t;
}

/* ---- a session at a pty of its own. `m` is the other side, `s` where one sits ---- */
static int m, s;
static volatile sig_atomic_t got[65];
static void on(int sig) { got[sig]++; }
static void hear(int sig, int flags) {
    struct sigaction a={.sa_handler=on,.sa_flags=flags};
    got[sig]=0;
    sigaction(sig,&a,0);
}
static void session(const char *name, void (*body)(void)) {
    if (only && !strstr(name,only)) return;
    printf("%s\n",name);
    fflush(stdout);
    pid_t p=fork();
    if (p<0) die("fork");
    if (p==0) {
        alarm(30);
        setsid();
        m=posix_openpt(O_RDWR|O_NOCTTY|O_CLOEXEC);
        if (m<0 || grantpt(m) || unlockpt(m)) die("ptmx");
        s=open(ptsname(m),O_RDWR);
        if (s<0 || (tcgetsid(s)!=getpid() && ioctl(s,TIOCSCTTY,0))) die("terminal");
        signal(SIGTTOU,SIG_IGN);  /* as a shell with job control has it */
        body();
        _exit(0);
    }
    int st;
    if (waitpid(p,&st,0)!=p || !WIFEXITED(st) || WEXITSTATUS(st)) check(0,"the session ended with status 0x%x",st);
}
static void quiet(int ms) { poll(0,0,ms); }
static void type(const char *b) { if (write(m,b,strlen(b))!=(ssize_t)strlen(b)) die("type"); }
/* What is there within `ms`. */
static ssize_t some(int fd, char *b, size_t cap, int ms) {
    struct pollfd p={.fd=fd,.events=POLLIN};
    if (poll(&p,1,ms)<=0) return 0;
    return read(fd,b,cap);
}
static int is(const char *b, ssize_t n, const char *want) { return n==(ssize_t)strlen(want) && !memcmp(b,want,n); }
static void modes(unsigned local, unsigned output) {
    struct termios t;
    if (tcgetattr(s,&t)) die("tcgetattr");
    t.c_lflag=local; t.c_oflag=output;
    if (tcsetattr(s,TCSANOW,&t)) die("tcsetattr");
}
#define LINE (ISIG|ICANON|IEXTEN)

/* ---- jobs: a process group each, in the background unless brought to the front ---- */
static pid_t job(void (*body)(void)) {
    pid_t p=fork();
    if (p<0) die("fork");
    if (p==0) {
        setpgid(0,0);
        signal(SIGTTOU,SIG_DFL);
        for (int i=1;i<65;i++) got[i]=0;
        alarm(20);
        body();
        _exit(0);
    }
    setpgid(p,p);
    return p;
}
static void front(pid_t p) { if (tcsetpgrp(s,p)) die("tcsetpgrp"); }
static int next(pid_t p) { int st; if (waitpid(p,&st,WUNTRACED)!=p) die("waitpid"); return st; }
#define STOPPED(st,sig) (WIFSTOPPED(st) && WSTOPSIG(st)==(sig))
#define EXITED(st,n) (WIFEXITED(st) && WEXITSTATUS(st)==(n))
/* A job that has not ended yet when its story is over. */
static void away(pid_t p) { int st; kill(-p,SIGKILL); while (waitpid(p,&st,0)==p && !WIFEXITED(st) && !WIFSIGNALED(st)) ; }

/* A job reads a line; its status says how that went: 0 "two\n", 1 "one\n", 2 something
 * else, 10 + errno. */
static int line_from(int fd) {
    char b[64];
    ssize_t n=read(fd,b,sizeof b);
    if (n<0) return 10+errno;
    return is(b,n,"two\n")?0:is(b,n,"one\n")?1:2;
}
static void reads(void) { _exit(line_from(s)); }
static void reads_in_front(void) { while (tcgetpgrp(s)!=getpgrp()) sched_yield(); reads(); } /* (else it might ask before it is brought there) */
/* Until it sleeps in there. */
static void asleep(pid_t p) {
    char b[256];
    for (time_t end=time(0)+10;time(0)<end;sched_yield()) {
        snprintf(b,sizeof b,"/proc/%d/stat",p);
        const int f=open(b,O_RDONLY|O_CLOEXEC);
        const ssize_t n=read(f,b,sizeof b-1);
        close(f);
        b[n>0?n:0]=0;
        const char *e=strrchr(b,')');
        if (e && e[2]=='S') return;
    }
}
static void reads_ctty(void) { int t=open("/dev/tty",O_RDWR); if (t<0) _exit(9); _exit(line_from(t)); }
static void reads_ignoring(void) { signal(SIGTTIN,SIG_IGN); _exit(line_from(s)); }
static void reads_blocking(void) { sigset_t x; sigemptyset(&x); sigaddset(&x,SIGTTIN); sigprocmask(SIG_BLOCK,&x,0); _exit(line_from(s)); }
static void reads_caught(void) { hear(SIGTTIN,0); int r=line_from(s); _exit(r==10+EINTR && got[SIGTTIN]==1?0:r?r:3); }
static void comes_forward(int sig) { if (++got[sig]==3) { signal(SIGTTOU,SIG_IGN); tcsetpgrp(s,getpgrp()); } }
static void reads_forward(void) {
    struct sigaction a={.sa_handler=comes_forward,.sa_flags=SA_RESTART};
    sigaction(SIGTTIN,&a,0);
    const int r=line_from(s);
    _exit(r==0 && got[SIGTTIN]==3?0:r?r:3);
}
static void polls(void) { struct pollfd p={.fd=s,.events=POLLIN}; _exit(poll(&p,1,2000)==1 && p.revents==POLLIN?0:1); }

static void background_read(void) {
    char b[64];
    front(getpgrp());
    pid_t p=job(reads);
    int st=next(p);
    check(STOPPED(st,SIGTTIN),"a job in the background that reads is stopped by SIGTTIN (status 0x%x)",st);
    type("one\n");
    ssize_t n=some(s,b,sizeof b,300);
    check(is(b,n,"one\n"),"... and what is typed stays for the one in front: \"%s\"",show(b,n));
    front(p);
    kill(-p,SIGCONT);
    type("two\n");
    st=next(p);
    check(EXITED(st,0),"... brought to the front it goes on and gets the next line (status 0x%x)",st);
    front(getpgrp());

    p=job(reads_ctty);
    st=next(p);
    check(STOPPED(st,SIGTTIN),"... the same through /dev/tty (status 0x%x)",st);
    away(p);
    st=next(job(reads_ignoring));
    check(EXITED(st,10+EIO),"one that ignores SIGTTIN is told EIO (status 0x%x)",st);
    st=next(job(reads_blocking));
    check(EXITED(st,10+EIO),"one that blocks it, too (status 0x%x)",st);
    st=next(job(reads_caught));
    check(EXITED(st,0),"one with a handler gets it once and EINTR (status 0x%x)",st);
    type("two\n");
    st=next(job(reads_forward));
    check(EXITED(st,0),"with SA_RESTART it reads again until it is in front (status 0x%x)",st);
    front(getpgrp());
    p=job(polls);
    type("one\n");
    st=next(p);
    check(EXITED(st,0),"looking whether there is something stops nobody (status 0x%x)",st);
    n=some(s,b,sizeof b,300);
}
static void stopped_reader(void) {
    char b[64];
    pid_t p=job(reads_in_front);
    front(p);
    asleep(p);
    type("\32"); /* Ctrl-Z */
    int st=next(p);
    check(STOPPED(st,SIGTSTP),"Ctrl-Z stops a job that waits for a line (status 0x%x)",st);
    front(getpgrp());
    kill(-p,SIGCONT);
    st=next(p);
    check(STOPPED(st,SIGTTIN),"... continued in the background it asks again whose turn it is (status 0x%x)",st);
    type("one\n");
    ssize_t n=some(s,b,sizeof b,300);
    check(is(b,n,"one\n"),"... so that the line goes to the one in front: \"%s\"",show(b,n));
    away(p);
    /* One that waits already when it is put behind goes on waiting. */
    p=job(reads_in_front);
    front(p);
    asleep(p);
    front(getpgrp());
    type("two\n");
    st=next(p);
    check(EXITED(st,0),"a read that has begun in front goes on when another job comes there (status 0x%x)",st);
}
static int two_pipe[2];
static void pair(void) {
    pid_t c=fork();
    if (c==0) { char x; if (read(two_pipe[0],&x,1)!=1) _exit(1); _exit(0); }
    _exit(line_from(s));
}
static void whole_job(void) {
    if (pipe(two_pipe)) die("pipe");
    pid_t p=job(pair);
    int st=next(p);
    check(STOPPED(st,SIGTTIN),"a job of two processes, one reads: it is stopped (status 0x%x)",st);
    /* The other one is not our child. It is stopped, too, if it does not take the byte. */
    if (write(two_pipe[1],"x",1)!=1) die("pipe");
    quiet(100);
    struct pollfd q={.fd=two_pipe[0],.events=POLLIN};
    check(poll(&q,1,0)==1,"... and the other one with it");
    away(p);
}
static int go[2], said[2];
static void orphan(void) {
    pid_t father=getpid();
    if (fork()!=0) _exit(0);
    while (getppid()==father) quiet(5);
    struct termios t;
    const int in=line_from(s);
    const int change=tcgetattr(s,&t)?-1:tcsetattr(s,TCSANOW,&t)?errno:0;
    const int seat=tcsetpgrp(s,getpgrp())?errno:0;
    int say[3]={in,change,seat};
    if (write(said[1],say,sizeof say)!=sizeof say) _exit(4);
    _exit(0);
}
static void orphans(void) {
    int say[3]={-1,-1,-1};
    char b[8];
    if (pipe(said)) die("pipe");
    next(job(orphan));
    if (read(said[0],say,sizeof say)!=sizeof say) die("the orphan");
    check(say[0]==10+EIO,"a group that nobody could continue is not stopped: its read ends with EIO (%d)",say[0]-10);
    check(say[1]==EIO,"... changing the settings, too (%d)",say[1]);
    check(say[2]==ENOTTY,"... and tcsetpgrp() with ENOTTY (%d)",say[2]);
    pid_t p=job(polls);
    front(p);
    ssize_t n=read(s,b,sizeof b);
    check(n==-1 && errno==EIO,"the shell itself is such a group while a job is in front: \"%s\"",show(b,n));
    front(getpgrp());
    away(p);
}
static void prints(void) { _exit(write(s,"job\n",4)==4?0:10+errno); }
static void prints_ignoring(void) { signal(SIGTTOU,SIG_IGN); prints(); }
static void background_write(void) {
    char b[64];
    front(getpgrp());
    modes(LINE,OPOST);
    int st=next(job(prints));
    ssize_t n=some(m,b,sizeof b,300);
    check(EXITED(st,0) && is(b,n,"job\n"),"a job in the background prints as it likes: \"%s\" (status 0x%x)",show(b,n),st);
    modes(LINE|TOSTOP,OPOST);
    pid_t p=job(prints);
    st=next(p);
    n=some(m,b,sizeof b,100);
    check(STOPPED(st,SIGTTOU) && n==0,"... after `stty tostop` it is stopped by SIGTTOU (status 0x%x), \"%s\"",st,show(b,n));
    front(p);
    kill(-p,SIGCONT);
    st=next(p);
    n=some(m,b,sizeof b,300);
    check(EXITED(st,0) && is(b,n,"job\n"),"... and prints when it is in front: \"%s\" (status 0x%x)",show(b,n),st);
    front(getpgrp());
    st=next(job(prints_ignoring));
    n=some(m,b,sizeof b,300);
    check(EXITED(st,0) && is(b,n,"job\n"),"... unless it ignores SIGTTOU: \"%s\" (status 0x%x)",show(b,n),st);
}
static int which;
static int change(void) {
    struct termios t;
    int g=getpgrp();
    if (tcgetattr(s,&t)) return -1;
    switch (which) {
    case 0: return tcsetattr(s,TCSANOW,&t);
    case 1: return tcsetattr(s,TCSAFLUSH,&t);
    case 2: return tcflush(s,TCIFLUSH);
    case 3: return tcflow(s,TCOON);
    case 4: return tcdrain(s);
    case 5: return tcsendbreak(s,0);
    default: return ioctl(s,TIOCSPGRP,&g);
    }
}
static void changes(void) { _exit(change()==0?0:10+errno); }
static void changes_ignoring(void) { signal(SIGTTOU,SIG_IGN); changes(); }
static void changes_there(void) { s=m; changes(); }
static void changes_caught(void) { hear(SIGTTOU,0); int r=change(); _exit(r==-1 && errno==EINTR && got[SIGTTOU]==1?0:1); }
static void background_change(void) {
    static const char *const name[]={"tcsetattr()","tcsetattr(TCSAFLUSH)","tcflush()","tcflow()","tcdrain()","tcsendbreak()","tcsetpgrp()"};
    for (which=0;which<7;which++) {
        front(getpgrp());
        pid_t p=job(changes);
        int st=next(p);
        int st2=0;
        if (WIFSTOPPED(st)) { front(p); kill(-p,SIGCONT); st2=next(p); front(getpgrp()); }
        check(STOPPED(st,SIGTTOU) && EXITED(st2,0),"%s from the background is stopped by SIGTTOU, and done in front (0x%x, 0x%x)",name[which],st,st2);
        st=next(job(changes_ignoring));
        front(getpgrp());
        check(EXITED(st,0),"... done at once by one that ignores it (status 0x%x)",st);
    }
    which=0;
    int st=next(job(changes_caught));
    check(EXITED(st,0),"a handler for SIGTTOU ends it with EINTR (status 0x%x)",st);
    /* The other side: what is about this side of the line is nobody's turn, the settings
     * and the group in front are the same from both. */
    for (which=0;which<7;which++) {
        const int both=which<2 || which==6;
        pid_t p=job(changes_there);
        st=next(p);
        check(both?STOPPED(st,SIGTTOU):EXITED(st,0),"%s at the other side: %s (0x%x)",name[which],both?"stopped, too":"done",st);
        if (!WIFEXITED(st)) away(p);
    }
}
static void stranger_reads(void) {
    setsid();
    _exit(line_from(s));
}
static void strangers(void) {
    pid_t p=fork();
    if (p<0) die("fork");
    if (p==0) stranger_reads();
    quiet(50);
    type("two\n");
    int st=next(p);
    check(EXITED(st,0),"somebody of another session who has it open reads without being asked (status 0x%x)",st);
}

/* ---- the keys ---- */
static void keys(void) {
    char b[100];
    struct termios t;
    if (tcgetattr(s,&t)) die("tcgetattr");
    check(t.c_iflag==(ICRNL|IXON) && t.c_oflag==(OPOST|ONLCR) && t.c_cflag==(B38400|CS8|CREAD) &&
          t.c_lflag==(ISIG|ICANON|ECHO|ECHOE|ECHOK|ECHOCTL|ECHOKE|IEXTEN),
          "a new terminal is set as on Linux: %x %x %x %x",t.c_iflag,t.c_oflag,t.c_cflag,t.c_lflag);
    static const unsigned char cc[]={3,28,127,21,4,0,1,0,17,19,26,0,18,15,23,22,0};
    check(!memcmp(t.c_cc,cc,sizeof cc),"... and the keys: \"%s\"",show((char *)t.c_cc,sizeof cc));
    hear(SIGINT,SA_RESTART); hear(SIGQUIT,SA_RESTART); hear(SIGTSTP,SA_RESTART);
    modes(LINE,OPOST);
    type("ab\34cd\n");
    ssize_t n=some(s,b,sizeof b,300);
    check(got[SIGQUIT]==1 && is(b,n,"cd\n"),"Ctrl-\\ sends SIGQUIT (%d) and drops what was typed before: \"%s\"",got[SIGQUIT],show(b,n));
    type("ab\3cd\n");
    n=some(s,b,sizeof b,300);
    check(got[SIGINT]==1 && is(b,n,"cd\n"),"Ctrl-C sends SIGINT (%d), the same: \"%s\"",got[SIGINT],show(b,n));
    modes(LINE|ECHO|ECHOCTL,OPOST);
    if (write(s,"old\n",4)!=4) die("write");
    type("\3");
    n=some(m,b,sizeof b,300);
    check(got[SIGINT]==2 && is(b,n,"old\n^C"),"... it is shown as ^C after what has been printed: \"%s\"",show(b,n));
    modes(LINE|NOFLSH,OPOST);
    if (write(s,"old\n",4)!=4) die("write");
    type("ab\3cd\n");
    n=some(s,b,sizeof b,300);
    check(got[SIGINT]==3 && is(b,n,"abcd\n"),"with NOFLSH all stays: \"%s\"",show(b,n));
    n=some(m,b,sizeof b,300);
    check(is(b,n,"old\n"),"... both ways: \"%s\"",show(b,n));
    modes(LINE|ECHO|ECHOCTL,OPOST|ONLCR);
    type("one\nab\22c\n");
    n=some(m,b,sizeof b,300);
    check(is(b,n,"one\r\nab^R\r\nabc\r\n"),"Ctrl-R shows the unfinished line again: \"%s\"",show(b,n));
    n=some(s,b,4,300);
    n=some(s,b,sizeof b,300);
    check(is(b,n,"abc\n"),"... and is no part of it: \"%s\"",show(b,n));
    /* Nobody in the foreground: the key is a key all the same. */
    int m2=posix_openpt(O_RDWR|O_NOCTTY), s2=-1;
    if (m2<0 || grantpt(m2) || unlockpt(m2) || (s2=open(ptsname(m2),O_RDWR|O_NOCTTY))<0) die("second pty");
    if (write(m2,"ab\3cd\n",6)!=6) die("type");
    n=some(s2,b,sizeof b,300);
    check(got[SIGINT]==3 && is(b,n,"cd\n"),"at a terminal where nobody sits Ctrl-C drops the line, nobody hears of it: \"%s\"",show(b,n));
}
static void output(void) {
    static const struct { unsigned flags; const char *in, *out, *what; } t[]={
        {0,"a\tb\r\n","a\tb\r\n","without OPOST nothing is changed"},
        {OPOST|ONLCR,"a\nb\n","a\r\nb\r\n","ONLCR"},
        {OPOST|OCRNL,"a\rb\r","a\nb\n","OCRNL"},
        {OPOST|ONOCR,"\rab\r\rc","ab\rc","ONOCR: no return at the beginning of a line"},
        {OPOST|ONLRET|ONOCR,"ab\n\rc","ab\nc","ONLRET: a newline is at the beginning of one"},
        {OPOST|XTABS,"\tab\tc","        ab      c","XTABS"},
        {OPOST|XTABS|ONLCR,"abc\n\tx","abc\r\n        x","XTABS after a new line"},
    };
    for (unsigned i=0;i<sizeof t/sizeof *t;i++) {
        char b[100];
        modes(LINE,OPOST|ONLCR);
        if (write(s,"\n",1)!=1 || some(m,b,sizeof b,300)!=2) die("new line");
        modes(LINE,t[i].flags);
        if (write(s,t[i].in,strlen(t[i].in))!=(ssize_t)strlen(t[i].in)) die("write");
        const ssize_t n=some(m,b,sizeof b,300);
        check(is(b,n,t[i].out),"%s: \"%s\"",t[i].what,show(b,n));
    }
}

/* ---- the window, and what else can be asked ---- */
static void waits_for_window(void) {
    hear(SIGWINCH,0);
    if (write(said[1],"r",1)!=1) _exit(4);
    char c;
    const int n=read(go[0],&c,1);
    _exit(n==-1 && errno==EINTR && got[SIGWINCH]==1?1:0);
}
static void window(void) {
    struct winsize w={40,100,800,640}, x;
    char c;
    memset(&x,0,sizeof x);
    if (pipe(said) || pipe(go)) die("pipe");
    hear(SIGWINCH,SA_RESTART);
    int r=ioctl(m,TIOCSWINSZ,&w);
    quiet(40);
    check(r==0 && !ioctl(s,TIOCGWINSZ,&x) && !memcmp(&w,&x,sizeof w),"the window has %d x %d, %d x %d dots",x.ws_row,x.ws_col,x.ws_xpixel,x.ws_ypixel);
    check(got[SIGWINCH]==1,"the job in front hears that it has changed (SIGWINCH: %d)",got[SIGWINCH]);
    ioctl(m,TIOCSWINSZ,&w);
    quiet(40);
    check(got[SIGWINCH]==1,"... not when it is the same (%d)",got[SIGWINCH]);
    w.ws_ypixel++;
    ioctl(s,TIOCSWINSZ,&w);
    quiet(40);
    check(got[SIGWINCH]==2,"... from this side, too, and for a dot (%d)",got[SIGWINCH]);
    pid_t p=job(waits_for_window);
    if (read(said[0],&c,1)!=1) die("job");
    front(p);
    w.ws_col++;
    ioctl(m,TIOCSWINSZ,&w);
    int st=next(p);
    front(getpgrp());
    check(EXITED(st,1) && got[SIGWINCH]==2,"... only the one in front (status 0x%x, here %d)",st,got[SIGWINCH]);
}
struct termios2_ { unsigned i,o,c,l; unsigned char line,cc[19]; unsigned in,out; };
static void questions(void) {
    struct termios t;
    struct termios2_ t2;
    int n=-1;
    memset(&t2,0xee,sizeof t2);
    int r=ioctl(s,0x802C542A,&t2);
    if (tcgetattr(s,&t)) die("tcgetattr");
    check(r==0 && t2.i==t.c_iflag && t2.l==t.c_lflag && t2.cc[4]==4 && t2.in==38400 && t2.out==38400,
          "TCGETS2: %d, %u and %u baud",r,t2.in,t2.out);
    t2.c=(t2.c&~0x100fu)|0x1000u; t2.in=t2.out=12345;
    r=ioctl(s,0x402C542B,&t2);
    memset(&t2,0,sizeof t2);
    if (ioctl(m,0x802C542A,&t2)) t2.out=0;
    check(r==0 && t2.out==12345 && t2.in==12345,"TCSETS2 with a speed that has no code: %d, %u",r,t2.out);
    cfsetospeed(&t,B9600);
    r=tcsetattr(s,TCSANOW,&t);
    if (ioctl(s,0x802C542A,&t2)) t2.out=0;
    check(r==0 && t2.out==9600,"... and with one that has: %u",t2.out);
    check(ioctl(s,0x5424,&n)==0 && n==0,"TIOCGETD: %d",n);
    n=-1;
    check(ioctl(s,TIOCOUTQ,&n)==0 && n==0,"TIOCOUTQ: %d",n);
    n=-1;
    check(ioctl(m,0x80045439,&n)==0 && n==0,"TIOCGPTLCK: %d",n);
    const int p=ioctl(m,0x5441,O_RDWR|O_NOCTTY|O_CLOEXEC|O_NONBLOCK);
    char b[32];
    const ssize_t none=p>=0?read(p,b,sizeof b):-1;
    const int e=errno;
    check(p>=0 && ttyname(p) && !strcmp(ttyname(p),ptsname(m)) && fcntl(p,F_GETFD)==FD_CLOEXEC && none==-1 && e==EAGAIN,
          "TIOCGPTPEER opens this side without a name: %d, %s",p,p>=0&&ttyname(p)?ttyname(p):"-");
    int locked=posix_openpt(O_RDWR|O_NOCTTY);
    r=ioctl(locked,0x5441,O_RDWR|O_NOCTTY);
    check(r==-1 && errno==EIO,"... not one that is locked still: %d, %s",r,strerror(errno));
    r=ioctl(s,TIOCSTI,"x");
    const int r2=ioctl(s,TIOCSTI,"\n");
    ssize_t k=some(s,b,sizeof b,300);
    check(r==0 && r2==0 && is(b,k,"x\n"),"TIOCSTI types for root: %d, \"%s\"",r,show(b,k));
    pid_t u=fork();
    if (u==0) { if (setgid(1000)||setuid(1000)) _exit(9); _exit(ioctl(s,TIOCSTI,"x")==-1 && errno==EIO?0:1); }
    const int st=next(u);
    check(EXITED(st,0),"... and for nobody else (status 0x%x)",st);
    const int null=open("/dev/null",O_RDWR);
    r=ioctl(null,TCGETS,&t);
    const int e1=errno;
    r+=ioctl(null,TIOCGWINSZ,b);
    check(r==-2 && e1==ENOTTY && errno==ENOTTY,"/dev/null is no terminal: %s",strerror(errno));
}

/* ---- what the other side finds once nobody sits here any more ---- */
static void left(void) {
    char b[32];
    modes(0,0);
    if (write(s,"last",4)!=4) die("write");
    close(s);
    ssize_t n=some(m,b,sizeof b,300);
    check(is(b,n,"last"),"what was printed before everybody left: \"%s\"",show(b,n));
    struct pollfd p={.fd=m,.events=POLLIN};
    const int k=poll(&p,1,300);
    n=read(m,b,sizeof b);
    check(k==1 && (p.revents&POLLHUP) && n==-1 && errno==EIO,"then the line is hung up: poll says %x, read %s",p.revents,show(b,n));
    n=read(m,b,0);
    check(n==0,"... and a read of nothing gives nothing: %zd",n);
    s=open(ptsname(m),O_RDWR|O_NOCTTY);
    fcntl(m,F_SETFL,O_RDWR|O_NONBLOCK);
    n=read(m,b,sizeof b);
    check(s>=0 && n==-1 && errno==EAGAIN,"... until somebody sits down again: read %s",show(b,n));
}

int main(int argc, char **argv) {
    only=argc>1?argv[1]:0;
    score=mmap(0,4096,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    if (score==MAP_FAILED) die("mmap");
    session("keys",keys);
    session("output",output);
    session("window",window);
    session("questions",questions);
    session("left",left);
    session("background_read",background_read);
    session("stopped_reader",stopped_reader);
    session("whole_job",whole_job);
    session("orphans",orphans);
    session("background_write",background_write);
    session("background_change",background_change);
    session("strangers",strangers);
    printf("TTYJOBS %s cases=%d wrong=%d\n",score->bad?"FAIL":"PASS",score->cases,score->bad);
    return score->bad!=0;
}
