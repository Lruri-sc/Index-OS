/* Who hears of an end: the group in the foreground when its shell ends, a shell whose
 * terminal is gone, stopped jobs that nobody is left to continue, children that asked for
 * it, and who sends a signal to a process that has ended already.
 * What Linux does: disassociate_ctty(), tty_vhangup(), kill_orphaned_pgrp(),
 * forget_original_parent(), kill_something_info().          Marker: HANGUP PASS */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static int cases, bad;
static void check(int ok, const char *what, ...) {
    va_list a;
    va_start(a,what);
    printf("  %s  ",ok?"ok   ":"WRONG");
    vprintf(what,a);
    printf("\n");
    fflush(stdout);
    va_end(a);
    cases++;
    bad+=!ok;
}
static void die(const char *what) { printf("    %s: %s\n",what,strerror(errno)); fflush(stdout); _exit(3); }

/* ---- a job says through a pipe what it hears: r = it listens, H, C, 1 = the signals ---- */
static int tell;
static void on(int s) { int e=errno; char c=s==SIGHUP?'H':s==SIGCONT?'C':'1'; if (write(tell,&c,1)<0) _exit(4); errno=e; }
static void listen_to(int out) {
    struct sigaction a={.sa_handler=on};
    sigfillset(&a.sa_mask);
    tell=out;
    sigaction(SIGHUP,&a,0); sigaction(SIGCONT,&a,0); sigaction(SIGUSR1,&a,0);
    if (write(out,"r",1)!=1) _exit(4);
}
static void job(int out) { alarm(20); listen_to(out); for (;;) pause(); }
/* What came within `ms` after the last letter; the letters in the order of the alphabet. */
static const char *heard(int in, int ms) {
    static char text[8][16];
    static int turn;
    char *t=text[turn++&7];
    int n=0;
    struct pollfd p={.fd=in,.events=POLLIN};
    memset(t,0,16);
    while (n<15 && poll(&p,1,ms)>0 && read(in,t+n,1)==1) n++;
    for (int i=0;i<n;i++) for (int j=i+1;j<n;j++) if (t[j]<t[i]) { char c=t[i]; t[i]=t[j]; t[j]=c; }
    return t;
}
static void wait_ready(int in) { char c; if (read(in,&c,1)!=1 || c!='r') die("a job does not listen"); }
static void two(int p[2]) { if (pipe2(p,O_CLOEXEC)) die("pipe"); }

/* ---- a session at a terminal of its own: leader, a job in front, one behind ---- */
struct session { int master, front, behind, lead, go; pid_t leader, front_pid, behind_pid; };
static struct session begin(int leader_listens) {
    struct session s;
    int f[2], b[2], l[2], g[2], pids[2];
    pid_t p[2];
    two(f); two(b); two(l); two(g); two(pids);
    s.master=posix_openpt(O_RDWR|O_NOCTTY|O_CLOEXEC);
    if (s.master<0 || grantpt(s.master) || unlockpt(s.master)) die("ptmx");
    char name[64];
    strcpy(name,ptsname(s.master));
    s.leader=fork();
    if (s.leader<0) die("fork");
    if (s.leader==0) {
        close(s.master); close(f[0]); close(b[0]); close(l[0]); close(g[1]);
        alarm(20);
        setsid();
        const int t=open(name,O_RDWR);
        if (t<0 || (tcgetsid(t)!=getpid() && ioctl(t,TIOCSCTTY,0))) die("terminal");
        signal(SIGTTOU,SIG_IGN);
        for (int i=0;i<2;i++) {
            p[i]=fork();
            if (p[i]<0) die("fork");
            if (p[i]==0) { signal(SIGTTOU,SIG_DFL); setpgid(0,0); close(g[0]); job(i==0?f[1]:b[1]); }
            setpgid(p[i],p[i]);
        }
        close(f[1]); close(b[1]);
        if (tcsetpgrp(t,p[0])) die("tcsetpgrp");
        if (write(pids[1],p,sizeof p)!=sizeof p) _exit(4);
        if (leader_listens) listen_to(l[1]);
        char c;
        ssize_t n;
        while ((n=read(g[0],&c,1))<0 && errno==EINTR) ;
        _exit(n==1?0:5);
    }
    close(f[1]); close(b[1]); close(l[1]); close(g[0]); close(pids[1]);
    if (read(pids[0],p,sizeof p)!=sizeof p) die("no session");
    close(pids[0]);
    wait_ready(f[0]); wait_ready(b[0]);
    if (leader_listens) wait_ready(l[0]);
    s.front=f[0]; s.behind=b[0]; s.lead=l[0]; s.go=g[1];
    s.front_pid=p[0]; s.behind_pid=p[1];
    return s;
}
static void finish(struct session *s) {
    kill(s->front_pid,SIGKILL); kill(s->behind_pid,SIGKILL);
    close(s->front); close(s->behind); close(s->lead); close(s->go);
    if (s->master>=0) close(s->master);
}
static int ended(pid_t p) { int st; if (waitpid(p,&st,0)!=p) die("waitpid"); return st; }

static void shell_exits(void) {
    struct session s=begin(0);
    int group=-1;
    if (write(s.go,"x",1)!=1) die("go");
    const int st=ended(s.leader);
    const char *f=heard(s.front,150), *b=heard(s.behind,50);
    check(WIFEXITED(st) && !strcmp(f,"H"),"the leader of a session exits: the job in the foreground hears \"%s\" (H)",f);
    check(!*b,"... the one in the background \"%s\" (nothing)",b);
    const pid_t sid=tcgetsid(s.master);
    check(sid==-1 && errno==ENOTTY,"... nobody sits at the terminal any more: session %d",(int)sid);
    const int r=ioctl(s.master,TIOCGPGRP,&group);
    check(r==0 && group==0,"... and no group is in the foreground there: %d, %d",r,group);
    finish(&s);
}
static void connection_breaks(void) {
    struct session s=begin(0);
    close(s.master); s.master=-1;
    const int st=ended(s.leader);
    check(WIFSIGNALED(st) && WTERMSIG(st)==SIGHUP,"the other side of the terminal closes: the shell ends by SIGHUP (status 0x%x)",st);
    const char *f=heard(s.front,150), *b=heard(s.behind,50);
    check(!strcmp(f,"CH"),"... then the job in the foreground hears \"%s\" (CH)",f);
    check(!*b,"... the one in the background \"%s\" (nothing)",b);
    finish(&s);
}
static void shell_stays(void) {
    struct session s=begin(1);
    close(s.master); s.master=-1;
    const char *l=heard(s.lead,150), *f=heard(s.front,50);
    check(!strcmp(l,"CH") && !*f,"a shell that catches SIGHUP hears \"%s\" (CH), its jobs \"%s\" (nothing)",l,f);
    if (write(s.go,"x",1)!=1) die("go");
    const int st=ended(s.leader);
    f=heard(s.front,150);
    check(WIFEXITED(st) && !strcmp(f,"CH"),"... when it ends after all, the job in the foreground hears \"%s\" (CH)",f);
    finish(&s);
}

/* ---- groups that nobody can continue any more ---- */
static void father_leaves(int stopped) {
    int p[2], up[2];
    pid_t j;
    two(p); two(up);
    const pid_t father=fork();
    if (father<0) die("fork");
    if (father==0) {
        int st;
        j=fork();
        if (j==0) { setpgid(0,0); alarm(20); listen_to(p[1]); if (stopped) raise(SIGSTOP); for (;;) pause(); }
        setpgid(j,j);
        if (stopped && (waitpid(j,&st,WUNTRACED)!=j || !WIFSTOPPED(st))) _exit(6);
        if (!stopped) usleep(20000);
        if (write(up[1],&j,sizeof j)!=sizeof j) _exit(4);
        _exit(0);
    }
    close(p[1]); close(up[1]);
    if (read(up[0],&j,sizeof j)!=sizeof j) die("no job");
    wait_ready(p[0]);
    ended(father);
    const char *t=heard(p[0],150);
    check(!strcmp(t,stopped?"CH":""),"the parent of a %s job ends: it hears \"%s\" (%s)",stopped?"stopped":"running",t,stopped?"CH":"nothing");
    kill(j,SIGKILL);
    close(p[0]); close(up[0]);
}
static void second_parent(void) {
    int p[2], up[2], st;
    pid_t j;
    two(p); two(up);
    const pid_t father=fork();
    if (father==0) {
        j=fork();
        if (j==0) { setpgid(0,0); alarm(20); listen_to(p[1]); raise(SIGSTOP); for (;;) pause(); }
        setpgid(j,j);
        if (waitpid(j,&st,WUNTRACED)!=j || !WIFSTOPPED(st)) _exit(6);
        if (write(up[1],&j,sizeof j)!=sizeof j) _exit(4);
        for (;;) pause();
    }
    if (father<0 || read(up[0],&j,sizeof j)!=sizeof j) die("no job");
    const pid_t mine=fork(); /* in the same group, and its parent stays */
    if (mine==0) { for (;;) pause(); }
    if (setpgid(mine,j)) die("setpgid");
    close(up[1]);
    wait_ready(p[0]);
    kill(father,SIGKILL);
    ended(father);
    const char *t=heard(p[0],100);
    check(!*t,"somebody else can still continue the group: \"%s\" (nothing)",t);
    kill(mine,SIGKILL);
    ended(mine);
    t=heard(p[0],150);
    check(!strcmp(t,"CH"),"... until that member ends: \"%s\" (CH)",t);
    kill(j,SIGKILL);
    close(p[0]); close(p[1]); close(up[0]);
}
static void no_stop(void) {
    int st=0;
    int go[2];
    two(go);
    const pid_t c=fork(); /* a session of its own: its group is orphaned from the start */
    if (c<0) die("fork");
    if (c==0) {
        char x;
        alarm(20);
        setsid();
        signal(SIGTSTP,SIG_DFL);
        raise(SIGTSTP); raise(SIGTTIN); raise(SIGTTOU);
        if (read(go[0],&x,1)!=1) _exit(7);
        raise(SIGSTOP);
        _exit(9);
    }
    usleep(100000);
    pid_t r=waitpid(c,&st,WUNTRACED|WNOHANG);
    check(r==0,"SIGTSTP, SIGTTIN and SIGTTOU where nobody could continue it: it goes on (%d, 0x%x)",(int)r,st);
    if (r!=0) kill(c,SIGCONT);
    kill(c,SIGTSTP);
    usleep(50000);
    r=waitpid(c,&st,WUNTRACED|WNOHANG);
    check(r==0,"... also when somebody else sends it (%d, 0x%x)",(int)r,st);
    if (r!=0) kill(c,SIGCONT);
    if (write(go[1],"x",1)!=1) die("go");
    r=waitpid(c,&st,WUNTRACED);
    check(r==c && WIFSTOPPED(st) && WSTOPSIG(st)==SIGSTOP,"SIGSTOP stops it all the same (0x%x)",st);
    kill(c,SIGCONT);
    st=ended(c);
    check(WIFEXITED(st) && WEXITSTATUS(st)==9,"... and SIGCONT continues it (0x%x)",st);
    close(go[0]); close(go[1]);
}

/* ---- PR_SET_PDEATHSIG ---- */
static int asked(void) { int s=-1; return prctl(PR_GET_PDEATHSIG,&s)?-errno:s; }
static int out_;
static void *has_child(void *up) {
    pid_t j=fork();
    if (j==0) { prctl(PR_SET_PDEATHSIG,SIGUSR1); alarm(20); listen_to(out_); for (;;) pause(); }
    if (write(*(int *)up,&j,sizeof j)!=sizeof j) _exit(4);
    usleep(50000);
    return 0;
}
static void parent_dies(int thread) {
    int p[2], up[2], go[2];
    pid_t j;
    char c;
    two(p); two(up); two(go);
    const pid_t father=fork();
    if (father<0) die("fork");
    if (father==0) {
        pthread_t t;
        close(go[1]);
        out_=p[1];
        if (!thread) { has_child(&up[1]); _exit(0); }
        if (pthread_create(&t,0,has_child,&up[1])) _exit(8);
        pthread_join(t,0);
        (void)!read(go[0],&c,1);
        _exit(0);
    }
    close(p[1]); close(up[1]); close(go[0]);
    if (read(up[0],&j,sizeof j)!=sizeof j) die("no child");
    wait_ready(p[0]);
    const char *t=heard(p[0],300);
    check(!strcmp(t,"1"),"%s ends: the child that asked for it hears \"%s\" (1)",thread?"the thread that made it":"the parent",t);
    close(go[1]);
    ended(father);
    if (thread) {
        t=heard(p[0],150);
        check(!strcmp(t,"1"),"... and once more at the end of the process: \"%s\" (1)",t);
    }
    kill(j,SIGKILL);
    close(p[0]); close(up[0]);
}
static void rules(void) {
    const pid_t c=fork();
    if (c==0) {
        int wrong=0, st;
        errno=0;
        if (prctl(PR_SET_PDEATHSIG,65)!=-1 || errno!=EINVAL) { printf("    signal 65: %s\n",strerror(errno)); wrong=1; }
        if (prctl(PR_SET_PDEATHSIG,SIGUSR1) || asked()!=SIGUSR1) { printf("    set, then asked: %d\n",asked()); wrong=1; }
        if (syscall(SYS_prctl,PR_GET_PDEATHSIG,8L)!=-1 || errno!=EFAULT) { printf("    a bad address: %s\n",strerror(errno)); wrong=1; }
        const pid_t g=fork();
        if (g==0) _exit(asked()==0?0:1);
        if (waitpid(g,&st,0)!=g || st!=0) { printf("    a child has it, too\n"); wrong=1; }
        if (seteuid(1000) || asked()!=0) { printf("    other ids: still %d\n",asked()); wrong=1; }
        fflush(stdout);
        _exit(wrong);
    }
    check(ended(c)==0,"PR_SET_PDEATHSIG: its values, not for a child, gone with the ids");
}

/* ---- a process that has ended, but nobody has asked for it ---- */
static void zombies(void) {
    siginfo_t i;
    const pid_t z=fork();
    if (z==0) { setpgid(0,0); _exit(3); }
    if (z<0 || waitid(P_PID,z,&i,WEXITED|WNOWAIT)) die("waitid");
    const int a=kill(z,0), b=kill(z,SIGKILL), c=kill(-z,0), d=kill(-z,SIGTERM);
    const long e=syscall(SYS_tkill,z,0), f=syscall(SYS_tgkill,z,z,SIGTERM);
    check(!a && !b && !c && !d && !e && !f,"signals to a zombie: %d %d, to its group %d %d, to the thread %ld %ld (all 0)",a,b,c,d,e,f);
    const pid_t u=fork();
    if (u==0) { if (setuid(1000)) _exit(9); _exit(kill(z,0)==-1 && errno==EPERM && kill(-z,0)==-1 && errno==EPERM?0:1); }
    check(ended(u)==0,"... from somebody else's process: EPERM");
    const int st=ended(z);
    errno=0;
    const int g=kill(z,0), ge=errno, h=kill(-z,0), he=errno;
    check(WIFEXITED(st) && WEXITSTATUS(st)==3 && g==-1 && ge==ESRCH && h==-1 && he==ESRCH,"... after wait(): status 0x%x, then ESRCH",st);
}

int main(void) {
    signal(SIGALRM,SIG_DFL);
    alarm(60);
    shell_exits(); connection_breaks(); shell_stays();
    father_leaves(1); father_leaves(0); second_parent(); no_stop();
    parent_dies(0); parent_dies(1); rules();
    zombies();
    printf("HANGUP %s cases=%d wrong=%d\n",bad?"FAIL":"PASS",cases,bad);
    return bad!=0;
}
