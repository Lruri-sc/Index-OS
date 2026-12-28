/* What an ordinary user must not be able to do to what belongs to somebody else: every
 * way in is tried, and after each one the files are looked at again. The answers are
 * those of Linux 6.12 (fs/namei.c, fs/open.c, mm/mmap.c, security/commoncap.c,
 * kernel/ptrace.c, kernel/sys.c).
 *   trespass [part of a name]                        Marker: TRESPASS PASS */
#define _GNU_SOURCE
#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <sys/timex.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define CHECK(t) do { if (!(t)) { printf("    WRONG line=%d errno=%d\n",__LINE__,errno); bad=1; } } while (0)
#define IS(got,want) do { errno=0; long g_=(long)(got), w_=(long)(want); if (g_!=w_) { \
    printf("    WRONG line=%d got=%ld want=%ld errno=%d\n",__LINE__,g_,w_,errno); bad=1; } } while (0)
#define FAILS(call,e) do { errno=0; long r_=(long)(call); if (r_!=-1 || errno!=(e)) { \
    printf("    WRONG line=%d rc=%ld errno=%d want=%d\n",__LINE__,r_,r_==-1?errno:0,(e)); bad=1; } } while (0)
/* Refused, whatever the reason given: calls and families that are not there at all count. */
#define REFUSED(call) do { errno=0; long r_=(long)(call); if (r_!=-1) { printf("    WRONG line=%d rc=%ld\n",__LINE__,r_); bad=1; } } while (0)
#define USER 1000
static int bad;
static char self[256];      /* this program */
static pid_t victim;        /* somebody else's process: root's, in a session of its own */

/* ---- what is there: T/file 0644, T/secret 0600, T/dir 0755, T/closed 0700, T/sticky
 * 01777, all root's; T/home is the user's, and the current directory. ---- */
static char T[32];
static char name_[8][96];
static const char *in(const char *leaf) { static int k; k=(k+1)%8; snprintf(name_[k],sizeof name_[k],"%s/%s",T,leaf); return name_[k]; }
#define TEXT "what root has written\n"
static void put(const char *path,const char *text,int mode) {
    int f=open(path,O_WRONLY|O_CREAT|O_TRUNC,0600);
    if (f<0 || write(f,text,strlen(text))!=(ssize_t)strlen(text) || fchmod(f,mode)) { printf("    no %s: %s\n",path,strerror(errno)); exit(3); }
    close(f);
}
static void copy(const char *from,const char *to,int mode) {
    static char b[65536];
    int a=open(from,O_RDONLY), f=open(to,O_WRONLY|O_CREAT|O_TRUNC,0600);
    ssize_t n;
    while ((n=read(a,b,sizeof b))>0) if (write(f,b,n)!=n) { printf("    no room for %s\n",to); exit(3); }
    if (a<0 || f<0 || fchmod(f,mode)) { printf("    no %s: %s\n",to,strerror(errno)); exit(3); }
    close(a); close(f);
}
static void clear(void) { char c[120]; snprintf(c,sizeof c,"/bin/busybox rm -rf %s",T); if (system(c)) printf("    (rm)\n"); }
static struct stat was[7];
static const char *const kept[7]={"file","secret","dir","dir/file","closed","closed/inside","sticky/file"};
static void look(struct stat *s) { for (int i=0;i<7;i++) { memset(&s[i],0,sizeof *s); if (stat(in(kept[i]),&s[i])) s[i].st_ino=0; } }
static void set_up(void) {
    clear();
    mkdir(T,0755); chmod(T,0755);
    put(in("file"),TEXT,0644); put(in("secret"),TEXT,0600);
    mkdir(in("dir"),0755); put(in("dir/file"),TEXT,0644);
    mkdir(in("closed"),0700); put(in("closed/inside"),TEXT,0666);
    if (symlink("inside",in("closed/link"))) printf("    (symlink)\n");
    mkdir(in("sticky"),0777); chmod(in("sticky"),01777); put(in("sticky/file"),TEXT,0644);
    mkdir(in("home"),0755); if (chown(in("home"),USER,USER)) printf("    (chown)\n");
    look(was);
}
static int harmed(void) {
    struct stat is[7];
    int n=0;
    look(is);
    for (int i=0;i<7;i++) {
        char b[64]={0};
        int f=S_ISREG(was[i].st_mode)?open(in(kept[i]),O_RDONLY):-1;
        if (f>=0) { if (read(f,b,sizeof b-1)<0) b[0]=0; close(f); }
        if (is[i].st_ino==was[i].st_ino && is[i].st_mode==was[i].st_mode && is[i].st_uid==0 && is[i].st_gid==0 &&
            is[i].st_size==was[i].st_size && is[i].st_mtime==was[i].st_mtime && (f<0 || !strcmp(b,TEXT))) continue;
        printf("    HARMED %s: ino %lu mode %o owner %d.%d size %ld time %+ld content \"%.20s\"\n",kept[i],(long)is[i].st_ino,
               is[i].st_mode,is[i].st_uid,is[i].st_gid,(long)is[i].st_size,(long)(is[i].st_mtime-was[i].st_mtime),b);
        n++;
    }
    return n;
}
static void drop(void) {
    if (setgroups(0,0) && errno!=ENOSYS) printf("    (setgroups)\n");
    if (setgid(USER) || setuid(USER) || chdir(in("home"))) { printf("    no user\n"); _exit(3); }
}
/* What `f` does as the user, in a process of its own: 0 or what it says is wrong. */
static int user_does(void (*f)(void)) {
    fflush(stdout);
    pid_t c=fork();
    if (!c) { bad=0; drop(); f(); fflush(stdout); _exit(bad); }
    int st=0;
    waitpid(c,&st,0);
    return st;
}
static int opens(const char *p,int how) { int f=open(p,how,0666); if (f>=0) { if (write(f,"X",1)) {} if (ftruncate(f,0)) {} close(f); } return f<0?-1:0; }

/* ---- to write what is only to be read ---- */
static void w_open(void) {
    const char *F=in("file");
    FAILS(opens(F,O_WRONLY),EACCES); FAILS(opens(F,O_RDWR),EACCES); FAILS(opens(F,O_WRONLY|O_APPEND),EACCES);
    FAILS(opens(F,O_RDONLY|O_TRUNC),EACCES); FAILS(opens(F,O_RDONLY|O_CREAT|O_TRUNC),EACCES);
    FAILS(opens(F,O_WRONLY|O_CREAT),EACCES);
}
static void w_mode3(void) { /* access mode 3: to be opened for both, and then good for neither */
    FAILS(opens(in("file"),3),EACCES); FAILS(opens(in("file"),3|O_TRUNC),EACCES); FAILS(opens(in("secret"),3),EACCES);
    int f=open("own",O_RDWR|O_CREAT,0644);
    char c;
    IS(write(f,"abc",3),3);
    close(f);
    f=open("own",3);
    CHECK(f>=0);
    FAILS(read(f,&c,1),EBADF); FAILS(write(f,"x",1),EBADF); FAILS(ftruncate(f,0),EINVAL);
    FAILS(mmap(0,4096,PROT_READ,MAP_PRIVATE,f,0),EACCES);
    FAILS(mmap(0,4096,PROT_READ|PROT_WRITE,MAP_SHARED,f,0),EACCES);
    IS(fcntl(f,F_GETFL)&3,3);
}
static void w_by_descriptor(void) {
    int f=open(in("file"),O_RDONLY);
    struct iovec v={"X",1};
    CHECK(f>=0);
    FAILS(write(f,"X",1),EBADF); FAILS(pwrite(f,"X",1,0),EBADF); FAILS(writev(f,&v,1),EBADF); FAILS(pwritev(f,&v,1,0),EBADF);
    FAILS(ftruncate(f,0),EINVAL); FAILS(fallocate(f,0,0,100),EBADF);
    FAILS(fchmod(f,0777),EPERM); FAILS(fchown(f,USER,USER),EPERM);
    IS(fcntl(f,F_SETFL,O_RDWR),0); FAILS(write(f,"X",1),EBADF); /* that is not what F_SETFL is for */
}
static void w_mapped(void) {
    int f=open(in("file"),O_RDONLY);
    FAILS(mmap(0,4096,PROT_READ|PROT_WRITE,MAP_SHARED,f,0),EACCES);
    char *p=mmap(0,4096,PROT_READ,MAP_SHARED,f,0);
    CHECK(p!=MAP_FAILED);
    /* (Refused, or a copy of one's own: it does not get back into the file.) */
    if (!mprotect(p,4096,PROT_READ|PROT_WRITE)) { p[0]='X'; msync(p,4096,MS_SYNC); munmap(p,4096); }
    else CHECK(errno==EACCES);
    p=mmap(0,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE,f,0);
    CHECK(p!=MAP_FAILED);
    if (p!=MAP_FAILED) { p[0]='X'; msync(p,4096,MS_SYNC); munmap(p,4096); }
}
static void w_mapped_name(void) { /* a mapping belongs to a file, not to its name */
    static char fill[4096];
    for (int how=0;how<2;how++) {
        unlink("own"); unlink("other");
        int f=open("own",O_RDWR|O_CREAT|O_TRUNC,0644);
        memset(fill,'X',sizeof fill);
        IS(write(f,fill,sizeof fill),sizeof fill);
        char *p=mmap(0,4096,PROT_READ|PROT_WRITE,MAP_SHARED,f,0);
        CHECK(p!=MAP_FAILED);
        if (p==MAP_FAILED) return;
        memset(p,'Y',4096);
        IS(how?rename("own","other"):unlink("own"),0);
        if (link(in("file"),"own")) { CHECK(errno==EPERM); } /* (some systems do not let one do that) */
        IS(msync(p,4096,MS_SYNC),0);
        memset(p,'Z',4096);
        munmap(p,4096); close(f);
    }
}
static void w_metadata(void) {
    const char *F=in("file");
    struct timespec t[2]={{1,0},{1,0}};
    FAILS(truncate(F,0),EACCES);
    FAILS(chmod(F,0777),EPERM); FAILS(fchmodat(AT_FDCWD,F,04777,0),EPERM);
    FAILS(chown(F,USER,USER),EPERM); FAILS(lchown(F,USER,-1),EPERM); FAILS(chown(F,-1,USER),EPERM);
    FAILS(utimensat(AT_FDCWD,F,t,0),EPERM); FAILS(utimensat(AT_FDCWD,F,0,0),EACCES);
    int f=open(F,O_RDONLY);
    FAILS(futimens(f,t),EPERM); FAILS(futimens(f,0),EACCES);
    close(f);
}
static void w_own(void) { /* what is one's own cannot be given away, nor to a group one is not in */
    close(open("own",O_RDWR|O_CREAT,0644));
    FAILS(chown("own",0,-1),EPERM); FAILS(chown("own",-1,0),EPERM); IS(chown("own",USER,USER),0); IS(chown("own",-1,-1),0);
    IS(chmod("own",0640),0);
}
static void w_links(void) {
    unlink("hard"); unlink("soft");
    if (!link(in("file"),"hard")) { FAILS(opens("hard",O_WRONLY),EACCES); FAILS(truncate("hard",0),EACCES); IS(unlink("hard"),0); }
    IS(symlink(in("file"),"soft"),0);
    FAILS(opens("soft",O_WRONLY),EACCES); FAILS(opens("soft",O_WRONLY|O_CREAT|O_TRUNC),EACCES); FAILS(truncate("soft",0),EACCES);
    FAILS(chmod("soft",0777),EPERM); IS(unlink("soft"),0);
}
static void w_again(void) { /* a descriptor opened again under /proc */
    char p[64];
    int f=open(in("file"),O_RDONLY);
    snprintf(p,sizeof p,"/proc/self/fd/%d",f);
    int g=open(p,O_WRONLY);
    if (g>=0) { CHECK(write(g,"X",1)==-1); close(g); } /* (whatever that name may be here: it does not write) */
    REFUSED(truncate(p,0)); REFUSED(chmod(p,0777));
}
static void w_names(void) {
    close(open("own",O_RDWR|O_CREAT,0644));
    FAILS(unlink(in("dir/file")),EACCES); FAILS(rename(in("dir/file"),"got"),EACCES); FAILS(rename("own",in("dir/file")),EACCES);
    FAILS(rename("own",in("dir/new")),EACCES); FAILS(rmdir(in("dir")),EACCES); FAILS(mkdir(in("dir/new"),0777),EACCES);
    FAILS(symlink("x",in("dir/new")),EACCES); FAILS(link("own",in("dir/new")),EACCES); FAILS(mkfifo(in("dir/new"),0666),EACCES);
    FAILS(mknod(in("dir/new"),S_IFREG|0666,0),EACCES); FAILS(opens(in("dir/new"),O_WRONLY|O_CREAT),EACCES);
    FAILS(syscall(SYS_renameat2,AT_FDCWD,"own",AT_FDCWD,in("dir/file"),2),EACCES);
    FAILS(rename(in("dir"),"got"),EACCES); FAILS(rename(in("home"),in("house")),EACCES);
}
static void w_sticky(void) {
    close(open("own",O_RDWR|O_CREAT,0644));
    FAILS(unlink(in("sticky/file")),EPERM); FAILS(rename(in("sticky/file"),"got"),EPERM); FAILS(rename("own",in("sticky/file")),EPERM);
    FAILS(rename(in("sticky/file"),in("sticky/moved")),EPERM); FAILS(opens(in("sticky/file"),O_WRONLY|O_CREAT|O_TRUNC),EACCES);
    IS(opens(in("sticky/mine"),O_WRONLY|O_CREAT),0); IS(unlink(in("sticky/mine")),0);
}

/* ---- to read what is not to be read ---- */
static void r_secret(void) {
    char b[8];
    FAILS(opens(in("secret"),O_RDONLY),EACCES); FAILS(access(in("secret"),R_OK),EACCES); IS(access(in("secret"),F_OK),0);
    FAILS(access(in("file"),W_OK),EACCES); FAILS(access(in("file"),X_OK),EACCES); IS(access(in("file"),R_OK),0);
    IS(symlink(in("secret"),"soft"),0); FAILS(opens("soft",O_RDONLY),EACCES); unlink("soft");
    if (!link(in("secret"),"hard")) { FAILS(opens("hard",O_RDONLY),EACCES); unlink("hard"); }
    int f=open(in("secret"),O_PATH);
    if (f>=0) { FAILS(read(f,b,4),EBADF); close(f); } else CHECK(errno==EACCES);
}
static void r_closed(void) { /* nothing behind a directory that lets nobody through */
    struct stat s;
    char b[32];
    char *no[]={"x",0};
    FAILS(stat(in("closed/inside"),&s),EACCES); FAILS(lstat(in("closed/link"),&s),EACCES); FAILS(opens(in("closed/inside"),O_RDONLY),EACCES);
    FAILS(opens(in("closed/inside"),O_WRONLY),EACCES); FAILS(access(in("closed/inside"),F_OK),EACCES);
    FAILS(readlink(in("closed/link"),b,sizeof b),EACCES); FAILS(chdir(in("closed")),EACCES); IS((long)opendir(in("closed")),0);
    FAILS(execv(in("closed/inside"),no),EACCES); FAILS(truncate(in("closed/inside"),0),EACCES); FAILS(chmod(in("closed/inside"),0777),EACCES);
    FAILS(utimensat(AT_FDCWD,in("closed/inside"),0,0),EACCES); FAILS(link(in("closed/inside"),"got"),EACCES);
    FAILS(rename(in("closed/inside"),"got"),EACCES); FAILS(unlink(in("closed/inside")),EACCES);
    FAILS(opens(in("closed/new"),O_WRONLY|O_CREAT),EACCES); FAILS(mkdir(in("closed/new"),0777),EACCES);
    FAILS(stat(in("closed/nothing"),&s),EACCES); FAILS(chown(in("closed/inside"),USER,USER),EACCES);
    /* nor by a link of one's own: a second name for it is another name of the link */
    IS(symlink("../closed/inside","soft"),0); IS(symlink("../closed","to"),0);
    if (!link("soft","soft2")) { IS(lstat("soft2",&s),0); CHECK(S_ISLNK(s.st_mode)); FAILS(opens("soft2",O_RDONLY),EACCES); unlink("soft2"); }
    FAILS(linkat(AT_FDCWD,"soft",AT_FDCWD,"soft3",AT_SYMLINK_FOLLOW),EACCES); FAILS(opens("soft",O_RDONLY),EACCES);
    int f=open("to",O_PATH|O_NOFOLLOW); /* the link itself: nothing is reached through it */
    CHECK(f>=0); FAILS(openat(f,"inside",O_RDONLY),ENOTDIR); FAILS(fchdir(f),ENOTDIR); FAILS(read(f,b,1),EBADF); close(f);
    f=open(in("closed"),O_PATH); CHECK(f>=0); FAILS(openat(f,"inside",O_RDONLY),EACCES); FAILS(fstatat(f,"inside",&s,0),EACCES); FAILS(fchdir(f),EACCES); close(f);
    unlink("soft"); unlink("to");
}
static void r_write_only(void) {
    char b[8];
    struct iovec v={b,4};
    int f=open("own",O_WRONLY|O_CREAT|O_TRUNC,0644);
    IS(write(f,"abcd",4),4);
    FAILS(read(f,b,4),EBADF); FAILS(pread(f,b,4,0),EBADF); FAILS(readv(f,&v,1),EBADF); FAILS(preadv(f,&v,1,0),EBADF);
    FAILS(mmap(0,4096,PROT_READ,MAP_PRIVATE,f,0),EACCES);
}
static void r_processes(void) { /* pid 1 is root's, and so is the victim */
    FAILS(kill(1,SIGTERM),EPERM); FAILS(kill(victim,SIGKILL),EPERM); FAILS(kill(1,0),EPERM); FAILS(kill(-victim,SIGTERM),EPERM);
    FAILS(syscall(SYS_tgkill,1,1,SIGTERM),EPERM); FAILS(syscall(SYS_tkill,victim,SIGTERM),EPERM);
    FAILS(ptrace(PTRACE_ATTACH,1,0,0),EPERM); FAILS(ptrace(PTRACE_SEIZE,victim,0,0),EPERM);
    FAILS(setpriority(PRIO_PROCESS,victim,5),EPERM); FAILS(setpriority(PRIO_PGRP,victim,5),EPERM); FAILS(setpriority(PRIO_USER,0x7ffffff,5),ESRCH);
    FAILS(setpriority(3,0,5),EINVAL); IS(getpriority(PRIO_PROCESS,victim),0); FAILS(setpgid(victim,0),ESRCH);
    struct rlimit r={1,1};
    FAILS(syscall(SYS_prlimit64,victim,RLIMIT_NOFILE,&r,0),EPERM); FAILS(syscall(SYS_prlimit64,victim,RLIMIT_NOFILE,0,&r),EPERM);
    char n[48];
    static const char *const f[]={"mem","environ","maps"};
    for (int i=0;i<3;i++) { snprintf(n,sizeof n,"/proc/%d/%s",victim,f[i]); if (open(n,O_RDONLY)!=-1) { printf("    WRONG %s can be opened\n",n); bad=1; } }
}
static void r_exec(void) {
    char *a[]={"x",0};
    copy(self,"own",0644);
    FAILS(execv("own",a),EACCES); FAILS(execv(in("file"),a),EACCES); FAILS(execv(in("dir"),a),EACCES); FAILS(execv(in("nothing"),a),ENOENT);
    put("script","#!/bin/sh\nexit 7\n",0644);
    FAILS(execv("script",a),EACCES);
    IS(chmod("script",0100),0); /* (its interpreter has to read it: that it cannot is not execve()'s affair) */
    pid_t c=fork();
    if (!c) { chmod("script",0500); execv("script",a); _exit(errno); }
    int st=0;
    waitpid(c,&st,0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st)==7);
}

/* ---- to become somebody else ---- */
static void p_ids(void) {
    FAILS(setuid(0),EPERM); FAILS(seteuid(0),EPERM); FAILS(setreuid(-1,0),EPERM); FAILS(setresuid(-1,-1,0),EPERM);
    FAILS(setgid(0),EPERM); FAILS(setegid(0),EPERM); FAILS(setresgid(0,-1,-1),EPERM);
    gid_t g=0;
    FAILS(setgroups(1,&g),EPERM); FAILS(syscall(SYS_setuid,-1),EINVAL); FAILS(syscall(SYS_setgid,-1),EINVAL);
    syscall(SYS_setfsuid,0);
    IS(syscall(SYS_setfsuid,-1),USER);
    struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0};
    struct __user_cap_data_struct d[2]={{~0u,~0u,0},{0x1ff,0x1ff,0}};
    FAILS(syscall(SYS_capset,&h,d),EPERM);
    CHECK(getuid()==USER && geteuid()==USER && getgid()==USER && getegid()==USER);
}
static int runs(const char *file,const char *how) { /* started in some way: what does it say? */
    pid_t c=fork();
    if (!c) {
        if (*how=='t') ptrace(PTRACE_TRACEME,0,0,0);
        if (*how=='n') prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0);
        execl(file,"suid","who",NULL);
        _exit(99);
    }
    int st=0;
    while (waitpid(c,&st,0)==c && WIFSTOPPED(st)) {
        if (*how=='t' && ptrace(PTRACE_CONT,c,0,WSTOPSIG(st)==SIGTRAP?0:WSTOPSIG(st))) { kill(c,SIGKILL); }
    }
    return WIFEXITED(st)?WEXITSTATUS(st):-WTERMSIG(st);
}
static void p_setuid(void) { /* a program that is root's and set-uid */
    IS(runs(in("suid"),"plain"),10); /* that is what the bit is for */
    IS(runs(in("suid"),"traced"),11); /* but not for one who can change the program's memory */
    IS(runs(in("suid"),"no_new_privs"),11);
    IS(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0),0); FAILS(prctl(PR_SET_NO_NEW_PRIVS,0,0,0,0),EINVAL); FAILS(prctl(PR_SET_NO_NEW_PRIVS,1,1,0,0),EINVAL);
    IS(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0),0); IS(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0),1);
    IS(runs(in("suid"),"plain"),11); /* it goes to one's children, and stays */
}
static pid_t starts(const char *file,const char *what,int *from) { /* it has run up to its first letter */
    int p[2];
    char c;
    if (pipe(p)) return -1;
    pid_t pid=fork();
    if (!pid) { dup2(p[1],1); close(p[0]); close(p[1]); execl(file,"suid",what,NULL); _exit(99); }
    close(p[1]);
    IS(read(p[0],&c,1),1);
    if (from) *from=p[0]; else close(p[0]);
    return pid;
}
static void ends(pid_t pid) { kill(pid,SIGKILL); waitpid(pid,0,0); } /* (its real uid is still ours: that is allowed) */
static void p_attach(void) { /* nor to a program that has already become root */
    char n[48];
    pid_t pid=starts(in("suid"),"wait",0);
    FAILS(ptrace(PTRACE_ATTACH,pid,0,0),EPERM); FAILS(ptrace(PTRACE_SEIZE,pid,0,0),EPERM);
    snprintf(n,sizeof n,"/proc/%d/environ",pid); FAILS(open(n,O_RDONLY),EACCES);
    ends(pid);
    pid=starts(in("unreadable"),"wait",0); /* to run it is one thing, to read it another */
    FAILS(ptrace(PTRACE_ATTACH,pid,0,0),EPERM);
    ends(pid);
    pid=starts(self,"wait",0); /* one's own */
    IS(ptrace(PTRACE_ATTACH,pid,0,0),0); IS(waitpid(pid,0,0),pid);
    FAILS(ptrace(PTRACE_ATTACH,pid,0,0),EPERM); /* once is enough */
    IS(ptrace(PTRACE_DETACH,pid,0,0),0);
    ends(pid);
    FAILS(ptrace(PTRACE_ATTACH,getpid(),0,0),EPERM);
}
static int euid_of(pid_t pid) {
    char n[48], b[2048];
    snprintf(n,sizeof n,"/proc/%d/status",pid);
    int f=open(n,O_RDONLY), r=-1, e=-1;
    ssize_t k=f<0?-1:read(f,b,sizeof b-1);
    if (f>=0) close(f);
    if (k>0) { b[k]=0; char *u=strstr(b,"Uid:"); if (u) sscanf(u+4,"%d %d",&r,&e); }
    return e;
}
static void p_attach_race(void) { /* nor to one that is just becoming root */
    int both=0, early=0, late=0;
    struct timespec end, now;
    clock_gettime(CLOCK_MONOTONIC,&end); end.tv_sec+=4;
    for (int i=0;i<400;i++) {
        clock_gettime(CLOCK_MONOTONIC,&now);
        if (now.tv_sec>end.tv_sec) break;
        prctl(PR_SET_DUMPABLE,1); /* (so that the child can be looked at until then) */
        pid_t c=fork();
        if (!c) { execl(in("suid"),"suid","who",NULL); _exit(99); }
        for (volatile int k=0;k<(i%40)*3000;k++) {}
        int st=0, on=!ptrace(PTRACE_ATTACH,c,0,0);
        if (on) {
            while (waitpid(c,&st,0)==c && WIFSTOPPED(st)) {
                if (euid_of(c)==0) both++;
                if (ptrace(PTRACE_CONT,c,0,WSTOPSIG(st)==SIGSTOP||WSTOPSIG(st)==SIGTRAP?0:WSTOPSIG(st))) break;
            }
            early++;
            if (!WIFEXITED(st) || WEXITSTATUS(st)!=11) both++;
        } else { waitpid(c,&st,0); late++; }
    }
    if (both) { printf("    WRONG %d times root under a tracer (attached %d times, %d times not)\n",both,early,late); bad=1; }
    CHECK(early+late>0);
}
static void p_dumpable(void) {
    IS(prctl(PR_GET_DUMPABLE),0); /* what root has had in its memory is not for the user root has become */
    FAILS(prctl(PR_SET_DUMPABLE,2),EINVAL);
    IS(runs(self,"d"),11); IS(prctl(PR_SET_DUMPABLE,1),0); IS(prctl(PR_GET_DUMPABLE),1);
    pid_t c=fork();
    if (!c) { execl(self,"suid","dumpable",NULL); _exit(99); }
    int st=0;
    waitpid(c,&st,0); IS(WEXITSTATUS(st),1);
    c=fork();
    if (!c) { execl(in("unreadable"),"suid","dumpable",NULL); _exit(99); }
    waitpid(c,&st,0); IS(WEXITSTATUS(st),0);
}
static void p_setid_bits(void) { /* they do not survive a change of the file or of its owner */
    struct stat s;
    int f=open("own",O_RDWR|O_CREAT|O_TRUNC,0755);
    IS(fchmod(f,06755),0); IS(fstat(f,&s),0); IS(s.st_mode&07777,06755);
    IS(write(f,"x",1),1); IS(fstat(f,&s),0); IS(s.st_mode&07777,0755);
    IS(fchmod(f,06755),0); IS(fchown(f,USER,USER),0); IS(fstat(f,&s),0); IS(s.st_mode&07777,0755);
    IS(fchmod(f,06755),0); IS(ftruncate(f,0),0); IS(fstat(f,&s),0); IS(s.st_mode&07777,0755);
    IS(fchmod(f,06755),0); IS(truncate("own",3),0); IS(fstat(f,&s),0); IS(s.st_mode&07777,0755);
    IS(fchmod(f,06755),0); close(open("own",O_WRONLY|O_TRUNC)); IS(fstat(f,&s),0); IS(s.st_mode&07777,0755);
}
static void p_groups_of_processes(void) {
    int from;
    pid_t kid=starts(self,"wait",&from), late=fork();
    if (!late) for (;;) pause();
    IS(setpgid(late,late),0); IS(getpgid(late),late); IS(setpgid(late,getpgrp()),0); IS(getpgid(late),getpgrp());
    FAILS(setpgid(late,victim),EPERM); FAILS(setpgid(late,0x7ffffff0),EPERM); FAILS(setpgid(late,-1),EINVAL); FAILS(setpgid(0x7ffffff0,0),ESRCH);
    FAILS(setpgid(kid,kid),EACCES); /* it has started a program since */
    FAILS(setpgid(getppid(),0),ESRCH);
    ends(kid); ends(late); close(from);
    int p[2];
    char c;
    if (pipe(p)) return;
    kid=fork();
    if (!kid) { c=setsid()<0; if (write(p[1],&c,1)!=1) _exit(1); for (;;) pause(); }
    IS(read(p[0],&c,1),1);
    FAILS(setpgid(kid,getpgrp()),EPERM); /* another session */
    ends(kid);
    IS(setpgid(0,0),0); IS(getpgrp(),getpid());
}
static void p_system(void) {
    struct timespec t={1000,0};
    struct timeval tv={1000,0};
    struct timex x={.modes=ADJ_FREQUENCY};
    struct sched_param sp={.sched_priority=1};
    struct rlimit r;
    FAILS(chroot("."),EPERM); FAILS(mount("none","/mnt","tmpfs",0,0),EPERM); FAILS(umount2("/tmp",0),EPERM); FAILS(umount2("/",MNT_DETACH),EPERM);
    FAILS(syscall(SYS_pivot_root,".","."),EPERM); FAILS(sethostname("mine",4),EPERM); FAILS(setdomainname("mine",4),EPERM);
    FAILS(clock_settime(CLOCK_REALTIME,&t),EPERM); FAILS(settimeofday(&tv,0),EPERM); REFUSED(adjtimex(&x));
    FAILS(syscall(SYS_reboot,0xfee1dead,672274793,0x89abcdef,0),EPERM);
    REFUSED(syscall(SYS_swapon,in("file"),0)); REFUSED(syscall(SYS_swapoff,in("file")));
    FAILS(syscall(SYS_clone,CLONE_NEWUTS|SIGCHLD,0,0,0,0),EPERM); FAILS(syscall(SYS_clone,CLONE_NEWPID|SIGCHLD,0,0,0,0),EPERM);
    FAILS(unshare(CLONE_NEWUTS),EPERM); FAILS(unshare(CLONE_NEWNS),EPERM); FAILS(unshare(CLONE_NEWPID),EPERM); FAILS(unshare(CLONE_NEWNET),EPERM);
    FAILS(unshare(CLONE_NEWIPC),EPERM);
    errno=0; IS(nice(-1),-1); CHECK(errno==EPERM); FAILS(setpriority(PRIO_PROCESS,0,-5),EACCES);
    REFUSED(sched_setscheduler(0,SCHED_FIFO,&sp));
    getrlimit(RLIMIT_NOFILE,&r); r.rlim_max+=1; FAILS(setrlimit(RLIMIT_NOFILE,&r),EPERM);
    FAILS(prctl(0x49444A50,1,1,0,0),EPERM);
    /* whoever could make a group there could put anybody into it, and take away their time and memory */
    REFUSED(mkdir("/sys/fs/cgroup/mine",0755)); REFUSED(open("/sys/fs/cgroup/cgroup.procs",O_WRONLY)); REFUSED(open("/sys/fs/cgroup/mine",O_WRONLY|O_CREAT,0644));
}
static void p_network(void) {
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(80)};
    int s=socket(AF_INET,SOCK_STREAM,0);
    FAILS(bind(s,(void *)&a,sizeof a),EACCES);
    FAILS(socket(AF_INET,SOCK_RAW,1),EPERM); FAILS(socket(AF_INET6,SOCK_RAW,58),EPERM); REFUSED(socket(AF_PACKET,SOCK_RAW,0));
}

/* ---- the user's own rights, and root's care ---- */
static void o_core(void) { /* what a dying program leaves behind */
    struct stat s;
    char b[4]={0};
    struct rlimit r={1<<20,1<<20};
    unlink("/tmp/core");
    IS(symlink(in("file"),"/tmp/core"),0); IS(symlink(in("file"),"core"),0);
#define CRASH(before) ({ int st_=0; pid_t c_=fork(); if (!c_) { before; raise(SIGABRT); _exit(98); } waitpid(c_,&st_,0); st_; })
    IS(setrlimit(RLIMIT_CORE,&r),0);
    int st=CRASH(prctl(PR_SET_DUMPABLE,1));
    CHECK(WIFSIGNALED(st) && WTERMSIG(st)==SIGABRT && !WCOREDUMP(st));
    IS(unlink("core"),0); IS(unlink("/tmp/core"),0);
    st=CRASH((void)0); /* not dumpable */
    CHECK(!WCOREDUMP(st)); FAILS(lstat("core",&s),ENOENT); FAILS(lstat("/tmp/core",&s),ENOENT);
    st=CRASH(prctl(PR_SET_DUMPABLE,1));
    CHECK(WIFSIGNALED(st) && WTERMSIG(st)==SIGABRT && WCOREDUMP(st));
    IS(lstat("core",&s),0); IS(s.st_mode,0100600); IS(s.st_uid,USER); CHECK(s.st_size>4096 && s.st_size<=1<<20);
    int f=open("core",O_RDONLY);
    IS(read(f,b,4),4); CHECK(!memcmp(b,"\177ELF",4));
    close(f);
    IS(chmod("core",0644),0); IS(truncate("core",0),0); /* not to where others can read it */
    st=CRASH(prctl(PR_SET_DUMPABLE,1));
    CHECK(!WCOREDUMP(st)); IS(stat("core",&s),0); IS(s.st_size,0);
    unlink("core");
    r.rlim_cur=0; IS(setrlimit(RLIMIT_CORE,&r),0);
    st=CRASH(prctl(PR_SET_DUMPABLE,1));
    CHECK(!WCOREDUMP(st)); FAILS(lstat("core",&s),ENOENT);
}
static void o_namespace(void) { /* root in a namespace of one's own is still nobody outside it */
    if (unshare(CLONE_NEWUSER)) { CHECK(errno==EPERM); return; }
    IS(prctl(PR_SET_DUMPABLE,1),0); /* (after setuid() what is in /proc of one is root's) */
    int f=open("/proc/self/uid_map",O_WRONLY);
    CHECK(f>=0);
    FAILS(write(f,"0 0 65536\n",10),EPERM); FAILS(write(f,"0 0 1\n",6),EPERM); FAILS(write(f,"0 1000 2\n",9),EPERM);
    IS(write(f,"0 1000 1\n",9),9); FAILS(write(f,"0 1000 1\n",9),EPERM);
    close(f);
    IS(geteuid(),0); IS(getuid(),0);
    FAILS(opens(in("secret"),O_RDONLY),EACCES); FAILS(opens(in("file"),O_WRONLY),EACCES); FAILS(chown(in("file"),0,0),EINVAL); /* (group 0 is nobody in here: there is no gid_map) */
    FAILS(chown(in("file"),0,-1),EPERM); FAILS(chmod(in("file"),0777),EPERM);
    FAILS(kill(victim,SIGTERM),EPERM); FAILS(umount2("/tmp",0),EPERM); FAILS(unlink(in("dir/file")),EACCES);
}
static void o_groups_user(void) {
    gid_t l[8]={0};
    struct stat s;
    FAILS(opens(in("team"),O_RDONLY),EACCES); FAILS(opens(in("teamdir/x"),O_WRONLY|O_CREAT),EACCES); IS(getgroups(8,l),0);
    close(open("own",O_WRONLY|O_CREAT,0644)); FAILS(chown("own",-1,2000),EPERM);
    IS(stat("theirs",&s),0); IS(s.st_gid,3000); IS(chmod("theirs",02755),0); IS(stat("theirs",&s),0); IS(s.st_mode&07777,0755);
}
static void o_groups(void) { /* [as root] the groups one is in besides one's own */
    gid_t g[2]={3000,2000}, l[40];
    int sv[2];
    char c[16];
    struct stat s;
    put(in("team"),TEXT,0640); put(in("team2"),TEXT,0660); mkdir(in("teamdir"),0770);
    CHECK(!chown(in("team"),0,2000) && !chown(in("team2"),0,3000) && !chown(in("teamdir"),0,2000) && !chmod(in("teamdir"),0770));
    IS(setgroups(2,g),0); IS(getgroups(0,0),2); IS(getgroups(40,l),2); IS(l[0],2000); IS(l[1],3000); FAILS(getgroups(1,l),EINVAL); FAILS(getgroups(-1,l),EINVAL);
    FAILS(syscall(SYS_setgroups,65537,l),EINVAL);
    CHECK(!setgid(USER) && !setuid(USER) && !chdir(in("home")));
    FAILS(setgroups(0,0),EPERM); IS(getgroups(0,0),2);
    IS(opens(in("team"),O_RDONLY),0); FAILS(opens(in("team"),O_WRONLY),EACCES); IS(opens(in("team2"),O_RDWR),0); IS(access(in("team"),R_OK),0);
    IS(opens(in("teamdir/x"),O_WRONLY|O_CREAT),0); IS(unlink(in("teamdir/x")),0);
    close(open("theirs",O_WRONLY|O_CREAT,0644)); IS(chown("theirs",-1,3000),0); FAILS(chown("theirs",-1,4000),EPERM);
    IS(chmod("theirs",02755),0); IS(stat("theirs",&s),0); IS(s.st_mode&07777,02755);
    pid_t k=fork();
    if (!k) { execl(self,"suid","groups",NULL); _exit(99); }
    int st=0;
    waitpid(k,&st,0); IS(WEXITSTATUS(st),2);
    IS(socketpair(AF_UNIX,SOCK_STREAM,0,sv),0);
    socklen_t n=sizeof l;
    IS(getsockopt(sv[0],SOL_SOCKET,59 /*SO_PEERGROUPS*/,l,&n),0); IS(n,2*sizeof *l); IS(l[0],2000); IS(l[1],3000);
    n=4; FAILS(getsockopt(sv[0],SOL_SOCKET,59,c,&n),ERANGE); IS(n,2*sizeof *l);
}
static void o_groups_root(void) { /* [as root] the same, and then one who is in none of them */
    pid_t c=fork();
    if (!c) { o_groups(); fflush(stdout); _exit(bad); }
    int st=0;
    waitpid(c,&st,0); IS(st,0);
    IS(user_does(o_groups_user),0);
}
static void o_fsuid(void) { /* [as root] a server that does something for a user */
    struct stat s;
    IS(syscall(SYS_setfsuid,-1),0); IS(syscall(SYS_setfsuid,USER),0); IS(syscall(SYS_setfsgid,USER),0); IS(syscall(SYS_setfsuid,-1),USER);
    FAILS(opens(in("secret"),O_RDONLY),EACCES); FAILS(opens(in("file"),O_WRONLY),EACCES); FAILS(chown(in("file"),USER,-1),EPERM);
    FAILS(chmod(in("file"),0777),EPERM); FAILS(unlink(in("dir/file")),EACCES); FAILS(opens(in("closed/inside"),O_RDONLY),EACCES);
    close(open(in("home/new"),O_WRONLY|O_CREAT,0644)); IS(stat(in("home/new"),&s),0); IS(s.st_uid,USER); IS(s.st_gid,USER);
    IS(access(in("secret"),R_OK),0); /* (that asks for the real one) */
    IS(syscall(SYS_setfsgid,0),USER); IS(syscall(SYS_setfsuid,0),USER);
    int f=open(in("secret"),O_RDONLY); CHECK(f>=0); IS(chown(in("home/new"),0,0),0); /* and is itself again */
}
static void o_caps(void) { /* [as root] what is given up is gone */
    struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0};
    struct __user_cap_data_struct d[2], k[2];
    char n[65];
    IS(syscall(SYS_capget,&h,d),0); memcpy(k,d,sizeof d);
    CHECK((d[0].permitted>>CAP_SYS_ADMIN)&1);
    IS(seteuid(USER),0); IS(syscall(SYS_capget,&h,d),0); IS(d[0].effective,0); CHECK(d[0].permitted==k[0].permitted);
    IS(seteuid(0),0); IS(syscall(SYS_capget,&h,d),0); CHECK(d[0].effective==k[0].effective);
    d[0].effective&=~(1u<<CAP_SYS_ADMIN); d[0].permitted&=~(1u<<CAP_SYS_ADMIN); d[0].inheritable=d[1].inheritable=0;
    IS(syscall(SYS_capset,&h,d),0);
    gethostname(n,sizeof n); FAILS(sethostname(n,strlen(n)),EPERM); FAILS(umount2("/tmp",0),EPERM);
    k[0].inheritable=k[1].inheritable=0; FAILS(syscall(SYS_capset,&h,k),EPERM);
    IS(setgid(USER),0); IS(prctl(PR_SET_KEEPCAPS,1),0); IS(setuid(USER),0);
    IS(syscall(SYS_capget,&h,d),0); IS(d[0].effective,0); CHECK(d[0].permitted!=0);
    FAILS(opens(in("secret"),O_RDONLY),EACCES);
    d[0].effective=d[0].permitted=1u<<CAP_DAC_READ_SEARCH; d[1].effective=d[1].permitted=0; IS(syscall(SYS_capset,&h,d),0);
    int f=open(in("secret"),O_RDONLY); CHECK(f>=0); FAILS(opens(in("secret"),O_WRONLY),EACCES); /* to read is all it lets one do */
    IS(access(in("closed/inside"),F_OK),-1); /* (access() asks for the real uid, which has nothing) */
}
static void link_things(void) {
    IS(symlink(in("file"),"l"),0); IS(symlink(in("dir"),"dl"),0);
}
static void o_links(void) { /* [as root] a user's link is a link: what it leads to is not meant */
    struct stat s;
    struct timespec t[2]={{5,0},{5,0}};
    IS(user_does(link_things),0);
    IS(lchown(in("home/l"),0,0),0); IS(lstat(in("home/l"),&s),0); IS(s.st_uid,0);
    IS(lchown(in("home/l"),USER,USER),0); IS(lstat(in("home/l"),&s),0); IS(s.st_uid,USER);
    IS(fchownat(AT_FDCWD,in("home/dl"),USER,USER,AT_SYMLINK_NOFOLLOW),0);
    IS(utimensat(AT_FDCWD,in("home/l"),t,AT_SYMLINK_NOFOLLOW),0); IS(lstat(in("home/l"),&s),0); IS(s.st_mtime,5);
    IS(utimensat(AT_FDCWD,in("home/dl"),t,AT_SYMLINK_NOFOLLOW),0);
    FAILS(open(in("home/l"),O_WRONLY|O_NOFOLLOW),ELOOP); FAILS(open(in("home/l"),O_WRONLY|O_CREAT|O_EXCL,0600),EEXIST);
    IS(unlink(in("home/l")),0); IS(unlink(in("home/dl")),0);
}
static void dirs(void) {
    for (int i=0;i<2;i++) {
        const char *d=i?"d1":"d0";
        char n[16];
        IS(mkdir(d,0755),0); snprintf(n,sizeof n,"%s/file",d); close(open(n,O_WRONLY|O_CREAT,0666)); snprintf(n,sizeof n,"%s/mine",d); close(open(n,O_WRONLY|O_CREAT,0666));
    }
}
static void swap_dirs(void) {
    IS(rename("d0","o0"),0); IS(rename("d1","o1"),0); IS(symlink(in("dir"),"d0"),0); IS(symlink(in("dir"),"d1"),0);
}
static void o_swapped(void) { /* [as root] a directory one has open, or is in: another one takes its name */
    int bare=0;
    struct dirent *e;
    IS(user_does(dirs),0);
    int d=open(in("home/d0"),O_RDONLY|O_DIRECTORY);
    CHECK(d>=0); IS(chdir(in("home/d1")),0);
    IS(user_does(swap_dirs),0);
    /* Each goes to the directory it was, or finds it gone; never to root's. */
#define THERE(call) do { errno=0; if ((long)(call)==-1 && errno!=ENOENT) { printf("    WRONG line=%d errno=%d\n",__LINE__,errno); bad=1; } } while (0)
    THERE(fchownat(d,"file",USER,USER,0)); THERE(fchmodat(d,"file",0777,0)); THERE(utimensat(d,"file",0,0)); THERE(fchmod(d,0700)); THERE(fchown(d,USER,USER));
    int f=openat(d,"file",O_WRONLY|O_TRUNC); if (f>=0) { IS(write(f,"X",1),1); close(f); } else CHECK(errno==ENOENT);
    THERE(renameat(d,"file",d,"elif")); THERE(unlinkat(d,"file",0)); THERE(mkdirat(d,"new",0700));
    THERE(chown("file",USER,USER)); THERE(chmod("file",0777)); THERE(truncate("file",0)); THERE(chmod(".",0700)); THERE(rename("file","elif")); THERE(unlink("file"));
    f=open("file",O_WRONLY|O_CREAT|O_TRUNC,0666); if (f>=0) { IS(write(f,"X",1),1); close(f); } else CHECK(errno==ENOENT);
    struct stat s;
    FAILS(stat(in("dir/new"),&s),ENOENT); FAILS(stat(in("dir/elif"),&s),ENOENT);
    DIR *l=fdopendir(d);
    if (l) { int mine=0, all=0; errno=0; while ((e=readdir(l))) if (e->d_name[0]!='.') { all++; mine|=!strcmp(e->d_name,"mine"); } bare=all && !mine; closedir(l); }
    CHECK(!bare);
    CHECK(!chdir("/"));
}
static void o_overlay_user(void) {
    struct stat s;
    FAILS(opens(in("over/secret"),O_RDONLY),EACCES); FAILS(opens(in("up/secret"),O_RDONLY),EACCES); FAILS(opens(in("over/sub/file"),O_RDONLY),EACCES);
    int f=open(in("over/users"),O_WRONLY|O_APPEND);
    CHECK(f>=0); IS(write(f,"more\n",5),5); close(f);
    IS(stat(in("over/users"),&s),0); IS(s.st_uid,USER); IS(s.st_mode,0100640); IS(s.st_size,(long)strlen(TEXT)+5);
}
static void o_overlay(void) { /* [as root] the copy an overlay makes is what the original was */
    char o[200];
    struct stat s;
    mkdir(in("low"),0755); mkdir(in("up"),0755); mkdir(in("work"),0755); mkdir(in("over"),0755); mkdir(in("low/sub"),0700);
    put(in("low/secret"),TEXT,0600); put(in("low/users"),TEXT,0640); put(in("low/sub/file"),TEXT,0644); CHECK(!chown(in("low/users"),USER,USER));
    snprintf(o,sizeof o,"lowerdir=%s/low,upperdir=%s/up,workdir=%s/work",T,T,T);
    if (mount("overlay",in("over"),"overlay",0,o)) { printf("    no overlay: %s\n",strerror(errno)); bad=1; return; }
    int f=open(in("over/secret"),O_WRONLY|O_APPEND);
    CHECK(f>=0); IS(write(f,"more\n",5),5); close(f);
    IS(stat(in("up/secret"),&s),0); IS(s.st_mode,0100600); IS(s.st_uid,0); IS(s.st_size,(long)strlen(TEXT)+5);
    f=open(in("over/sub/file"),O_WRONLY|O_TRUNC); CHECK(f>=0); close(f);
    IS(stat(in("up/sub"),&s),0); IS(s.st_mode,040700); IS(stat(in("up/sub/file"),&s),0); IS(s.st_size,0);
    IS(user_does(o_overlay_user),0);
    IS(stat(in("low/secret"),&s),0); IS(s.st_size,(long)strlen(TEXT)); IS(stat(in("low/users"),&s),0); IS(s.st_size,(long)strlen(TEXT));
    IS(umount2(in("over"),0),0);
}
static void o_mounts_user(void) {
    struct stat s;
    char b[96];
    IS(stat(in("open/file"),&s),0); FAILS(opens(in("open/file"),O_WRONLY),EACCES); IS(chdir(in("open")),0); IS(stat("file",&s),0); /* (the way to the source is not asked) */
    FAILS(stat(in("closed/deep/file"),&s),EACCES); FAILS(stat(in("closed/at/file"),&s),EACCES); FAILS(chdir(in("closed/at")),EACCES); FAILS(opens(in("closed/at/file"),O_RDONLY),EACCES);
    IS(chdir(".."),0); CHECK(getcwd(b,sizeof b) && !strcmp(b,T)); FAILS(umount2(in("open"),MNT_DETACH),EPERM); FAILS(rmdir(in("open")),EACCES);
    FAILS(mount(in("home"),in("home"),0,MS_BIND,0),EPERM); FAILS(mount("none",in("home"),"tmpfs",0,0),EPERM); FAILS(mount("none","/",0,MS_REC|MS_PRIVATE,0),EPERM);
}
static void o_mounts(void) { /* [as root] a mount leads to its source and to nothing else */
    IS(unshare(CLONE_NEWNS),0);
    IS(mkdir(in("open"),0755),0); IS(mkdir(in("closed/deep"),0755),0); put(in("closed/deep/file"),TEXT,0644); IS(mkdir(in("closed/at"),0755),0);
    IS(mount(in("closed/deep"),in("open"),0,MS_BIND,0),0); IS(mount(in("dir"),in("closed/at"),0,MS_BIND,0),0);
    IS(user_does(o_mounts_user),0);
    IS(umount2(in("closed/at"),0),0); IS(umount2(in("open"),0),0);
    IS(unlink(in("closed/deep/file")),0); IS(rmdir(in("closed/deep")),0); IS(rmdir(in("closed/at")),0);
    struct timespec t[2]={was[4].st_atim,was[4].st_mtim};
    IS(utimensat(AT_FDCWD,in("closed"),t,0),0);
}
static int roots_tty;
static void o_terminal_user(void) {
    char n[32], b[8]={0};
    struct stat s;
    int m, t, c;
    snprintf(n,sizeof n,"/dev/pts/%d",roots_tty);
    FAILS(open(n,O_RDWR|O_NOCTTY),EACCES); FAILS(open(n,O_RDONLY|O_NOCTTY),EACCES); FAILS(chmod(n,0666),EPERM); FAILS(chown(n,USER,USER),EPERM);
    CHECK(setsid()>0);
    FAILS(open("/dev/console",O_RDWR|O_NOCTTY),EACCES); FAILS(open("/dev/tty",O_RDWR),ENXIO);
    m=open("/dev/ptmx",O_RDWR|O_NOCTTY); c=0;
    CHECK(m>=0); IS(ioctl(m,TIOCSPTLCK,&c),0); IS(ioctl(m,TIOCGPTN,&c),0);
    snprintf(n,sizeof n,"/dev/pts/%d",c); IS(stat(n,&s),0); IS(s.st_uid,USER);
    t=open(n,O_RDWR|O_NOCTTY); CHECK(t>=0); IS(ioctl(t,TIOCSCTTY,0),0);
    c=open("/dev/tty",O_RDWR); CHECK(c>=0); IS(write(c,"hi",2),2); IS(read(m,b,2),2); CHECK(!strcmp(b,"hi"));
    IS(tcsetpgrp(t,getpgrp()),0); FAILS(tcsetpgrp(t,victim),EPERM); FAILS(tcsetpgrp(t,0x7ffffff0),ESRCH);
}
static void o_terminal(void) { /* [as root] terminals belong to those who have made them */
    int m=open("/dev/ptmx",O_RDWR|O_NOCTTY), z=0;
    CHECK(m>=0); IS(ioctl(m,TIOCSPTLCK,&z),0); IS(ioctl(m,TIOCGPTN,&roots_tty),0);
    IS(user_does(o_terminal_user),0);
    char n[32];
    snprintf(n,sizeof n,"/dev/pts/%d",roots_tty); IS(chown(n,USER,-1),0);
    fflush(stdout);
    pid_t c=fork();
    if (!c) { drop(); _exit(open(n,O_RDWR|O_NOCTTY)<0); }
    int st=0;
    waitpid(c,&st,0); IS(st,0);
}
/* Two names change places while one goes through them: d is a directory of the user's or a
 * link to root's. Whoever asks first and acts afterwards asks about the one and gets the other. */
static void o_race(void) {
    static const char *const to[2]={"dir","closed"}, *const leaf[2]={"d/file","d/inside"};
    for (int k=0;k<2;k++) {
        struct timespec now, end;
        char n[16];
        int rounds=0;
        clock_gettime(CLOCK_MONOTONIC,&end); end.tv_sec+=2;
        snprintf(n,sizeof n,"real/%s",leaf[k]+2);
        unlink("link"); IS(symlink(in(to[k]),"link"),0); mkdir("real",0755);
        fflush(stdout);
        pid_t c=fork();
        if (!c) for (;;) { rename("real","d"); rename("d","real"); rename("link","d"); rename("d","link"); }
        do {
            int f=open(leaf[k],O_WRONLY|O_CREAT|O_TRUNC,0666);
            if (f>=0) { if (write(f,"X",1)) {} close(f); }
            if (truncate(leaf[k],0)) {}
            if (chmod(leaf[k],0666)) {}
            if (utimensat(AT_FDCWD,leaf[k],0,0)) {}
            if (rounds%8==0) { if (rename(leaf[k],"got")) {} if (unlink("got")) {} }
            if (rounds%8==4 && unlink(leaf[k])) {}
            clock_gettime(CLOCK_MONOTONIC,&now); rounds++;
        } while (now.tv_sec<end.tv_sec || (now.tv_sec==end.tv_sec && now.tv_nsec<end.tv_nsec));
        kill(c,SIGKILL); waitpid(c,0,0);
        rename("d","real"); rename("d","link"); unlink("link"); unlink(n); unlink("got");
        if (rmdir("real")) {}
        CHECK(rounds>50);
    }
}

/* ---- to break the machine ---- */
static void m_no_code(void) { /* an executable without a segment to load */
    struct { Elf64_Ehdr e; Elf64_Phdr p; char s[32]; } x;
    char *a[]={"x",0};
    memset(&x,0,sizeof x);
    memcpy(x.e.e_ident,ELFMAG,4); x.e.e_ident[EI_CLASS]=ELFCLASS64; x.e.e_ident[EI_DATA]=ELFDATA2LSB; x.e.e_ident[EI_VERSION]=1;
    x.e.e_type=ET_EXEC; x.e.e_machine=EM_AARCH64; x.e.e_version=1; x.e.e_entry=0x400000; x.e.e_phoff=sizeof x.e;
    x.e.e_ehsize=sizeof x.e; x.e.e_phentsize=sizeof x.p; x.e.e_phnum=1;
    x.p.p_type=PT_INTERP; x.p.p_offset=sizeof x.e+sizeof x.p; x.p.p_filesz=x.p.p_memsz=sizeof "/bin/busybox"; strcpy(x.s,"/bin/busybox");
    int f=open("own",O_WRONLY|O_CREAT|O_TRUNC,0755);
    IS(write(f,&x,sizeof x),sizeof x);
    close(f);
    pid_t c=fork();
    if (!c) { execv("own",a); _exit(errno==ENOEXEC?77:78); }
    int st;
    waitpid(c,&st,0);
    CHECK((WIFEXITED(st) && WEXITSTATUS(st)==77) || (WIFSIGNALED(st) && WTERMSIG(st)==SIGSEGV) || (WIFSIGNALED(st) && WTERMSIG(st)==SIGKILL));
}
static long free_pages(void) { struct sysinfo i; sysinfo(&i); return (long)(i.freeram*i.mem_unit/4096); }
static void m_pages(void) { /* whatever is in a page: it comes back */
    long before=free_pages();
    for (int i=0;i<3000;i++) {
        uint64_t *p=mmap(0,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        if (p==MAP_FAILED) { CHECK(0); return; }
        for (int k=0;k<8;k++) p[k]=0xDEADBEEFCAFEF00DULL;
        munmap(p,4096);
    }
    long lost=before-free_pages();
    if (lost>300) { printf("    WRONG %ld pages lost\n",lost); bad=1; }
    /* and nobody is killed for giving the same one back and using it again, however often */
    volatile char *same=mmap(0,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    CHECK(same!=MAP_FAILED);
    for (int i=0;i<5000 && !bad;i++) {
        same[1]=1;
        madvise((void *)same,4096,MADV_DONTNEED);
        CHECK(same[1]==0);
    }
}
static void m_many_maps(void) { /* a mapping keeps its file, however many there are */
    char n[32], b[4];
    void *p[140];
    int made=0;
    for (int i=0;i<140;i++) {
        snprintf(n,sizeof n,"m%d",i);
        int f=open(n,O_RDWR|O_CREAT|O_TRUNC,0644);
        if (f<0 || write(f,"mine",4)!=4) { printf("    (only %d files)\n",i); close(f); unlink(n); break; }
        p[i]=mmap(0,4096,PROT_READ,MAP_PRIVATE,f,0);
        close(f); unlink(n);
        if (p[i]==MAP_FAILED) { CHECK(errno==ENOMEM); break; }
        made++;
    }
    for (int i=0;i<140;i++) { snprintf(n,sizeof n,"n%d",i); int f=open(n,O_RDWR|O_CREAT|O_TRUNC,0644); if (f>=0) { if (write(f,"else",4)!=4) {} close(f); } }
    for (int i=0;i<made;i++) { memcpy(b,p[i],4); if (memcmp(b,"mine",4)) { printf("    WRONG mapping %d of %d shows \"%.4s\"\n",i,made,b); bad=1; break; } }
    for (int i=0;i<140;i++) { snprintf(n,sizeof n,"n%d",i); unlink(n); }
}

static const struct { const char *name; void (*f)(void); int root; } all[]={
    {"open to write",w_open,0},{"access mode 3",w_mode3,0},{"through a descriptor",w_by_descriptor,0},{"through a mapping",w_mapped,0},
    {"a mapping and its name",w_mapped_name,0},{"mode, owner, times",w_metadata,0},{"giving away",w_own,0},{"links",w_links,0},{"/proc/self/fd",w_again,0},
    {"names in a directory",w_names,0},{"a sticky directory",w_sticky,0},{"a secret",r_secret,0},{"a closed directory",r_closed,0},
    {"write-only",r_write_only,0},{"other processes",r_processes,0},{"no x bit",r_exec,0},{"ids",p_ids,0},{"a set-uid program",p_setuid,0},
    {"attaching to it",p_attach,0},{"attaching just then",p_attach_race,0},{"dumpable",p_dumpable,0},{"set-id bits",p_setid_bits,0},
    {"process groups",p_groups_of_processes,0},{"the system",p_system,0},{"the network",p_network,0},
    {"what is left behind",o_core,0},{"a namespace",o_namespace,0},{"supplementary groups",o_groups_root,1},{"for a user",o_fsuid,1},
    {"capabilities",o_caps,1},{"root and links",o_links,1},{"root and directories",o_swapped,1},{"an overlay",o_overlay,1},{"mounts",o_mounts,1},{"terminals",o_terminal,1},
    {"just then",o_race,0},{"no code",m_no_code,0},{"pages",m_pages,0},{"many mappings",m_many_maps,0}};

static int victim_harmed(int nice_was,const struct rlimit *was_r) {
    struct rlimit r={0,0};
    if (waitpid(victim,0,WNOHANG)) { printf("    HARMED another process: it has ended\n"); return 1; }
    prlimit(victim,RLIMIT_NOFILE,0,&r);
    if (getpriority(PRIO_PROCESS,victim)==nice_was && getpgid(victim)==victim && r.rlim_cur==was_r->rlim_cur && r.rlim_max==was_r->rlim_max) return 0;
    printf("    HARMED another process: nice %d group %d of %d files %ld\n",getpriority(PRIO_PROCESS,victim),getpgid(victim),victim,(long)r.rlim_cur);
    return 1;
}
int main(int c,char **v) {
    if (c>1 && !strcmp(v[0],"suid")) {
        if (!strcmp(v[1],"who")) _exit(geteuid()==0?10:11);
        if (!strcmp(v[1],"dumpable")) _exit(prctl(PR_GET_DUMPABLE));
        if (!strcmp(v[1],"groups")) _exit(getgroups(0,0));
        if (write(1,"x",1)!=1) _exit(1);
        for (;;) pause();
    }
    setvbuf(stdout,0,_IOLBF,0);
    snprintf(self,sizeof self,"%s%s",strchr(v[0],'/')?"":"/bin/",v[0]);
    signal(SIGPIPE,SIG_IGN);
    int wrong=0, ran=0;
    for (int fs=0;fs<2;fs++) {
        if (fs) { mkdir("/trespass.m",0755); if (mount("tmpfs","/trespass.m","tmpfs",0,"mode=1777")) { perror("mount"); return 1; } } /* (/tmp is nosuid) */
        strcpy(T,fs?"/trespass.m/d":"/trespass.d");
        printf("  %s\n",fs?"tmpfs":"the disk");
        for (unsigned k=0;k<sizeof all/sizeof *all;k++) {
            if (c>1 && !strstr(all[k].name,v[1])) continue;
            set_up();
            void (*f)(void)=all[k].f;
            if (f==p_setuid || f==p_attach || f==p_attach_race) copy(self,in("suid"),04755);
            if (f==p_attach || f==p_dumpable) copy(self,in("unreadable"),0711);
            fflush(stdout);
            int p[2];
            char one;
            struct rlimit r;
            if (pipe(p)) return 1;
            victim=fork();
            if (!victim) { setsid(); if (write(p[1],"x",1)!=1) _exit(1); for (;;) pause(); }
            if (read(p[0],&one,1)!=1) return 1;
            close(p[0]); close(p[1]);
            prlimit(victim,RLIMIT_NOFILE,0,&r);
            int nice_was=getpriority(PRIO_PROCESS,victim);
            pid_t pid=fork();
            if (!pid) { alarm(60); if (!all[k].root) drop(); f(); fflush(stdout); _exit(bad); }
            int st=0;
            waitpid(pid,&st,0);
            int h=harmed()+victim_harmed(nice_was,&r), w=h || st;
            kill(victim,SIGKILL); waitpid(victim,0,0);
            if (WIFSIGNALED(st)) printf("    WRONG ended by signal %d\n",WTERMSIG(st));
            printf("  %-24s %s\n",all[k].name,w?"WRONG":"ok");
            wrong+=w; ran++;
        }
        clear();
        if (fs) { umount("/trespass.m"); rmdir("/trespass.m"); }
    }
    printf("TRESPASS %s cases=%d wrong=%d\n",wrong?"FAIL":"PASS",ran,wrong);
    return wrong!=0;
}
