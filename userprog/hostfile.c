/* /host, the directory of the host's that is shared with the machine: pieces of large files, names, owners and times,
 * and what the host does there meanwhile. tools/run_host_share.py puts /host/given there, looks at /host/work afterwards,
 * and answers /host/work/ask. The answers are those of Linux 6.12 with 9P2000.L.
 *   hostfile [part of a name]                           Marker: HOSTFILE PASS */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define KiB 1024L
#define MiB (1L<<20)
#define LARGE (21*MiB+123)
#define G "/host/given"
#define W "/host/work"
#define CHECK(t) do { if (!(t)) { printf("    WRONG line=%d errno=%d\n",__LINE__,errno); bad=1; } } while (0)
#define IS(got,want) do { errno=0; long g_=(long)(got), w_=(long)(want); if (g_!=w_) { \
    printf("    WRONG line=%d got=%ld want=%ld errno=%d\n",__LINE__,g_,w_,errno); bad=1; } } while (0)
#define FAILS(call,e) do { errno=0; long r_=(long)(call); if (r_!=-1 || errno!=(e)) { \
    printf("    WRONG line=%d rc=%ld errno=%d want=%d\n",__LINE__,r_,r_==-1?errno:0,(e)); bad=1; } } while (0)
static int bad;
static uint8_t given(long at) { uint64_t w=(uint64_t)(at/8+1)*0x9E3779B97F4A7C15u; return (uint8_t)(w>>(at%8*8)); }
static int as_given(const uint8_t *p,long at,long n) { for (long i=0;i<n;i++) if (p[i]!=given(at+i)) return 0; return 1; }
static uint64_t x=88172645463325252u;
static uint64_t rnd(void) { x^=x<<13; x^=x>>7; x^=x<<17; return x; }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return (double)t.tv_sec+(double)t.tv_nsec/1e9; }
static uint8_t a[MiB], b[MiB];
static int file(const char *p,int flags) { int f=open(p,flags,0644); if (f<0) { printf("    no %s: %s\n",p,strerror(errno)); bad=1; } return f; }
static struct stat of(const char *p) { struct stat s; memset(&s,0,sizeof s); if (lstat(p,&s)) { printf("    no %s: %s\n",p,strerror(errno)); bad=1; } return s; }
static void put(const char *p,const char *text) { int f=file(p,O_WRONLY|O_CREAT|O_TRUNC); IS(write(f,text,strlen(text)),(long)strlen(text)); close(f); }
static int says(const char *p,const char *text) {
    char t[256]={0}; int f=open(p,O_RDONLY); if (f<0) return 0;
    long n=read(f,t,sizeof t-1); close(f); return n==(long)strlen(text) && !strcmp(t,text);
}

static void pieces(void) { /* of a file larger than anything that is taken from the heap at once */
    int f=file(G "/large",O_RDONLY); struct stat s; IS(fstat(f,&s),0); IS(s.st_size,LARGE); CHECK(S_ISREG(s.st_mode));
    for (int i=0;i<150;i++) {
        long at=(long)(rnd()%LARGE), n=1+(long)(rnd()%(i%3?300:70*KiB)), want=n<LARGE-at?n:LARGE-at;
        long got=pread(f,a,(size_t)n,at);
        if (got!=want || !as_given(a,at,got)) { printf("    WRONG %ld bytes at %ld: %ld\n",n,at,got); bad=1; break; }
    }
    IS(pread(f,a,10,LARGE),0); IS(pread(f,a,10,LARGE-4),4); IS(lseek(f,0,SEEK_END),LARGE); IS(read(f,a,10),0);
    double t=now(); long sum=0;
    IS(lseek(f,0,SEEK_SET),0);
    for (long n;(n=read(f,a,sizeof a))>0;sum+=n) if (!as_given(a,sum,n)) { printf("    WRONG from %ld on\n",sum); bad=1; break; }
    IS(sum,LARGE); printf("    %.1f MiB/s\n",(double)LARGE/MiB/(now()-t));
    struct iovec v[3]={{a,5},{a+100,7},{a+200,9}}; IS(preadv(f,v,3,12345),21);
    CHECK(as_given(a,12345,5) && as_given(a+100,12350,7) && as_given(a+200,12357,9));
    FAILS(write(f,"x",1),EBADF); close(f);
}
static void written(void) { /* here and there, with holes; what is in it is told to the host, who looks at it too */
    enum { SIZE=9*MiB }; static uint8_t mine[SIZE]; long end=0;
    int f=file(W "/new",O_RDWR|O_CREAT|O_EXCL); struct stat s;
    for (int i=0;i<120;i++) {
        long at=(long)(rnd()%SIZE), n=1+(long)(rnd()%(i%4?500:90*KiB)); if (n>SIZE-at) n=SIZE-at;
        for (long k=0;k<n;k++) mine[at+k]=(uint8_t)rnd();
        IS(pwrite(f,mine+at,(size_t)n,at),n); if (at+n>end) end=at+n;
    }
    IS(fstat(f,&s),0); IS(s.st_size,end);
    int g=file(W "/new",O_WRONLY|O_APPEND);
    for (int i=0;i<20;i++) { long n=1+(long)(rnd()%3000); if (n>SIZE-end) n=SIZE-end; memset(mine+end,i+1,(size_t)n); IS(write(g,mine+end,(size_t)n),n); end+=n; }
    IS(pwrite(g,"zz",2,0),2); IS(pread(f,a,1,0),1); IS(a[0],mine[0]); /* (at the end, whatever it says) */
    if (end+2<=SIZE) memcpy(mine+end,"zz",2);
    end+=2; close(g);
    IS(ftruncate(f,end-1000),0); IS(ftruncate(f,end),0); if (end<=SIZE) memset(mine+end-1000,0,1000);
    IS(lseek(f,0,SEEK_SET),0); uint64_t h=14695981039346656037u; long at=0; int same=1;
    for (long n;(n=read(f,a,sizeof a))>0;at+=n) for (long i=0;i<n;i++) { h=(h^a[i])*1099511628211u; if (at+i<SIZE && a[i]!=mine[at+i]) same=0; }
    CHECK(same); IS(at,end); printf("SUM new %ld %016llx\n",at,(unsigned long long)h); fsync(f); close(f);
    f=file(W "/new2",O_WRONLY|O_CREAT); IS(write(f,"0123456789",10),10); close(f);
    f=file(W "/new2",O_WRONLY); IS(write(f,"ab",2),2); close(f); CHECK(says(W "/new2","ab23456789"));
    IS(chmod(W "/new2",0751),0); f=file(W "/new2",O_WRONLY|O_TRUNC); IS(write(f,"xyz",3),3); close(f);
    CHECK(says(W "/new2","xyz")); IS(of(W "/new2").st_mode&07777,0751); /* it is the same file still */
    FAILS(open(W "/new2",O_WRONLY|O_CREAT|O_EXCL,0644),EEXIST); FAILS(open(W "/no",O_RDONLY),ENOENT);
}
static void names(void) {
    IS(mkdir(W "/d",0750),0); FAILS(mkdir(W "/d",0750),EEXIST); FAILS(mkdir(W "/no/d",0750),ENOENT); IS(of(W "/d").st_mode,S_IFDIR|0750);
    put(W "/d/f","f"); FAILS(rmdir(W "/d"),ENOTEMPTY); FAILS(rmdir(W "/d/f"),ENOTDIR); FAILS(unlink(W "/d"),EISDIR);
    IS(rename(W "/d/f",W "/d/g"),0); FAILS(access(W "/d/f",F_OK),ENOENT); CHECK(says(W "/d/g","f"));
    put(W "/over","over"); IS(rename(W "/d/g",W "/over"),0); CHECK(says(W "/over","f")); FAILS(access(W "/d/g",F_OK),ENOENT);
    FAILS(rename(W "/no",W "/over"),ENOENT); FAILS(rename(W "/over",W "/d"),EISDIR); FAILS(rename(W "/d",W "/over"),ENOTDIR);
    FAILS(rename(W "/d",W "/d/in"),EINVAL); FAILS(rename(W "/over","/tmp/over"),EXDEV);
    FAILS(syscall(SYS_renameat2,AT_FDCWD,W "/over",AT_FDCWD,W "/new2",1),EEXIST);
    FAILS(syscall(SYS_renameat2,AT_FDCWD,W "/over",AT_FDCWD,W "/free",1),EINVAL); /* (which the host cannot promise) */
    IS(mkdir(W "/e",0755),0); put(W "/e/in","in"); IS(rename(W "/e",W "/d/e"),0); CHECK(says(W "/d/e/in","in"));
    IS(mkdir(W "/e",0755),0); FAILS(rename(W "/e",W "/d"),ENOTEMPTY); IS(rmdir(W "/e"),0);
    IS(link(W "/over",W "/d/again"),0); IS(of(W "/over").st_nlink,2); CHECK(of(W "/over").st_ino==of(W "/d/again").st_ino);
    FAILS(link(W "/over",W "/d/again"),EEXIST); FAILS(link(W "/d",W "/d2"),EPERM); FAILS(link(W "/over","/tmp/x"),EXDEV);
    put(W "/d/again","both"); CHECK(says(W "/over","both")); IS(unlink(W "/over"),0); CHECK(says(W "/d/again","both")); IS(of(W "/d/again").st_nlink,1);
    char deep[400]=W; for (int i=0;i<20;i++) { sprintf(deep+strlen(deep),"/n%d",i); IS(mkdir(deep,0755),0); }
    strcat(deep,"/leaf"); put(deep,"deep"); CHECK(says(deep,"deep"));
    strcpy(deep,G "/deep"); for (int i=1;i<=20;i++) sprintf(deep+strlen(deep),"/%d",i);
    strcat(deep,"/leaf"); CHECK(says(deep,"twenty levels down\n")); deep[strlen(deep)-4]='x'; FAILS(access(deep,F_OK),ENOENT);
}
static void links(void) {
    char t[300]; IS(symlink("d/again",W "/to"),0); struct stat s=of(W "/to"); CHECK(S_ISLNK(s.st_mode)); IS(s.st_size,7);
    memset(t,'#',sizeof t); IS(readlink(W "/to",t,sizeof t),7); CHECK(!memcmp(t,"d/again#",8)); IS(readlink(W "/to",t,3),3);
    CHECK(says(W "/to","both")); IS(stat(W "/to",&s),0); CHECK(S_ISREG(s.st_mode));
    FAILS(symlink("x",W "/to"),EEXIST); FAILS(readlink(W "/d/again",t,sizeof t),EINVAL); FAILS(open(W "/to",O_RDONLY|O_NOFOLLOW),ELOOP);
    IS(symlink("round",W "/round"),0); FAILS(open(W "/round",O_RDONLY),ELOOP); IS(unlink(W "/round"),0);
    IS(symlink(W "/d",W "/dir"),0); CHECK(says(W "/dir/again","both")); CHECK(says(W "/dir/../to","both"));
    IS(unlink(W "/to"),0); CHECK(says(W "/d/again","both"));
}
static void owners(void) {
    put(W "/mine","m"); struct stat s=of(W "/mine"); IS(s.st_uid,0); IS(s.st_mode,S_IFREG|0644);
    IS(chmod(W "/mine",04711),0); IS(of(W "/mine").st_mode,S_IFREG|04711); IS(chown(W "/mine",1000,1001),0); s=of(W "/mine"); IS(s.st_uid,1000); IS(s.st_gid,1001);
    IS(chown(W "/mine",-1,7),0); s=of(W "/mine"); IS(s.st_uid,1000); IS(s.st_gid,7);
    struct timespec t[2]={{1000000000,123000000},{1234567890,987000000}}; IS(utimensat(AT_FDCWD,W "/mine",t,0),0);
    s=of(W "/mine"); IS(s.st_atim.tv_sec,1000000000); IS(s.st_atim.tv_nsec,123000000); IS(s.st_mtim.tv_sec,1234567890); IS(s.st_mtim.tv_nsec,987000000);
    t[0].tv_nsec=UTIME_OMIT; t[1].tv_nsec=UTIME_NOW; IS(utimensat(AT_FDCWD,W "/mine",t,0),0); s=of(W "/mine");
    IS(s.st_atim.tv_sec,1000000000); CHECK(labs(s.st_mtim.tv_sec-time(0))<100);
    IS(mkdir(W "/open",0777),0); IS(chmod(W "/open",0777),0); fflush(stdout);
    pid_t p=fork(); int st;
    if (p==0) {
        if (setgid(1000) || setuid(1000)) _exit(9);
        umask(027); bad=0;
        int f=open(W "/open/his",O_WRONLY|O_CREAT,0666); CHECK(f>=0); IS(write(f,"his",3),3); close(f); IS(mkdir(W "/open/dir",0777),0); IS(symlink("his",W "/open/link"),0);
        s=of(W "/open/his"); IS(s.st_uid,1000); IS(s.st_gid,1000); IS(s.st_mode,S_IFREG|0640);
        s=of(W "/open/dir"); IS(s.st_uid,1000); IS(s.st_mode,S_IFDIR|0750); s=of(W "/open/link"); IS(s.st_uid,1000);
        FAILS(open(W "/not-his",O_WRONLY|O_CREAT,0666),EACCES); FAILS(chmod(W "/new2",0777),EPERM); IS(chmod(W "/mine",0640),0); IS(of(W "/mine").st_mode,S_IFREG|0640); FAILS(unlink(W "/new2"),EACCES);
        fflush(stdout); _exit(bad);
    }
    IS(waitpid(p,&st,0),p); IS(st,0);
}
static int kinds(const char *dir) { /* what a listing says a thing is, it is; or it says that it does not know */
    DIR *d=opendir(dir); int n=0; if (!d) { printf("    no %s: %s\n",dir,strerror(errno)); bad=1; return 0; }
    for (struct dirent *e;(e=readdir(d));) {
        char p[600]; snprintf(p,sizeof p,"%s/%s",dir,e->d_name); struct stat s=of(p);
        if (e->d_type!=DT_UNKNOWN && DTTOIF(e->d_type)!=(s.st_mode&S_IFMT)) { printf("    WRONG %s: said to be %d, is %o\n",p,e->d_type,s.st_mode); bad=1; }
        if (!strcmp(e->d_name,".") || !strcmp(e->d_name,"..")) continue;
        if (e->d_ino!=s.st_ino) { printf("    WRONG %s: number %lu and %lu\n",p,(unsigned long)e->d_ino,(unsigned long)s.st_ino); bad=1; }
        n+=1+(S_ISDIR(s.st_mode)?kinds(p):0);
    }
    closedir(d); return n;
}
static void listed(void) { IS(kinds(G),1+1+1+21); CHECK(kinds(W)>30); }
static void mapped(void) { /* as it was when it was mapped; and a program, of which only the first pages are needed */
    int f=file(G "/large",O_RDONLY); const uint8_t *m=mmap(0,LARGE,PROT_READ,MAP_PRIVATE,f,0); CHECK(m!=MAP_FAILED); if (m==MAP_FAILED) return;
    CHECK(as_given(m,0,5000) && as_given(m+LARGE-3000,LARGE-3000,3000)); for (int i=m[LARGE-1]!=given(LARGE-1);i<200;i++) { long at=(long)(rnd()%(LARGE-9)); if (!as_given(m+at,at,9)) { bad=1; printf("    WRONG at %ld\n",at); break; } }
    IS(m[LARGE],0); munmap((void*)m,LARGE); close(f);
    fflush(stdout); pid_t p=fork(); int st;
    if (p==0) { execl(G "/program","program","--started",(char*)0); _exit(99); }
    IS(waitpid(p,&st,0),p); IS(st,7<<8);
}
static void together(void) { /* four at once: there is one request for all of them */
    fflush(stdout);
    for (int k=0;k<4;k++) if (fork()==0) {
        char p[100]; sprintf(p,W "/by-%d",k); int f=open(G "/large",O_RDONLY), g=open(p,O_RDWR|O_CREAT,0600); x+=(uint64_t)k*977; bad=0;
        for (int i=0;i<60;i++) {
            long at=(long)(rnd()%(LARGE-9000)), n=1+(long)(rnd()%9000);
            if (pread(f,a,(size_t)n,at)!=n || !as_given(a,at,n)) bad=1;
            memset(a,k+1,(size_t)n); if (pwrite(g,a,(size_t)n,i*9000L)!=n || pread(g,b,(size_t)n,i*9000L)!=n || memcmp(a,b,(size_t)n)) bad=1;
        }
        _exit(bad);
    }
    for (int k=0,st;k<4;k++) { CHECK(wait(&st)>0); IS(st,0); }
}
static void alive(void) { /* the host does something there, too */
    put(W "/ask","what is there?"); double t=now();
    while (access(W "/answer",F_OK)!=0 && now()-t<20) usleep(20000);
    usleep(300000); CHECK(says(W "/answer","?ereht si tahw")); IS(unlink(W "/answer"),0);
}
static const struct { const char *name; void (*run)(void); } cases[]={{"pieces of a large file",pieces},{"written here and there",written},{"names",names},{"links",links},
    {"owners and times",owners},{"kinds in a listing",listed},{"mapped, and run",mapped},{"four at once",together},{"what the host does",alive}};
int main(int argc,char **argv) {
    if (argc>1 && !strcmp(argv[1],"--started")) return 7;
    int all=0,wrong=0; umask(022); setvbuf(stdout,0,_IOLBF,0); alarm(280);
    struct stat s; if (stat(G,&s)) { printf("HOSTFILE FAIL: no %s\n",G); return 1; }
    IS(mkdir(W,0755),0);
    for (unsigned i=0;i<sizeof cases/sizeof *cases;i++) {
        if (argc>1 && !strstr(cases[i].name,argv[1])) continue;
        bad=0; all++; printf("  ... %s\n",cases[i].name); cases[i].run(); printf("  %s %s\n",bad?"--":"ok",cases[i].name); wrong+=bad;
    }
    printf("HOSTFILE %s cases=%d wrong=%d\n",wrong?"FAIL":"PASS",all,wrong); return wrong!=0;
}
