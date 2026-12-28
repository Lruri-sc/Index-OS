/* renameat and renameat2. Inspect both names after failure; distinguish the
 * files by their contents and by what held descriptors still refer to. Each
 * case runs in its own directory and process on a disposable test image. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum { EXCL = 1, SWAP = 2, WHITE = 4 };
#define CHECK(c, ...) do { if (!(c)) { printf("    line %d: ",__LINE__); \
    printf(__VA_ARGS__); putchar('\n'); return 1; } } while (0)
#define REJECT(call, code) do { errno=0; long r_=(call); int e_=errno; \
    CHECK(r_==-1 && e_==(code),"%s returned %ld errno=%d, want %d",#call,r_,e_,(code)); } while (0)
static int temp;
static long moveat(int x,const char *a,int y,const char *b,unsigned flags) {
    return syscall(SYS_renameat2,x,a,y,b,flags);
}
static long move(const char *a,const char *b,unsigned flags) {
    return moveat(AT_FDCWD,a,AT_FDCWD,b,flags);
}
static int put(const char *path,char byte) {
    int fd=open(path,O_CREAT|O_EXCL|O_WRONLY,0600);
    if (fd<0) return -1;
    ssize_t w=write(fd,&byte,1);
    return close(fd) || w!=1;
}
static char peek(int fd) {
    char c;
    return pread(fd,&c,1,0)==1?c:'?';
}
static char at(const char *path) {
    struct stat st;
    if (lstat(path,&st)) return errno==ENOENT?'-':'?';
    if (S_ISDIR(st.st_mode)) return 'd';
    if (S_ISLNK(st.st_mode)) return 'l';
    if (S_ISFIFO(st.st_mode)) return 'p';
    int fd=open(path,O_RDONLY);
    if (fd<0) return '?';
    char c=peek(fd);
    close(fd);
    return c;
}
static int exclusive(void) {
    CHECK(!put("a",'A')&&!put("b",'B'),"files");
    int fd=open("b",O_RDONLY);
    errno=0;
    long rc=move("a","b",EXCL);
    int e=errno;
    char a=at("a"),b=at("b"),held=peek(fd);
    printf("    no replace: rc=%ld errno=%d names=%c%c held=%c\n",rc,e,a,b,held);
    CHECK(rc==-1&&e==EEXIST&&a=='A'&&b=='B'&&held=='B',"existing destination");
    REJECT(move("a","a",EXCL),EEXIST);
    CHECK(!link("a","alias"),"link");
    REJECT(move("a","alias",EXCL),EEXIST);
    CHECK(!rename("a","alias")&&at("a")=='A'&&at("alias")=='A',"same inode");
    CHECK(!mkdir("dir",0700),"mkdir");
    REJECT(move("a","dir",EXCL),EEXIST);
    return 0;
}
static int names(void) {
    CHECK(!mkdir("p",0700)&&!mkdir("q",0700)&&!put("p/a",'A'),"setup");
    int p=open("p",O_RDONLY|O_DIRECTORY), q=open("q",O_RDONLY|O_DIRECTORY);
    int f=open("p/a",O_RDONLY);
    CHECK(p>=0&&q>=0&&f>=0,"open dirs");
    CHECK(!moveat(p,"a",q,"b",EXCL)&&at("p/a")=='-'&&at("q/b")=='A'&&peek(f)=='A',"relative move");
    REJECT(moveat(q,"b",-1,"x",EXCL),EBADF);
    REJECT(moveat(q,"b",f,"x",EXCL),ENOTDIR);
    REJECT(move("q/b","",0),ENOENT);
    REJECT(move("q/b/","z",0),ENOTDIR);
    REJECT(move("q/b","z/",0),ENOTDIR);
    REJECT(move("q/b","p/.",0),EBUSY);
    REJECT(move("q/b","p/..",0),EBUSY);
    REJECT(move("q/b","q/b/child",0),ENOTDIR);
    REJECT(move("missing","q/b",0),ENOENT);
    char longname[257]; /* one letter more than a name may have */
    memset(longname,'z',sizeof longname-1);
    longname[sizeof longname-1]=0;
    REJECT(move("q/b",longname,0),ENAMETOOLONG);
    CHECK(at("q/b")=='A'&&at("x")=='-'&&at("z")=='-',"path error changed a name");
    return 0;
}
static int types(void) {
    CHECK(!put("a",'A')&&!mkdir("b",0700),"setup");
    REJECT(rename("a","b"),EISDIR);
    REJECT(move("b","a",0),ENOTDIR);
    CHECK(at("a")=='A'&&at("b")=='d',"type mismatch");
    CHECK(!mkdir("c",0700)&&!put("c/file",'C'),"nonempty");
    REJECT(move("b","c",0),ENOTEMPTY);
    REJECT(move("c","c/sub",0),EINVAL);
    CHECK(at("c/file")=='C'&&at("b")=='d',"lost directory");
    /* More than one thing is wrong: which is said first, as Linux has it. */
    CHECK(!mkdir("d",0700)&&!mkdir("d/e",0700)&&!put("d/f",'D'),"setup order");
    REJECT(move("d/e","d",0),ENOTEMPTY); /* what is moved is in it */
    REJECT(move("d/f","d",0),ENOTEMPTY); /* before "it is a directory" */
    REJECT(move("d/f/","d",0),ENOTDIR);
    REJECT(move("d","d/f",0),EINVAL);    /* before "it is no directory" */
    REJECT(move("d","d/e",EXCL),EEXIST);
    REJECT(move("d","d/new",EXCL),EINVAL);
    CHECK(at("d/e")=='d'&&at("d/f")=='D'&&at("d/new")=='-',"order");
    return 0;
}
static int emptydir(void) {
    CHECK(!mkdir("p",0700)&&!mkdir("q",0700)&&!mkdir("p/a",0700)&&
          !mkdir("q/b",0700)&&!put("p/a/f",'F'),"setup");
    CHECK(!rename("p/a","q/b")&&at("p/a")=='-'&&at("q/b/f")=='F',"over empty dir, errno=%d",errno);
    return 0;
}
static int flags(void) {
    CHECK(!put("a",'A')&&!put("b",'B'),"setup");
    const unsigned bad[]={EXCL|SWAP,SWAP|WHITE,8,WHITE,WHITE|EXCL};
    for (unsigned i=0;i<sizeof bad/sizeof bad[0];++i) {
        REJECT(move("a","b",bad[i]),EINVAL);
        CHECK(at("a")=='A'&&at("b")=='B',"flag %u changed names",bad[i]);
    }
    return 0;
}
static int exchange(void) {
    CHECK(!put("a",'A')&&!put("b",'B'),"setup");
    int a=open("a",O_RDONLY), b=open("b",O_RDONLY);
    REJECT(move("a","absent",SWAP),ENOENT);
    CHECK(at("a")=='A'&&at("absent")=='-',"swap missing");
    if (temp) {
        CHECK(!move("a","b",SWAP)&&at("a")=='B'&&at("b")=='A',"swap");
        CHECK(!mkdir("p",0700)&&!mkdir("p/d",0700)&&!put("p/d/f",'F'),"setup dir");
        CHECK(!move("p/d","a",SWAP)&&at("a/f")=='F'&&at("p/d")=='B',"mixed swap");
        REJECT(move("a","a/f",SWAP),EINVAL);
        REJECT(move("a/f","a",SWAP),EINVAL);
        CHECK(at("a/f")=='F',"exchange with ancestor");
    } else {
        REJECT(move("a","b",SWAP),EINVAL);
        CHECK(at("a")=='A'&&at("b")=='B',"unsupported swap");
    }
    CHECK(peek(a)=='A'&&peek(b)=='B',"held descriptors changed");
    return 0;
}
static int links(void) {
    CHECK(!put("a",'A')&&!symlink("missing","s"),"setup");
    REJECT(move("a","s",EXCL),EEXIST);
    char buf[16]={0};
    CHECK(!move("s","t",EXCL)&&at("t")=='l'&&readlink("t",buf,sizeof buf)==7&&
          !strcmp(buf,"missing")&&at("a")=='A',"symlink itself");
    CHECK(!mkfifo("fifo",0600)&&!move("fifo","pipe",EXCL)&&at("pipe")=='p',"fifo");
    return 0;
}
static int race(void) {
    int go[2];
    CHECK(!put("a",'A')&&!put("b",'B')&&!pipe(go),"setup");
    pid_t kids[2];
    for (int i=0;i<2;i++) {
        kids[i]=fork();
        CHECK(kids[i]>=0,"fork");
        if (!kids[i]) {
            close(go[1]);
            char c;
            if (read(go[0],&c,1)!=1) _exit(3);
            if (!move(i?"b":"a","winner",EXCL)) _exit(0);
            _exit(errno==EEXIST?1:2);
        }
    }
    close(go[0]);
    CHECK(write(go[1],"go",2)==2,"start");
    close(go[1]);
    int rc[2];
    for (int i=0;i<2;i++) {
        int st=-1;
        CHECK(waitpid(kids[i],&st,0)==kids[i]&&WIFEXITED(st),"child");
        rc[i]=WEXITSTATUS(st);
    }
    char a=at("a"),b=at("b"),w=at("winner");
    printf("    race: exits=%d/%d names=%c%c winner=%c\n",rc[0],rc[1],a,b,w);
    CHECK((rc[0]==0&&rc[1]==1&&w=='A'&&a=='-'&&b=='B')||
          (rc[0]==1&&rc[1]==0&&w=='B'&&a=='A'&&b=='-'),"expected one winner and one untouched source");
    return 0;
}
static unsigned event(int fd,const char *name,unsigned mask) {
    union { struct inotify_event e; char bytes[32]; } buf;
    ssize_t n=read(fd,buf.bytes,sizeof buf.bytes);
    if (n<(ssize_t)sizeof buf.e || !buf.e.len || buf.e.len>sizeof buf.bytes-sizeof buf.e ||
        buf.e.mask!=mask || buf.e.len<2 || buf.e.name[0]!=name[0] || buf.e.name[1]!=0) return 0;
    return buf.e.cookie;
}
static int notices(void) {
    CHECK(!put("a",'A')&&!put("b",'B'),"setup");
    int fd=inotify_init1(IN_NONBLOCK);
    CHECK(fd>=0&&inotify_add_watch(fd,".",IN_MOVE)>=0,"watch");
    char b[64];
    CHECK(!rename("a","a"),"same name");
    REJECT(read(fd,b,sizeof b),EAGAIN);
    REJECT(move("a","b",EXCL),EEXIST);
    REJECT(read(fd,b,sizeof b),EAGAIN);
    CHECK(!move("a","c",EXCL),"move");
    unsigned cookie=event(fd,"a",IN_MOVED_FROM);
    CHECK(cookie&&event(fd,"c",IN_MOVED_TO)==cookie,"ordinary pair");
    if (temp) {
        CHECK(!mkdir("d",0700)&&!move("d","b",SWAP),"swap");
        unsigned first=event(fd,"d",IN_MOVED_FROM|IN_ISDIR);
        CHECK(first&&event(fd,"b",IN_MOVED_TO|IN_ISDIR)==first,"dir pair");
        unsigned second=event(fd,"b",IN_MOVED_FROM);
        CHECK(second&&first!=second&&event(fd,"d",IN_MOVED_TO)==second,"file pair");
    }
    REJECT(read(fd,b,sizeof b),EAGAIN);
    return 0;
}
static int cross(void) {
    CHECK(!put("a",'A'),"setup");
    const char *other=temp?"/dev/shm/rnsafe-target":"/tmp/rnsafe-target";
    REJECT(rename("a",other),EXDEV);
    CHECK(at("a")=='A'&&at(other)=='-',"cross mount");
    return 0;
}
int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    static const struct {const char *name; int (*run)(void);} tests[]={
        {"exclusive",exclusive},{"names",names},{"types",types},{"empty dir",emptydir},
        {"flags",flags},{"exchange",exchange},{"links",links},{"race",race},
        {"events",notices},{"cross mount",cross}
    };
    int failures=0,ran=0;
    for (temp=0;temp<2;temp++) for (unsigned i=0;i<sizeof tests/sizeof tests[0];++i) {
        char dir[64];
        snprintf(dir,sizeof dir,"%s/rnsafe-%d-%u",temp?"/tmp":"",(int)getpid(),i);
        pid_t c=fork();
        if (c==0) {
            alarm(90);
            if (mkdir(dir,0700)||chdir(dir)) _exit(2);
            _exit(tests[i].run());
        }
        int st=-1;
        int ok=c>0&&waitpid(c,&st,0)==c&&WIFEXITED(st)&&!WEXITSTATUS(st);
        printf("  %s %s: %s status=%x\n",temp?"tmpfs":"ext2",tests[i].name,ok?"ok":"WRONG",st);
        failures+=!ok;
        ++ran;
    }
    printf("RNSAFE %s cases=%d failures=%d\n",failures?"FAIL":"PASS",ran,failures);
    return failures!=0;
}
