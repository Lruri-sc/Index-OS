/* Multiple names must share the same tmpfs object. Each case runs in its
 * own process and directory, on the disposable guest. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c, ...) do { if (!(c)) { printf("    line %d: ",__LINE__); \
    printf(__VA_ARGS__); putchar('\n'); return 1; } } while (0)
#define REJECT(call, code) do { errno=0; long r_=(call); int e_=errno; \
    CHECK(r_==-1 && e_==(code),"%s returned %ld errno=%d, want %d",#call,r_,e_,(code)); } while (0)
static int makefile(const char *name,const char *s) {
    int fd=open(name,O_CREAT|O_EXCL|O_RDWR,0600);
    if (fd<0) return -1;
    if (write(fd,s,strlen(s))!=(ssize_t)strlen(s)) { close(fd); return -1; }
    return fd;
}
static int contents(int fd,const char *expected) {
    char buf[32];
    ssize_t n=pread(fd,buf,sizeof buf,0);
    return n==(ssize_t)strlen(expected) && !memcmp(buf,expected,n);
}
static int same(const char *path,int fd,unsigned links) {
    struct stat a,b;
    return !lstat(path,&a) && !fstat(fd,&b) && a.st_ino && a.st_ino==b.st_ino &&
        a.st_nlink==links && b.st_nlink==links && a.st_size==b.st_size &&
        a.st_mode==b.st_mode && a.st_uid==b.st_uid && a.st_gid==b.st_gid &&
        a.st_mtime==b.st_mtime;
}
static int missing(const char *path) {
    struct stat st;
    return lstat(path,&st)==-1 && errno==ENOENT;
}
static int bytes(void) {
    int a=makefile("a","abc");
    CHECK(a>=0 && !link("a","b"),"create and link");
    int b=open("b",O_RDWR);
    CHECK(b>=0 && write(a,"def",3)==3 && contents(b,"abcdef"),"append through first fd");
    CHECK(write(b,"X",1)==1 && contents(a,"Xbcdef"),"reverse direction");
    CHECK(lseek(a,0,SEEK_CUR)==6 && lseek(b,0,SEEK_CUR)==1,"independent offsets");
    int c=open("a",O_WRONLY|O_APPEND);
    CHECK(c>=0 && write(c,"?",1)==1 && contents(b,"Xbcdef?"),"append");
    CHECK(same("a",b,2) && same("b",a,2),"identity");
    return 0;
}
static int resize(void) {
    int a=makefile("a","abcdef");
    CHECK(a>=0 && !link("a","b"),"setup");
    int b=open("b",O_RDWR);
    CHECK(b>=0 && !ftruncate(b,2) && contents(a,"ab"),"shrink");
    CHECK(pwrite(a,"Q",1,8192)==1,"grow");
    char block[8193];
    CHECK(pread(b,block,sizeof block,0)==sizeof block && !memcmp(block,"ab",2) &&
          block[8192]=='Q',"read after growth");
    for (unsigned i=2;i<8192;i++) CHECK(!block[i],"gap byte %u",i);
    CHECK(!truncate("b",1) && contents(a,"a"),"truncate by path");
    CHECK(open("a",O_WRONLY|O_TRUNC)>=0 && contents(b,""),"truncate at open");
    return 0;
}
static int metadata(void) {
    int a=makefile("a","abc");
    CHECK(a>=0 && !link("a","b"),"setup");
    int b=open("b",O_RDWR);
    CHECK(b>=0 && !fchmod(b,0641) && !chown("a",1000,1000),"set metadata");
    struct timespec times[2]={{1234567,0},{1234567,0}};
    CHECK(!utimensat(AT_FDCWD,"b",times,0),"mtime");
    struct stat s={0};
    CHECK(!fstat(a,&s) && (s.st_mode&0777)==0641 && s.st_uid==1000 && s.st_gid==1000 &&
          s.st_mtime==1234567 && same("b",a,2) && same("a",b,2),
          "mode=%o uid=%u gid=%u mtime=%ld links=%u",s.st_mode,s.st_uid,s.st_gid,(long)s.st_mtime,(unsigned)s.st_nlink);
    return 0;
}
static int lifetime(void) {
    int a=makefile("a","abc");
    CHECK(a>=0 && !link("a","b"),"setup");
    int b=open("b",O_RDWR);
    CHECK(b>=0 && !unlink("a") && same("b",a,1),"first name removed");
    int c=makefile("a","new");
    CHECK(c>=0 && !unlink("b"),"remove last");
    struct stat x,y;
    CHECK(!fstat(a,&x) && !fstat(b,&y) && !x.st_nlink && !y.st_nlink && x.st_ino==y.st_ino,"orphan");
    CHECK(pwrite(b,"Z",1,0)==1 && contents(a,"Zbc") && contents(c,"new"),"old handles vs reuse");
    CHECK(!close(a) && contents(b,"Zbc") && !close(b) && same("a",c,1),"last close");
    return 0;
}
static int chain(void) {
    int a=makefile("a","start");
    CHECK(a>=0 && !mkdir("left",0700) && !mkdir("right",0700),"setup");
    int l=open("left",O_DIRECTORY|O_RDONLY),r=open("right",O_DIRECTORY|O_RDONLY);
    CHECK(l>=0 && r>=0 && !linkat(AT_FDCWD,"a",l,"b",0) && !linkat(l,"b",r,"c",0),"relative links");
    CHECK(same("left/b",a,3) && same("right/c",a,3),"chain count");
    CHECK(!unlink("left/b") && !rmdir("left") && same("a",a,2),"remove middle");
    CHECK(!rename("right/c","d") && missing("right/c") && same("d",a,2),"rename alias");
    CHECK(!unlink("a") && !link("d","e") && same("e",a,2),"link surviving name");
    return 0;
}
static int moves(void) {
    int a=makefile("a","A"),b=makefile("b","B");
    CHECK(a>=0 && b>=0 && !link("a","x") && !link("b","y"),"setup");
    CHECK(!rename("x","a") && same("x",a,2) && same("a",a,2),"same file");
    REJECT(syscall(SYS_renameat2,AT_FDCWD,"a",AT_FDCWD,"x",1),EEXIST);
    CHECK(!syscall(SYS_renameat2,AT_FDCWD,"x",AT_FDCWD,"y",2),"exchange");
    CHECK(same("x",b,2) && same("y",a,2),"exchange names");
    CHECK(!rename("x","a") && missing("x") && same("a",b,2) && same("y",a,1),"replace first name");
    CHECK(!rename("y","a") && same("a",a,1) && same("b",b,1) &&
          contents(a,"A") && contents(b,"B"),"replace second name");
    return 0;
}
static int locks(void) {
    int a=makefile("a","lock");
    CHECK(a>=0 && !link("a","b"),"setup");
    int b=open("b",O_RDWR);
    CHECK(b>=0 && !flock(a,LOCK_EX|LOCK_NB),"exclusive");
    REJECT(flock(b,LOCK_EX|LOCK_NB),EWOULDBLOCK);
    CHECK(!unlink("a"),"remove first name");
    REJECT(flock(b,LOCK_EX|LOCK_NB),EWOULDBLOCK);
    CHECK(!close(a) && !flock(b,LOCK_EX|LOCK_NB),"release");
    struct flock fl={.l_type=F_WRLCK,.l_whence=SEEK_SET,.l_len=1};
    int c=open("b",O_RDWR);
    CHECK(c>=0 && !fcntl(b,F_OFD_SETLK,&fl),"OFD");
    REJECT(fcntl(c,F_OFD_SETLK,&fl),EAGAIN);
    return 0;
}
static int fifo(void) {
    CHECK(!mkfifo("a",0600) && !link("a","b"),"setup");
    struct stat x,y;
    CHECK(!stat("a",&x) && !stat("b",&y) && S_ISFIFO(y.st_mode) &&
          x.st_ino==y.st_ino && x.st_nlink==2 && y.st_nlink==2,"FIFO metadata");
    int r=open("a",O_RDONLY|O_NONBLOCK);
    CHECK(r>=0 && !unlink("a"),"reader");
    int w=open("b",O_WRONLY|O_NONBLOCK);
    CHECK(w>=0 && !unlink("b") && !mkfifo("b",0600),"other end");
    REJECT(open("b",O_WRONLY|O_NONBLOCK),ENXIO);
    char c;
    CHECK(write(w,"Z",1)==1 && read(r,&c,1)==1 && c=='Z',"old pipe");
    return 0;
}
static int syms(void) {
    CHECK(!symlink("missing","a") && !link("a","b"),"dangling symlink");
    struct stat a,b;
    char buf[32]={0};
    CHECK(!lstat("a",&a) && !lstat("b",&b) && S_ISLNK(b.st_mode) && a.st_ino==b.st_ino &&
          a.st_nlink==2 && b.st_nlink==2 && readlink("b",buf,sizeof buf)==7 && !strcmp(buf,"missing"),"link itself");
    CHECK(!unlink("a") && !lstat("b",&b) && b.st_nlink==1,"surviving symlink");
    CHECK(makefile("missing","OK")>=0 && contents(open("b",O_RDONLY),"OK"),"open through link");
    return 0;
}
static int follow(void) {
    CHECK(!mkdir("dir",0700) && !symlink("file","dir/s"),"setup");
    REJECT(linkat(AT_FDCWD,"dir/s",AT_FDCWD,"x",AT_SYMLINK_FOLLOW),ENOENT);
    int a=makefile("dir/file","ok");
    CHECK(a>=0 && !linkat(AT_FDCWD,"dir/s",AT_FDCWD,"x",AT_SYMLINK_FOLLOW) &&
          same("x",a,2),"follow relative target");
    CHECK(!symlink("loop","loop"),"loop setup");
    REJECT(linkat(AT_FDCWD,"loop",AT_FDCWD,"y",AT_SYMLINK_FOLLOW),ELOOP);
    return 0;
}
static int listing(void) {
    int a=makefile("first","a"),c=makefile("third","C");
    CHECK(a>=0 && c>=0 && !link("first","second") && !mkfifo("pipe",0600) &&
          !link("pipe","alias"),"setup");
    DIR *dir=opendir(".");
    CHECK(dir,"opendir");
    unsigned seen=0;
    struct dirent *e;
    while ((e=readdir(dir))) {
        if (e->d_name[0]=='.') continue;
        const char *names[]={"first","second","third","pipe","alias"};
        unsigned i=0;
        while (i<5 && strcmp(e->d_name,names[i])) i++;
        CHECK(i<5 && !(seen&(1u<<i)),"unexpected name %s",e->d_name);
        seen|=1u<<i;
        struct stat s={0};
        CHECK(!lstat(e->d_name,&s) && e->d_ino==s.st_ino && e->d_type==(i<3?DT_REG:DT_FIFO),
              "%s dir=%lu stat=%lu type=%d",e->d_name,(unsigned long)e->d_ino,(unsigned long)s.st_ino,e->d_type);
    }
    CHECK(seen==31 && !closedir(dir),"entries %x",seen);
    return 0;
}
static int errors(void) {
    int a=makefile("a","A"),b=makefile("b","B");
    CHECK(a>=0 && b>=0 && !mkdir("dir",0700) && !symlink("gone","sym"),"setup");
    REJECT(link("a","b"),EEXIST);
    REJECT(link("a","a"),EEXIST);
    REJECT(link("a","sym"),EEXIST);
    REJECT(link("a","dir"),EEXIST);
    REJECT(link("dir","x"),EPERM);
    REJECT(link("gone","x"),ENOENT);
    REJECT(link("a","gone/x"),ENOENT);
    REJECT(link("a","b/x"),ENOTDIR);
    REJECT(linkat(AT_FDCWD,"a",AT_FDCWD,"z",1),EINVAL);
    REJECT(linkat(-1,"a",AT_FDCWD,"z",0),EBADF);
    REJECT(linkat(AT_FDCWD,"a",b,"z",0),ENOTDIR);
    CHECK(missing("x") && missing("z") && same("a",a,1) && same("b",b,1) &&
          contents(a,"A") && contents(b,"B"),"failure mutated a name");
    return 0;
}
static int cross(void) {
    char shm[80],disk[80];
    snprintf(shm,sizeof shm,"/dev/shm/tmplink-%d",(int)getpid());
    snprintf(disk,sizeof disk,"/tmplink-%d",(int)getpid());
    int a=makefile("a","src");
    CHECK(a>=0 && missing(shm) && missing(disk),"setup");
    REJECT(link("a",shm),EXDEV);
    REJECT(link("a",disk),EXDEV);
    CHECK(missing(shm) && missing(disk) && same("a",a,1),"cross mount mutation");
    int d=makefile(disk,"disk");
    CHECK(d>=0,"disk");
    REJECT(link(disk,"b"),EXDEV);
    CHECK(missing("b") && same(disk,d,1) && !close(d) && !unlink(disk),"reverse");
    return 0;
}
static int permissions(void) {
    int a=makefile("a","A");
    CHECK(a>=0 && !chown("a",1000,1000) && !chmod(".",0755),"setup");
    CHECK(!setgid(1000) && !setuid(1000),"user");
    REJECT(link("a","b"),EACCES);
    CHECK(missing("b") && same("a",a,1),"read-only parent");
    return 0;
}
static int race(void) {
    int a=makefile("a","A"),b=makefile("b","B"),p[2];
    CHECK(a>=0 && b>=0 && !pipe(p),"setup");
    pid_t kid=fork();
    CHECK(kid>=0,"fork");
    if (!kid) {
        char c;
        close(p[1]);
        if (read(p[0],&c,1)!=1) _exit(3);
        _exit(!link("a","x")?0:errno==EEXIST?1:2);
    }
    close(p[0]);
    CHECK(write(p[1],"!",1)==1,"start");
    int parent=!link("b","x")?0:errno==EEXIST?1:2, st;
    CHECK(waitpid(kid,&st,0)==kid && WIFEXITED(st),"wait");
    int child=WEXITSTATUS(st);
    CHECK(child+parent==1 && same("x",child?b:a,2) && same(child?"a":"b",child?a:b,1) &&
          contents(open("x",O_RDONLY),child?"B":"A"),"child=%d parent=%d",child,parent);
    return 0;
}
static int notices(void) {
    CHECK(makefile("a","A")>=0,"setup");
    int fd=inotify_init1(IN_NONBLOCK);
    CHECK(fd>=0 && inotify_add_watch(fd,".",IN_CREATE)>=0,"watch");
    CHECK(!link("a","b"),"link");
    union { struct inotify_event e; char bytes[32]; } buf;
    CHECK(read(fd,buf.bytes,sizeof buf.bytes)>=(ssize_t)sizeof buf.e+2 &&
          buf.e.mask==IN_CREATE && buf.e.len>=2 && buf.e.name[0]=='b' && !buf.e.name[1],"create event");
    REJECT(link("a","b"),EEXIST);
    REJECT(read(fd,buf.bytes,sizeof buf.bytes),EAGAIN);
    return 0;
}
static int mapping(void) {
    char path[80];
    snprintf(path,sizeof path,"/dev/shm/tmplink-%d",(int)getpid());
    CHECK(!mkdir(path,0700) && !chdir(path),"shm");
    int a=makefile("a","abc");
    CHECK(a>=0 && !ftruncate(a,4096),"setup");
    volatile char *p=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED,a,0);
    CHECK(p!=MAP_FAILED && p[0]=='a',"map");
    p[1]='Z';
    CHECK(!link("a","b") && !unlink("a") && !close(a),"publish");
    int b=open("b",O_RDWR);
    CHECK(b>=0,"open alias");
    volatile char *q=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED,b,0);
    CHECK(q!=MAP_FAILED && q[1]=='Z',"shared bytes");
    CHECK(!unlink("b") && !close(b),"remove");
    q[0]='X';
    CHECK(p[0]=='X' && !munmap((void *)p,4096) && !munmap((void *)q,4096),"last mapping");
    return 0;
}
static int reclaim(void) {
    struct statfs start,end,linked,base;
    CHECK(!statfs(".",&start),"usage");
    int a=makefile("a","a");
    CHECK(a>=0 && !ftruncate(a,65536) && !statfs(".",&base),"grow");
    CHECK(!link("a","b") && !statfs(".",&linked) && base.f_blocks-base.f_bfree==linked.f_blocks-linked.f_bfree,
          "second name consumed data blocks");
    CHECK(!unlink("a") && !unlink("b") && !close(a),"remove");
    CHECK(!statfs(".",&end) && end.f_ffree==start.f_ffree && end.f_blocks-end.f_bfree==start.f_blocks-start.f_bfree,"free slots and blocks");
    return 0;
}
static int detach(void) {
    struct statfs start,end;
    CHECK(!mkdir("mount",0700) && !statfs(".",&start),"setup");
    CHECK(!mount("tmpfs","mount","tmpfs",0,NULL) && !mkdir("mount/sub",0700),"mount");
    int a=makefile("mount/sub/a","old");
    CHECK(a>=0 && !link("mount/sub/a","mount/b"),"aliases");
    int b=open("mount/b",O_RDWR);
    CHECK(b>=0 && !umount2("mount",MNT_DETACH) && missing("mount/b"),"detach");
    CHECK(pwrite(b,"X",1,0)==1 && contents(a,"Xld") && !close(a) && !close(b),"surviving handles");
    CHECK(!statfs(".",&end) && end.f_ffree==start.f_ffree && end.f_blocks-end.f_bfree==start.f_blocks-start.f_bfree,"reclaim detached tree");
    return 0;
}
static int disk_control(void) {
    char x[80],y[80];
    snprintf(x,sizeof x,"/tmplink-x-%d",(int)getpid());
    snprintf(y,sizeof y,"/tmplink-y-%d",(int)getpid());
    int a=makefile(x,"abc");
    CHECK(a>=0 && !link(x,y),"disk link");
    int b=open(y,O_RDWR);
    CHECK(b>=0 && pwrite(b,"X",1,1)==1 && contents(a,"aXc") && same(y,a,2),"disk alias");
    CHECK(!unlink(y) && same(x,a,1) && !close(a) && !close(b) && !unlink(x),"disk cleanup");
    return 0;
}
int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    static const struct {const char *name; int (*run)(void);} tests[]={
        {"bytes",bytes},{"resize",resize},{"metadata",metadata},{"lifetime",lifetime},
        {"chain",chain},{"moves",moves},{"locks",locks},{"fifo",fifo},
        {"syms",syms},{"follow",follow},{"listing",listing},{"errors",errors},
        {"cross",cross},{"permissions",permissions},{"race",race},{"notices",notices},
        {"mapping",mapping},{"reclaim",reclaim},{"detach",detach},{"disk",disk_control}
    };
    int failures=0,ran=0;
    for (unsigned i=0;i<sizeof tests/sizeof tests[0];i++) {
        char dir[80];
        snprintf(dir,sizeof dir,"/tmp/tmplink-%d-%u",(int)getpid(),i);
        pid_t c=fork();
        if (c==0) {
            alarm(90);
            if (mkdir(dir,0700)||chdir(dir)) _exit(2);
            _exit(tests[i].run());
        }
        int st=-1;
        int ok=c>0&&waitpid(c,&st,0)==c&&WIFEXITED(st)&&!WEXITSTATUS(st);
        printf("  %s: %s status=%x\n",tests[i].name,ok?"ok":"WRONG",st);
        failures+=!ok;
        ++ran;
    }
    printf("TMPLINK %s cases=%d failures=%d\n",failures?"FAIL":"PASS",ran,failures);
    return failures!=0;
}
