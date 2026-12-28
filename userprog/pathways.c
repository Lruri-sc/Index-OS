/* Where a path leads, and what each call answers when it leads nowhere: links on the way,
 * directories as places to start from, names that are there or not. The answers are those
 * of Linux 6.12 (fs/namei.c, fs/open.c, fs/stat.c).
 *   pathways [part of a name]                            Marker: PATHWAYS PASS */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(t) do { if (!(t)) { printf("    WRONG line=%d errno=%d\n",__LINE__,errno); bad=1; } } while (0)
#define IS(got,want) do { errno=0; long g_=(long)(got), w_=(long)(want); if (g_!=w_) { \
    printf("    WRONG line=%d got=%ld want=%ld errno=%d\n",__LINE__,g_,w_,errno); bad=1; } } while (0)
#define FAILS(call,e) do { errno=0; long r_=(long)(call); if (r_!=-1 || errno!=(e)) { \
    printf("    WRONG line=%d rc=%ld errno=%d want=%d\n",__LINE__,r_,r_==-1?errno:0,(e)); bad=1; } } while (0)
#define SAYS(got,want) do { const char *g_=(got); if (!g_ || strcmp(g_,want)) { \
    printf("    WRONG line=%d \"%s\" instead of \"%s\"\n",__LINE__,g_?g_:"(none)",want); bad=1; } } while (0)
static int bad;
static char T[32], buf[512];
static char name_[8][128];
static const char *in(const char *leaf) { static int k; k=(k+1)%8; snprintf(name_[k],sizeof name_[k],"%s/%s",T,leaf); return name_[k]; }
static int makes(const char *p) { int f=open(p,O_WRONLY|O_CREAT|O_EXCL,0644); if (f<0) return -1; if (write(f,p,strlen(p))<0) {} return close(f); }
static int opens(const char *p,int how) { int f=open(p,how,0644); return f<0?-1:close(f); }
static int opens_at(int d,const char *p,int how) { int f=openat(d,p,how,0644); return f<0?-1:close(f); }
static mode_t mode(const char *p) { struct stat s; return lstat(p,&s)?0:s.st_mode; }
static ino_t ino(const char *p) { struct stat s; return stat(p,&s)?0:s.st_ino; }
static void clear(void) { char c[120]; snprintf(c,sizeof c,"/bin/busybox rm -rf %s",T); if (system(c)) printf("    (rm)\n"); }
/* file, dir/{file,sub/file}, to_file, to_dir, to_nothing, round -> round */
static void set_up(void) {
    clear();
    if (mkdir(T,0755) || chdir(T)) { printf("    no %s: %s\n",T,strerror(errno)); exit(3); }
    IS(makes("file"),0); IS(mkdir("dir",0755),0); IS(mkdir("dir/sub",0755),0); IS(makes("dir/file"),0); IS(makes("dir/sub/file"),0);
    IS(symlink("file","to_file"),0); IS(symlink("dir","to_dir"),0); IS(symlink("nothing","to_nothing"),0); IS(symlink("round","round"),0);
}

static void links_removed(void) { /* a name is taken away, not what it leads to */
    IS(unlink("to_dir"),0); CHECK(S_ISDIR(mode("dir"))); IS(unlink("to_file"),0); CHECK(S_ISREG(mode("file"))); IS(unlink("to_nothing"),0); IS(unlink("round"),0);
    IS(symlink("dir","to_dir"),0); FAILS(rmdir("to_dir"),ENOTDIR); FAILS(unlinkat(AT_FDCWD,"to_dir",AT_REMOVEDIR),ENOTDIR);
    IS(rename("to_dir","moved"),0); CHECK(S_ISLNK(mode("moved"))); CHECK(S_ISDIR(mode("dir")));
    IS(unlink("moved/file"),0); CHECK(!mode("dir/file")); IS(unlink("moved"),0);
    FAILS(unlink("dir"),EISDIR); FAILS(rmdir("file"),ENOTDIR); FAILS(rmdir("dir"),ENOTEMPTY); FAILS(unlink("nothing"),ENOENT); FAILS(rmdir("nothing"),ENOENT);
    FAILS(unlink("file/x"),ENOTDIR); FAILS(unlink("nothing/x"),ENOENT); FAILS(unlink(""),ENOENT); FAILS(unlinkat(AT_FDCWD,"file",0x1000),EINVAL);
}
static void links_followed(void) {
    struct stat s;
    IS(ino("to_file"),ino("file")); IS(ino("to_dir/sub/file"),ino("dir/sub/file")); IS(ino("to_dir/sub/../file"),ino("dir/file"));
    IS(lstat("to_file",&s),0); CHECK(S_ISLNK(s.st_mode)); IS(s.st_size,4);
    FAILS(stat("to_nothing",&s),ENOENT); FAILS(stat("round",&s),ELOOP); IS(lstat("round",&s),0); FAILS(stat("round/x",&s),ELOOP); FAILS(lstat("round/x",&s),ELOOP);
    FAILS(opens("round",O_RDONLY),ELOOP); FAILS(opens("to_file",O_RDONLY|O_NOFOLLOW),ELOOP); IS(opens("to_file",O_RDONLY),0); FAILS(opens("to_nothing",O_RDONLY),ENOENT);
    FAILS(opens("to_nothing",O_WRONLY|O_CREAT|O_EXCL),EEXIST); IS(opens("to_nothing",O_WRONLY|O_CREAT),0); CHECK(S_ISREG(mode("nothing"))); IS(unlink("nothing"),0);
    FAILS(opens("to_dir",O_RDONLY|O_DIRECTORY|O_NOFOLLOW),ENOTDIR); IS(opens("to_dir",O_RDONLY|O_DIRECTORY),0); FAILS(opens("file",O_RDONLY|O_DIRECTORY),ENOTDIR);
    /* 40 links in a row are gone through, one more is not */
    char a[8], b[8];
    IS(symlink("file","l0"),0);
    for (int i=1;i<42;i++) { snprintf(a,8,"l%d",i-1); snprintf(b,8,"l%d",i); IS(symlink(a,b),0); }
    IS(stat("l39",&s),0); FAILS(stat("l40",&s),ELOOP);
    /* absolute, and up from where the link is */
    IS(symlink(in("dir/file"),"dir/sub/absolute"),0); IS(ino("dir/sub/absolute"),ino("dir/file")); IS(symlink("../file","dir/sub/up"),0); IS(ino("dir/sub/up"),ino("dir/file"));
    IS(symlink("../../file","dir/sub/upper"),0); IS(ino("to_dir/sub/upper"),ino("file"));
}
static void dots_and_slashes(void) {
    struct stat s;
    char b[8], real[64];
    IS(mkdir("far",0755),0); IS(mkdir("far/in",0755),0); IS(makes("far/file"),0); IS(symlink("far/in","in"),0);
    /* ".." is above where the link leads to, not above the link */
    IS(ino("in/../file"),ino("far/file")); CHECK(ino("in/../file")!=ino("file")); IS(ino("in/.."),ino("far")); IS(ino("in/../../file"),ino("file"));
    IS(chdir("in/.."),0); snprintf(real,sizeof real,"%s/far",T); SAYS(getcwd(buf,sizeof buf),real); IS(chdir(T),0); IS(makes("in/../new"),0); CHECK(S_ISREG(mode("far/new"))); IS(unlink("in/../new"),0);
    FAILS(stat("file/..",&s),ENOTDIR); FAILS(stat("file/.",&s),ENOTDIR); FAILS(stat("none/..",&s),ENOENT); FAILS(stat("none/.",&s),ENOENT); FAILS(stat("to_nothing/..",&s),ENOENT); FAILS(opens("file/../file",O_RDONLY),ENOTDIR);
    IS(ino("dir/."),ino("dir")); IS(ino("./dir/./sub/../file"),ino("dir/file")); IS(ino("dir//sub///file"),ino("dir/sub/file")); IS(ino("/.."),ino("/")); IS(ino("/../.."),ino("/")); IS(ino("..."),0);
    /* a slash at the end: a directory is meant */
    FAILS(stat("file/",&s),ENOTDIR); FAILS(lstat("file/",&s),ENOTDIR); FAILS(opens("file/",O_RDONLY),ENOTDIR); FAILS(stat("to_file/",&s),ENOTDIR); FAILS(lstat("to_nothing/",&s),ENOENT); FAILS(stat("none/",&s),ENOENT);
    IS(lstat("to_dir/",&s),0); CHECK(S_ISDIR(s.st_mode)); IS(lstat("dir//",&s),0); IS(opens("to_dir/",O_RDONLY|O_NOFOLLOW),0); IS(chdir("to_dir/"),0); IS(chdir(T),0);
    FAILS(truncate("file/",0),ENOTDIR); FAILS(chmod("file/",0600),ENOTDIR); FAILS(access("file/",F_OK),ENOTDIR); FAILS(readlink("to_dir/",b,sizeof b),EINVAL); FAILS(readlink("to_file/",b,sizeof b),ENOTDIR);
    FAILS(opens("new/",O_WRONLY|O_CREAT),EISDIR); FAILS(opens("file/",O_WRONLY|O_CREAT),EISDIR); FAILS(mknod("new/",S_IFREG|0644,0),ENOENT); FAILS(symlink("x","new/"),ENOENT); FAILS(mkfifo("file/",0644),EEXIST);
    FAILS(unlink("file/"),ENOTDIR); FAILS(unlink("dir/"),EISDIR); FAILS(unlink("none/"),ENOENT); FAILS(unlink("to_dir/"),ENOTDIR); FAILS(rmdir("to_dir/"),ENOTDIR); FAILS(mkdir("to_nothing/",0755),EEXIST);
    FAILS(rename("file/","x"),ENOTDIR); FAILS(rename("file","x/"),ENOTDIR); FAILS(rename("to_dir/","x"),ENOTDIR); IS(rename("far/","moved/"),0); IS(rename("moved","far"),0); CHECK(S_ISLNK(mode("to_dir")) && S_ISREG(mode("file")));
    IS(symlink("dir/","slashed"),0); IS(ino("slashed"),ino("dir")); IS(ino("slashed/file"),ino("dir/file")); IS(symlink("file/","wrong"),0); FAILS(stat("wrong",&s),ENOTDIR);
    /* "/", "." and ".." are no names */
    FAILS(rmdir("dir/."),EINVAL); FAILS(rmdir("."),EINVAL); FAILS(rmdir("dir/sub/.."),ENOTEMPTY); FAILS(rmdir("/"),EBUSY); FAILS(unlink("."),EISDIR); FAILS(unlink(".."),EISDIR); FAILS(unlink("/"),EISDIR); FAILS(rmdir("none/."),ENOENT);
    FAILS(mkdir("dir/.",0755),EEXIST); FAILS(mkdir("dir/..",0755),EEXIST); FAILS(mkdir("none/.",0755),ENOENT); FAILS(symlink("x",".."),EEXIST); FAILS(link("file","."),EEXIST); FAILS(opens(".",O_WRONLY|O_CREAT),EISDIR);
    FAILS(rename(".","x"),EBUSY); FAILS(rename("dir/..","x"),EBUSY); FAILS(rename("far","."),EBUSY); FAILS(rename("far","dir/.."),EBUSY); FAILS(rename("/","x"),strncmp(T,"/tmp",4)?EBUSY:EXDEV); CHECK(S_ISDIR(mode("far")));
    /* a name may be long, but not without end */
    memset(buf,'n',300); buf[300]=0; FAILS(stat(buf,&s),ENAMETOOLONG); FAILS(mkdir(buf,0755),ENAMETOOLONG); FAILS(opens(buf,O_WRONLY|O_CREAT),ENAMETOOLONG); FAILS(unlink(buf),ENAMETOOLONG);
}
static void links_read(void) {
    char b[16];
    memset(b,'#',sizeof b);
    IS(readlink("to_file",b,sizeof b),4); CHECK(!memcmp(b,"file#",5)); memset(b,'#',sizeof b); IS(readlink("to_file",b,2),2); CHECK(!memcmp(b,"fi#",3));
    FAILS(readlink("file",b,sizeof b),EINVAL); FAILS(readlink("dir",b,sizeof b),EINVAL); FAILS(readlink("none",b,sizeof b),ENOENT);
    FAILS(syscall(SYS_readlinkat,AT_FDCWD,"to_file",b,0),EINVAL); FAILS(readlink("file/x",b,sizeof b),ENOTDIR);
    FAILS(symlink("x","file"),EEXIST); FAILS(symlink("x","to_nothing"),EEXIST); FAILS(symlink("x","none/x"),ENOENT); FAILS(symlink("x","file/x"),ENOTDIR);
    FAILS(symlink("","x"),ENOENT); FAILS(symlink("x",""),ENOENT); FAILS(symlink("x","dir"),EEXIST);
}
static void hard_links(void) {
    struct stat s;
    IS(link("file","again"),0); IS(ino("again"),ino("file")); IS(stat("file",&s),0); IS(s.st_nlink,2); IS(unlink("again"),0);
    FAILS(link("file","dir"),EEXIST); FAILS(link("file","to_nothing"),EEXIST); FAILS(link("none","x"),ENOENT); FAILS(link("dir","x"),EPERM); FAILS(link("file","none/x"),ENOENT);
    FAILS(link("file","file/x"),ENOTDIR); FAILS(link("file",!strncmp(T,"/tmp",4)?"/other":"/tmp/other"),EXDEV);
    FAILS(link("file/","x"),ENOTDIR); FAILS(link("file","x/"),ENOENT); FAILS(link("","x"),ENOENT); FAILS(link("file",""),ENOENT);
    /* of a link: another name of the link */
    IS(link("to_file","to_again"),0); IS(lstat("to_again",&s),0); CHECK(S_ISLNK(s.st_mode)); IS(s.st_nlink,2); IS(unlink("to_again"),0);
    IS(link("to_nothing","to_again"),0); CHECK(S_ISLNK(mode("to_again"))); IS(unlink("to_again"),0);
    IS(linkat(AT_FDCWD,"to_file",AT_FDCWD,"x",AT_SYMLINK_FOLLOW),0); IS(ino("x"),ino("file")); CHECK(S_ISREG(mode("x"))); FAILS(linkat(AT_FDCWD,"file",AT_FDCWD,"y",0x10000),EINVAL);
}
static void directories(void) {
    struct stat s;
    FAILS(mkdir("none/x",0755),ENOENT); FAILS(mkdir("file/x",0755),ENOTDIR); FAILS(mkdir("dir",0755),EEXIST); FAILS(mkdir("file",0755),EEXIST); FAILS(mkdir("to_nothing",0755),EEXIST);
    FAILS(mkdir("to_dir",0755),EEXIST); FAILS(mkdir("",0755),ENOENT); FAILS(mkdir("/",0755),EEXIST); FAILS(mkdir(".",0755),EEXIST);
    IS(mkdir("to_dir/new",0750),0); IS(stat("dir/new",&s),0); IS(s.st_mode,040750); IS(s.st_nlink,2); IS(stat("dir",&s),0); IS(s.st_nlink,4);
    IS(rmdir("dir/new"),0); IS(stat("dir",&s),0); IS(s.st_nlink,3);
    IS(mkdir("slash/",0755),0); IS(rmdir("slash/"),0);
    umask(027); IS(mkdir("masked",0777),0); IS(mode("masked"),040750); umask(022);
}
static void where_one_is(void) { /* the working directory is a directory, not the way one came */
    char real[64];
    snprintf(real,sizeof real,"%s/dir/sub",T);
    IS(chdir("to_dir/sub"),0); SAYS(getcwd(buf,sizeof buf),real); IS(ino("."),ino(in("dir/sub"))); IS(ino(".."),ino(in("dir")));
    IS(chdir(".."),0); IS(chdir(".."),0); SAYS(getcwd(buf,sizeof buf),T);
    IS(chdir("to_dir"),0); snprintf(real,sizeof real,"%s/dir",T); SAYS(getcwd(buf,sizeof buf),real); IS(chdir(T),0);
    FAILS(chdir("file"),ENOTDIR); FAILS(chdir("none"),ENOENT); FAILS(chdir("to_nothing"),ENOENT); FAILS(chdir("round"),ELOOP); FAILS(chdir(""),ENOENT); FAILS(chdir("file/x"),ENOTDIR);
    int d=open("to_dir/sub",O_RDONLY|O_DIRECTORY), f=open("file",O_RDONLY), p=open("dir",O_PATH|O_DIRECTORY);
    CHECK(d>=0 && f>=0 && p>=0);
    IS(fchdir(d),0); snprintf(real,sizeof real,"%s/dir/sub",T); SAYS(getcwd(buf,sizeof buf),real); FAILS(fchdir(f),ENOTDIR); FAILS(fchdir(-1),EBADF); FAILS(fchdir(99),EBADF);
    IS(fchdir(p),0); snprintf(real,sizeof real,"%s/dir",T); SAYS(getcwd(buf,sizeof buf),real); IS(chdir(T),0);
    FAILS(syscall(SYS_getcwd,buf,3),ERANGE);
    /* one that is taken away */
    IS(mkdir("gone",0755),0); IS(chdir("gone"),0); IS(rmdir(in("gone")),0);
    FAILS(opens("x",O_WRONLY|O_CREAT),ENOENT); FAILS(mkdir("x",0755),ENOENT); FAILS(syscall(SYS_getcwd,buf,sizeof buf),ENOENT);
    IS(chdir(T),0); close(d); close(f); close(p);
}
static void starting_points(void) { /* the calls that end in "at" */
    int d=open("dir",O_RDONLY|O_DIRECTORY), f=open("file",O_RDONLY);
    struct stat s;
    struct timespec t[2]={{7,0},{7,0}};
    CHECK(d>=0 && f>=0);
    IS(opens_at(d,"file",O_RDONLY),0); IS(opens_at(d,"sub/file",O_RDONLY),0); IS(opens_at(d,"../file",O_RDONLY),0); IS(opens_at(-1,in("file"),O_RDONLY),0); IS(opens_at(f,in("file"),O_RDONLY),0);
    IS(mkdirat(d,"m",0755),0); IS(symlinkat("file",d,"s"),0); IS(linkat(d,"file",d,"l",0),0); IS(renameat(d,"l",d,"r"),0); IS(readlinkat(d,"s",buf,sizeof buf),4);
    IS(fstatat(d,"r",&s,0),0); IS(s.st_ino,ino("dir/file")); IS(fchmodat(d,"r",0600,0),0); IS(fchownat(d,"r",0,0,0),0); IS(utimensat(d,"r",t,0),0); IS(faccessat(d,"r",R_OK,0),0);
    IS(fstatat(d,"r",&s,0),0); IS(s.st_mode,0100600); IS(s.st_mtime,7); IS(unlinkat(d,"r",0),0); IS(unlinkat(d,"s",0),0); IS(unlinkat(d,"m",AT_REMOVEDIR),0);
    static const int none[2]={-1,77};
    for (int k=0;k<3;k++) {
        int b=k<2?none[k]:f, e=k<2?EBADF:ENOTDIR;
        FAILS(opens_at(b,"file",O_RDONLY),e); FAILS(opens_at(b,"x",O_WRONLY|O_CREAT),e); FAILS(mkdirat(b,"x",0755),e); FAILS(symlinkat("y",b,"x"),e); FAILS(linkat(b,"file",AT_FDCWD,"x",0),e);
        FAILS(linkat(AT_FDCWD,"file",b,"x",0),e); FAILS(renameat(b,"file",AT_FDCWD,"x"),e); FAILS(renameat(AT_FDCWD,"file",b,"x"),e); FAILS(readlinkat(b,"to_file",buf,sizeof buf),e);
        FAILS(fstatat(b,"file",&s,0),e); FAILS(fchmodat(b,"file",0600,0),e); FAILS(fchownat(b,"file",0,0,0),e); FAILS(utimensat(b,"file",t,0),e); FAILS(faccessat(b,"file",R_OK,0),e);
        FAILS(unlinkat(b,"file",0),e); FAILS(mknodat(b,"x",S_IFREG|0644,0),e);
    }
    CHECK(S_ISREG(mode("file")));
    IS(fstatat(d,"",&s,AT_EMPTY_PATH),0); IS(s.st_ino,ino("dir")); IS(fstatat(f,"",&s,AT_EMPTY_PATH),0); IS(s.st_ino,ino("file")); FAILS(fstatat(d,"",&s,0),ENOENT);
    FAILS(opens_at(d,"",O_RDONLY),ENOENT);
    close(d); close(f);
}
static void directory_opened(void) { /* a descriptor of a directory knows it as well as its name does */
    struct stat a, b;
    char c;
    IS(chmod("dir",0751),0); IS(chown("dir",12,34),0);
    int d=open("dir",O_RDONLY);
    CHECK(d>=0); IS(fstat(d,&a),0); IS(stat("dir",&b),0);
    IS(a.st_ino,b.st_ino); IS(a.st_mode,040751); IS(a.st_uid,12); IS(a.st_gid,34); IS(a.st_nlink,b.st_nlink); IS(a.st_mtime,b.st_mtime); IS(a.st_dev,b.st_dev);
    IS(fchmod(d,0700),0); IS(mode("dir"),040700); IS(fchown(d,0,0),0); IS(stat("dir",&b),0); IS(b.st_uid,0);
    FAILS(read(d,&c,1),EISDIR); FAILS(write(d,"x",1),EBADF); FAILS(ftruncate(d,0),EINVAL);
    close(d);
    FAILS(opens("dir",O_WRONLY),EISDIR); FAILS(opens("dir",O_RDWR),EISDIR); FAILS(opens("dir",O_RDONLY|O_CREAT),EISDIR); FAILS(opens("dir",O_RDONLY|O_TRUNC),EISDIR);
    FAILS(opens("dir",O_RDONLY|O_CREAT|O_EXCL),EEXIST);
    IS(mkdir("gone",0755),0); d=open("gone",O_RDONLY); IS(rmdir("gone"),0);
    IS(fstat(d,&a),0); CHECK(S_ISDIR(a.st_mode)); IS(a.st_nlink,0); FAILS(syscall(SYS_getdents64,d,buf,sizeof buf),ENOENT); close(d);
}
static void without_a_path(void) { /* AT_EMPTY_PATH: the descriptor itself */
    struct stat s;
    struct timespec t[2]={{7,0},{7,0}};
    int f=open("file",O_RDWR), p=open("file",O_PATH), d=open("dir",O_RDONLY|O_DIRECTORY);
    CHECK(f>=0 && p>=0 && d>=0);
    IS(fstatat(AT_FDCWD,"",&s,AT_EMPTY_PATH),0); IS(s.st_ino,ino(T)); IS(fstatat(p,"",&s,AT_EMPTY_PATH),0); IS(s.st_ino,ino("file")); FAILS(fstatat(f,"",&s,0x200),EINVAL);
    IS(fstatat(f,"dir",&s,AT_EMPTY_PATH)==-1?errno:0,ENOTDIR); IS(fstatat(d,"file",&s,AT_EMPTY_PATH),0); IS(s.st_ino,ino("dir/file"));
    IS(fchownat(f,"",5,6,AT_EMPTY_PATH),0); IS(stat("file",&s),0); IS(s.st_uid,5); IS(fchownat(p,"",7,8,AT_EMPTY_PATH),0); IS(stat("file",&s),0); IS(s.st_uid,7); IS(s.st_gid,8);
    IS(fchownat(d,"",9,9,AT_EMPTY_PATH),0); IS(stat("dir",&s),0); IS(s.st_uid,9); FAILS(fchownat(f,"",5,6,0),ENOENT);
    IS(syscall(452,p,"",0600,AT_EMPTY_PATH),0); IS(mode("file"),0100600); FAILS(syscall(452,AT_FDCWD,"to_file",0600,AT_SYMLINK_NOFOLLOW),EOPNOTSUPP);
    IS(syscall(452,AT_FDCWD,"file",0640,AT_SYMLINK_NOFOLLOW),0); IS(mode("file"),0100640);
    IS(utimensat(f,"",t,AT_EMPTY_PATH),0); IS(stat("file",&s),0); IS(s.st_mtime,7); FAILS(utimensat(f,"",t,0),ENOENT);
    IS(syscall(439,f,"",R_OK,AT_EMPTY_PATH),0); FAILS(syscall(439,f,"",R_OK,0),ENOENT); FAILS(syscall(439,f,"",X_OK,AT_EMPTY_PATH),EACCES);
    close(f); close(p); close(d);
    /* a link itself: Debian's tar looks at every link it unpacks so */
    f=open("to_dir",O_PATH|O_NOFOLLOW); CHECK(f>=0); IS(fstat(f,&s),0); CHECK(S_ISLNK(s.st_mode)); IS(s.st_size,3);
    memset(buf,0,sizeof buf); IS(readlinkat(f,"",buf,sizeof buf),3); SAYS(buf,"dir"); FAILS(readlinkat(d,"",buf,sizeof buf),EBADF);
    FAILS(read(f,buf,1),EBADF); FAILS(openat(f,"file",O_RDONLY),ENOTDIR); FAILS(fchdir(f),ENOTDIR); FAILS(syscall(SYS_fchown,f,1,1),EBADF); /* (musl's fchown() goes on by /proc/self/fd) */
    IS(fchownat(f,"",3,4,AT_EMPTY_PATH),0); IS(lstat("to_dir",&s),0); IS(s.st_uid,3); IS(s.st_gid,4); IS(stat("dir",&s),0); IS(s.st_uid,9);
    IS(syscall(452,f,"",0600,AT_EMPTY_PATH)==-1?errno:0,EOPNOTSUPP); IS(mode("to_dir"),0120777); IS(mode("dir")&S_IFMT,S_IFDIR);
    IS(rename("to_dir","moved"),0); IS(symlink("file","to_dir"),0); IS(readlinkat(f,"",buf,sizeof buf),3); /* the one that was opened */
    IS(unlink("moved"),0); IS(fstat(f,&s),0); IS(s.st_nlink,0); CHECK(S_ISLNK(s.st_mode)); memset(buf,0,sizeof buf); IS(readlinkat(f,"",buf,sizeof buf),3); SAYS(buf,"dir");
    close(f); unlink("to_dir"); IS(symlink("dir","to_dir"),0);
    f=open("to_nothing",O_PATH|O_NOFOLLOW); CHECK(f>=0); close(f); FAILS(open("to_dir",O_PATH|O_NOFOLLOW|O_DIRECTORY),ENOTDIR); FAILS(opens("to_nothing",O_PATH),ENOENT);
    f=open("file",O_PATH|O_NOFOLLOW); CHECK(f>=0); FAILS(readlinkat(f,"",buf,sizeof buf),ENOENT); close(f);
}
static void without_a_name(void) { /* O_TMPFILE */
    FAILS(opens("file",O_TMPFILE|O_RDWR),ENOTDIR); FAILS(opens("none",O_TMPFILE|O_RDWR),ENOENT); FAILS(opens("dir",O_TMPFILE|O_RDONLY),EINVAL);
    FAILS(opens("dir",(O_TMPFILE&~O_DIRECTORY)|O_RDWR),EINVAL);
    int f=open("dir",O_TMPFILE|O_RDWR,0600);
    CHECK(f>=0); IS(write(f,"abc",3),3); IS(pread(f,buf,3,0),3); close(f);
}
static void of_no_use(void) { /* calls on what is not there, or of the wrong kind */
    struct statfs v;
    struct timespec t[2]={{7,0},{7,0}}, omit[2]={{0,UTIME_OMIT},{0,UTIME_OMIT}};
    FAILS(truncate("dir",0),EISDIR); FAILS(truncate("none",0),ENOENT); FAILS(truncate("file",-1),EINVAL); FAILS(truncate("file/x",0),ENOTDIR); IS(truncate("to_file",1),0);
    FAILS(statfs("none",&v),ENOENT); FAILS(statfs("file/x",&v),ENOTDIR); IS(statfs("to_file",&v),0);
    FAILS(chmod("none",0644),ENOENT); FAILS(chmod("to_nothing",0644),ENOENT); FAILS(chown("none",0,0),ENOENT); FAILS(lchown("none",0,0),ENOENT);
    IS(lchown("to_nothing",5,6),0); FAILS(utimensat(AT_FDCWD,"none",t,0),ENOENT); IS(utimensat(AT_FDCWD,"none",omit,0),0); /* (nothing to do: nobody looks) */
    IS(utimensat(AT_FDCWD,"to_nothing",t,AT_SYMLINK_NOFOLLOW),0); struct stat s; IS(lstat("to_nothing",&s),0); IS(s.st_mtime,7); IS(s.st_uid,5); IS(s.st_gid,6);
    FAILS(access("none",F_OK),ENOENT); FAILS(access("file",8),EINVAL); FAILS(access("round",F_OK),ELOOP); IS(faccessat(AT_FDCWD,"to_nothing",F_OK,AT_SYMLINK_NOFOLLOW),0);
    IS(access("dir",R_OK|W_OK|X_OK),0); FAILS(access("file",X_OK),EACCES); /* root too: there is no x bit at all */
    FAILS(mknod("file",S_IFREG|0644,0),EEXIST); IS(mknod("made",S_IFREG|0640,0),0); IS(mode("made"),0100640); FAILS(mkfifo("dir",0644),EEXIST); FAILS(mkfifo("none/x",0644),ENOENT);
    FAILS(opens("none/x",O_WRONLY|O_CREAT),ENOENT); FAILS(opens("file/x",O_WRONLY|O_CREAT),ENOTDIR); FAILS(opens("file",O_WRONLY|O_CREAT|O_EXCL),EEXIST); FAILS(opens("",O_RDONLY),ENOENT);
}
static void below_a_mount(void) {
    char real[64];
    IS(mkdir("at",0755),0); IS(mkdir("other",0755),0); IS(makes("other/kept"),0);
    if (mount(in("dir"),in("at"),"",MS_BIND,0)) { printf("    no bind mount: %s\n",strerror(errno)); bad=1; return; }
    IS(ino("at/file"),ino("dir/file")); IS(chdir("at/sub"),0); CHECK(ino("file")!=0); IS(ino("file"),ino(in("dir/sub/file"))); IS(mkdir("new",0755),0); CHECK(S_ISDIR(mode(in("dir/sub/new"))));
    snprintf(real,sizeof real,"%s/at/sub",T); if (getcwd(buf,sizeof buf) && strcmp(buf,real)) { snprintf(real,sizeof real,"%s/dir/sub",T); SAYS(buf,real); } /* (its name through the mount, or the one it has) */
    IS(chdir("new"),0); IS(chdir(T),0); IS(rmdir("at/sub/new"),0); IS(umount2(in("at"),0),0); FAILS(opens("at/file",O_RDONLY),ENOENT);
    FAILS(umount2(in("at"),0),EINVAL); FAILS(mount(in("none"),in("at"),"",MS_BIND,0),ENOENT); FAILS(mount(in("dir"),in("none"),"",MS_BIND,0),ENOENT);
}
static int own_mounts(void) { /* what is mounted from here on nobody else sees */
    if (!unshare(CLONE_NEWNS) && !mount("none","/",0,MS_REC|MS_PRIVATE,0)) return 1;
    printf("    no namespace of mounts: %s\n",strerror(errno)); bad=1;
    return 0;
}
static int listed(const char *place) { /* how often in /proc/mounts? */
    char line[1024], at[200];
    int n=0;
    FILE *f=fopen("/proc/mounts","r");
    snprintf(at,sizeof at," %s ",place);
    while (f && fgets(line,sizeof line,f)) n+=strstr(line,at)!=0;
    if (f) fclose(f);
    return n;
}
static void mount_points(void) { /* where something is mounted, nothing is taken away; and a mount is a border */
    struct stat s;
    if (!own_mounts()) return;
    IS(mkdir("at",0755),0); IS(mkdir("ram",0755),0); IS(mkdir("spare",0755),0);
    IS(mount(in("dir"),in("at"),0,MS_BIND,0),0); IS(mount("none",in("ram"),"tmpfs",0,"mode=750,uid=3,gid=4,size=64k"),0);
    IS(stat("ram",&s),0); IS(s.st_mode,040750); IS(s.st_uid,3); IS(s.st_gid,4); CHECK(s.st_ino!=ino(T) || s.st_dev); IS(makes("ram/file"),0);
    IS(listed(in("at")),1); IS(listed(in("ram")),1);
    FAILS(rmdir("at"),EBUSY); FAILS(rmdir("ram"),EBUSY); FAILS(rename("at","at2"),EBUSY); FAILS(rename("ram","ram2"),EBUSY);
    FAILS(rename("spare","at"),EBUSY); FAILS(rename("spare","ram"),EBUSY); FAILS(rename("file","at"),EISDIR); FAILS(unlink("at"),EISDIR); FAILS(mkdir("at",0755),EEXIST);
    CHECK(S_ISREG(mode("dir/file")) && S_ISREG(mode("at/file")) && S_ISREG(mode("ram/file")) && S_ISDIR(mode("spare")));
    FAILS(link("at/file","x"),EXDEV); FAILS(rename("at/file","x"),EXDEV); FAILS(rename("file","at/x"),EXDEV); FAILS(link("file","ram/x"),EXDEV); FAILS(rename("ram/file","x"),EXDEV);
    FAILS(rename("at/file","dir/x"),EXDEV); FAILS(link("at/file","dir/x"),EXDEV); IS(rename("at/file","at/x"),0); IS(link("at/x","at/file"),0); IS(ino("dir/x"),ino("dir/file"));
    FAILS(link("file","ram/file"),EEXIST); FAILS(link("none","ram/x"),ENOENT);
    IS(umount2("at",0),0); CHECK(!mode("at/file")); IS(rmdir("at"),0); CHECK(S_ISREG(mode("dir/file")));
    IS(umount2("ram",0),0); CHECK(!mode("ram/file")); IS(rmdir("ram"),0); IS(listed(in("at")),0); IS(listed(in("ram")),0);
}
static void mounts_in_mounts(void) {
    char real[64];
    if (!own_mounts()) return;
    IS(mkdir("a",0755),0); IS(mkdir("b",0755),0); IS(mkdir("b/x",0755),0); IS(makes("b/x/deep"),0); IS(makes("b/kept"),0); IS(mkdir("dir/x",0755),0); IS(makes("dir/x/under"),0);
    IS(mount(in("dir"),in("a"),0,MS_BIND,0),0); IS(mount(in("b/x"),in("a/x"),0,MS_BIND,0),0);
    CHECK(S_ISREG(mode("a/x/deep"))); CHECK(!mode("a/x/under")); CHECK(S_ISREG(mode("dir/x/under"))); CHECK(!mode("dir/x/deep"));
    /* by a descriptor of the outer one, and from inside */
    int d=open("a",O_RDONLY|O_DIRECTORY);
    CHECK(d>=0); IS(opens_at(d,"x/deep",O_RDONLY),0); FAILS(opens_at(d,"x/under",O_RDONLY),ENOENT); IS(fchdir(d),0); CHECK(S_ISREG(mode("x/deep"))); IS(chdir("x"),0); CHECK(S_ISREG(mode("deep")));
    IS(chdir(".."),0); CHECK(S_ISREG(mode("sub/file"))); snprintf(real,sizeof real,"%s/a",T); SAYS(getcwd(buf,sizeof buf),real); IS(chdir(T),0); close(d);
    IS(ino("a/x/../sub/file"),ino("dir/sub/file")); IS(ino("a/x/../../file"),ino("file"));
    FAILS(umount2("a",0),EBUSY);
    /* on top of each other */
    IS(mount(in("b"),in("a/x"),0,MS_BIND,0),0); CHECK(S_ISREG(mode("a/x/kept"))); CHECK(!mode("a/x/deep")); IS(umount2("a/x",0),0); CHECK(S_ISREG(mode("a/x/deep")));
    IS(umount2("a/x",0),0); CHECK(S_ISREG(mode("a/x/under"))); FAILS(umount2("a/x",0),EINVAL);
    /* a file on a file; the root; a mount of its own on a mount; all at once */
    IS(mount(in("dir/file"),in("file"),0,MS_BIND,0),0); IS(ino("file"),ino("dir/file")); FAILS(unlink("file"),EBUSY); IS(umount2("file",0),0); CHECK(ino("file")!=ino("dir/file"));
    IS(mount("/",in("b"),0,MS_BIND|MS_REC,0),0); snprintf(real,sizeof real,"b%s",T); IS(ino(real),ino(T)); IS(umount2("b",MNT_DETACH),0);
    IS(mount("none",in("a/x"),"tmpfs",0,0),0); IS(makes("a/x/ram"),0); CHECK(!mode("dir/x/ram")); IS(umount2("a",MNT_DETACH),0); CHECK(!mode("a/x")); CHECK(S_ISREG(mode("dir/x/under"))); CHECK(!mode("dir/x/ram"));
    FAILS(umount2("a",0),EINVAL);
}
static void mounts_refused(void) {
    if (!own_mounts()) return;
    IS(mkdir("at",0755),0);
    FAILS(mount(0,in("at"),0,MS_BIND,0),EINVAL); FAILS(mount("",in("at"),0,MS_BIND,0),EINVAL); FAILS(mount(in("none"),in("at"),0,MS_BIND,0),ENOENT); FAILS(mount(in("dir"),in("none"),0,MS_BIND,0),ENOENT);
    FAILS(mount(in("file"),in("at"),0,MS_BIND,0),ENOTDIR); FAILS(mount(in("dir"),in("file"),0,MS_BIND,0),ENOTDIR); FAILS(mount(in("dir"),in("file/x"),0,MS_BIND,0),ENOTDIR);
    FAILS(mount("none",in("at"),"nosuchfs",0,0),ENODEV); FAILS(mount("none",in("at"),0,0,0),EINVAL); FAILS(mount("none",in("file"),"tmpfs",0,0),ENOTDIR); FAILS(mount("none",in("none"),"tmpfs",0,0),ENOENT);
    FAILS(mount("none",in("at"),"tmpfs",0,"mode=9"),EINVAL); FAILS(mount("none",in("at"),"tmpfs",0,"nonsense"),EINVAL); FAILS(mount("none",in("at"),"tmpfs",0,(void *)8),EFAULT); FAILS(mount("none",(void *)8,"tmpfs",0,0),EFAULT);
    FAILS(mount("none",in("at"),0,MS_REMOUNT,0),EINVAL); FAILS(mount("none",in("at"),0,MS_PRIVATE,0),EINVAL); FAILS(mount("none",in("at"),0,MS_PRIVATE|MS_SHARED,0),EINVAL);
    FAILS(mount("none",in("at"),"overlay",0,"upperdir=/tmp"),EINVAL); FAILS(mount("none",in("at"),"overlay",0,"lowerdir=/nowhere"),ENOENT);
    FAILS(umount2(in("at"),0),EINVAL); FAILS(umount2(in("none"),0),ENOENT); FAILS(umount2(in("at"),0x100),EINVAL); FAILS(umount2("",0),ENOENT); FAILS(umount2(in("file/x"),0),ENOTDIR);
    CHECK(S_ISDIR(mode("at"))); IS(listed(in("at")),0); IS(rmdir("at"),0);
}
static void mounts_in_use(void) {
    struct stat s;
    char b[8]={0};
    if (!own_mounts()) return;
    IS(mkdir("at",0755),0); IS(makes("at/under"),0); IS(mkdir("ram",0755),0);
    /* who was there before is not in the mount */
    IS(chdir("at"),0); IS(mount(in("dir"),in("at"),0,MS_BIND,0),0); IS(umount2(in("at"),0),0); CHECK(S_ISREG(mode("under"))); IS(chdir(T),0);
    IS(mount(in("dir"),in("at"),0,MS_BIND,0),0); IS(chdir("at/sub"),0); FAILS(umount2(in("at"),0),EBUSY); IS(chdir(T),0);
    int d=open("at/sub",O_RDONLY|O_DIRECTORY);
    FAILS(umount2(in("at"),0),EBUSY); close(d); IS(umount2(in("at"),0),0);
    IS(mount("none",in("ram"),"tmpfs",0,0),0); IS(makes("ram/file"),0); int f=open("ram/file",O_RDONLY);
    FAILS(umount2(in("ram"),0),EBUSY); IS(umount2(in("ram"),MNT_DETACH),0); IS(read(f,b,4),4); CHECK(b[0]=='r'); IS(fstat(f,&s),0); close(f); CHECK(!mode("ram/file"));
    /* a bind of a tmpfs is not the tmpfs */
    IS(mount("none",in("ram"),"tmpfs",0,0),0); IS(makes("ram/file"),0); IS(mount(in("ram"),in("at"),0,MS_BIND,0),0); CHECK(S_ISREG(mode("at/file"))); IS(umount2(in("at"),0),0);
    CHECK(S_ISREG(mode("ram/file"))); CHECK(S_ISREG(mode("at/under"))); IS(umount2(in("ram"),0),0);
}
static int others(void (*f)(void),int how) { /* f in a process of its own; `how` for clone() */
    fflush(stdout);
    pid_t c=(pid_t)syscall(SYS_clone,(long)how|SIGCHLD,0L,0L,0L,0L);
    if (!c) { bad=0; f(); fflush(stdout); _exit(bad); }
    int st=-1;
    if (c<0 || waitpid(c,&st,0)!=c) printf("    (clone: %s)\n",strerror(errno));
    return st;
}
static void change_mounts(void) {
    CHECK(S_ISREG(mode("at/file")) && S_ISREG(mode("ram/file"))); IS(listed(in("at")),1);
    IS(umount2(in("at"),0),0); IS(umount2(in("ram"),0),0); CHECK(!mode("at/file") && !mode("ram/file"));
    IS(mount(in("dir"),in("more"),0,MS_BIND,0),0); CHECK(S_ISREG(mode("more/file")));
}
static void unshare_and_change(void) { if (own_mounts()) change_mounts(); }
static void mounts_apart(void) {
    if (!own_mounts()) return;
    IS(mkdir("at",0755),0); IS(mkdir("ram",0755),0); IS(mkdir("more",0755),0); IS(mount(in("dir"),in("at"),0,MS_BIND,0),0); IS(mount("none",in("ram"),"tmpfs",0,0),0); IS(makes("ram/file"),0);
    IS(others(unshare_and_change,0),0); CHECK(S_ISREG(mode("at/file")) && S_ISREG(mode("ram/file")) && !mode("more/file"));
    IS(others(change_mounts,CLONE_NEWNS),0); CHECK(S_ISREG(mode("at/file")) && S_ISREG(mode("ram/file")) && !mode("more/file"));
    IS(others(unshare_and_change,0),0);
    for (int i=0;i<20;i++) if (unshare(CLONE_NEWNS)) { printf("    WRONG the %dth time: %s\n",i,strerror(errno)); bad=1; break; }
    CHECK(S_ISREG(mode("at/file")) && S_ISREG(mode("ram/file"))); IS(umount2(in("at"),0),0); IS(umount2(in("ram"),0),0);
}
static void in_a_mounted_jail(void) {
    if (!own_mounts()) return;
    IS(mkdir("deep",0755),0); IS(mkdir("deep/at",0755),0); IS(makes("deep/file"),0); IS(symlink("/sub/file","dir/rooted"),0); IS(symlink("../file","dir/up"),0);
    IS(mount(in("dir"),in("deep/at"),0,MS_BIND,0),0); IS(ino("deep/at/up"),ino("deep/file")); IS(ino("dir/up"),ino("file")); FAILS(opens("deep/at/rooted",O_RDONLY),ENOENT);
    fflush(stdout);
    pid_t c=fork();
    if (!c) {
        IS(chroot("deep/at"),0); IS(chdir("/"),0); SAYS(getcwd(buf,sizeof buf),"/"); IS(ino("/rooted"),ino("/sub/file")); CHECK(ino("rooted")!=0); IS(ino("/.."),ino("/")); IS(ino("up"),ino("/file"));
        IS(mkdir("/ram",0755),0); IS(mount("none","/ram","tmpfs",0,0),0); IS(makes("/ram/new"),0);
        IS(mkdir("/proc",0555),0); IS(mount("proc","/proc","proc",0,0),0); IS(listed("/ram"),1); IS(listed("/proc"),1); IS(opens("/proc/self/status",O_RDONLY),0); IS(umount2("/proc",0),0); IS(rmdir("/proc"),0);
        IS(symlink("/ram/new","/to_ram"),0); IS(ino("to_ram"),ino("ram/new")); CHECK(ino("to_ram")!=0);
        FAILS(rmdir("/ram"),EBUSY); FAILS(rmdir("/"),EBUSY); IS(chdir("ram"),0); SAYS(getcwd(buf,sizeof buf),"/ram"); IS(chdir(".."),0); SAYS(getcwd(buf,sizeof buf),"/"); IS(umount2("/ram",0),0);
        fflush(stdout); _exit(bad);
    }
    int st=0;
    waitpid(c,&st,0); IS(st,0); CHECK(S_ISDIR(mode("dir/ram"))); IS(umount2(in("deep/at"),0),0);
}
static int in_list(const char *dir,const char *name) {
    int n=0;
    struct dirent *e;
    DIR *d=opendir(dir);
    while (d && (e=readdir(d))) n+=!strcmp(e->d_name,name);
    if (d) closedir(d);
    return n;
}
static void an_overlay(void) { /* the lower layer stays what it is */
    static const char *const f[]={"a","b","c","d","e","dir/file","dir/more","only/file"};
    char o[200], n[32];
    struct stat s;
    if (!own_mounts()) return;
    IS(mkdir("low",0755),0); IS(mkdir("low/dir",0755),0); IS(mkdir("low/only",0755),0); IS(mkdir("up",0755),0); IS(mkdir("work",0755),0); IS(mkdir("over",0755),0);
    for (int i=0;i<8;i++) { snprintf(n,sizeof n,"low/%s",f[i]); IS(makes(n),0); }
    snprintf(o,sizeof o,"lowerdir=%s/low,upperdir=%s/up,workdir=%s/work",T,T,T); IS(mount("overlay",in("over"),"overlay",0,o),0); IS(listed(in("over")),1);
    IS(chmod("over/a",0600),0); IS(mode("over/a"),0100600); IS(mode("low/a"),0100644); IS(truncate("over/b",1),0); IS(stat("over/b",&s),0); IS(s.st_size,1); IS(stat("low/b",&s),0); IS(s.st_size,5);
    IS(rename("over/c","over/z"),0); CHECK(!mode("over/c") && S_ISREG(mode("over/z")) && S_ISREG(mode("low/c"))); IS(in_list("over","c"),0); IS(in_list("over","z"),1);
    IS(unlink("over/d"),0); CHECK(!mode("over/d") && S_ISREG(mode("low/d"))); IS(in_list("over","d"),0); FAILS(unlink("over/d"),ENOENT); IS(opens("over/d",O_WRONLY|O_CREAT|O_EXCL),0); IS(in_list("over","d"),1); IS(stat("over/d",&s),0); IS(s.st_size,0);
    IS(makes("over/only/new"),0); CHECK(!mode("low/only/new") && S_ISREG(mode("up/only/new"))); IS(in_list("over/only","new"),1); IS(in_list("over/only","file"),1);
    FAILS(rmdir("over/dir"),ENOTEMPTY); FAILS(rename("over/dir","over/dir2"),EXDEV); IS(unlink("over/dir/file"),0); IS(unlink("over/dir/more"),0); IS(rmdir("over/dir"),0); CHECK(!mode("over/dir") && S_ISREG(mode("low/dir/file")));
    IS(mkdir("over/dir",0755),0); IS(in_list("over/dir","file"),0); CHECK(!mode("over/dir/file"));
    IS(link("over/e","over/e2"),0); IS(ino("over/e2"),ino("over/e")); IS(stat("low/e",&s),0); IS(s.st_nlink,1); IS(lchown("over/e",5,6),0); IS(stat("low/e",&s),0); IS(s.st_uid,0);
    IS(symlink("a","over/link"),0); IS(ino("over/link"),ino("over/a")); FAILS(rename("over/a","x"),EXDEV); FAILS(link("file","over/x"),EXDEV);
    IS(chdir("over/only"),0); CHECK(S_ISREG(mode("file"))); IS(chdir(T),0); IS(umount2(in("over"),0),0); CHECK(!mode("over/a"));
    IS(unlink("low/a"),0); CHECK(!mode("low/.wh.a")); IS(in_list("low","a"),0);
    /* without an upper layer nothing changes */
    snprintf(o,sizeof o,"lowerdir=%s/low",T); IS(mount("overlay",in("over"),"overlay",0,o),0); CHECK(S_ISREG(mode("over/b")));
    FAILS(opens("over/b",O_WRONLY),EROFS); FAILS(opens("over/new",O_WRONLY|O_CREAT),EROFS); FAILS(unlink("over/b"),EROFS); FAILS(chmod("over/b",0600),EROFS); FAILS(mkdir("over/new",0755),EROFS); IS(umount2(in("over"),0),0);
}
static void made_up(void) { /* /proc and /sys: seen, not made */
    struct stat a, b, c;
    IS(stat("/proc",&a),0); IS(a.st_mode,040555); IS(stat("/sys",&b),0); CHECK(S_ISDIR(b.st_mode)); IS(stat("/tmp",&c),0); CHECK(a.st_dev!=c.st_dev && b.st_dev!=c.st_dev); IS(stat("/",&a),0); CHECK(a.st_dev!=b.st_dev && a.st_dev!=c.st_dev);
    FAILS(mkdir("/proc/x",0755),ENOENT); FAILS(opens("/proc/x",O_WRONLY|O_CREAT),ENOENT); FAILS(mkdir("/proc",0755),EEXIST); FAILS(unlink("/proc/meminfo"),EPERM); FAILS(rmdir("/proc"),EBUSY); FAILS(symlink("x","/proc/x"),ENOENT);
    FAILS(link("file","/proc/x"),EXDEV); FAILS(rename("file","/proc/x"),EXDEV); FAILS(opens("/proc/nothing",O_RDONLY),ENOENT);
    IS(symlink("/proc/self/status","to_proc"),0); IS(opens("to_proc",O_RDONLY),0); IS(opens("/sys/fs/cgroup/cgroup.controllers",O_RDONLY),0); IS(opens("/dev/../proc/uptime",O_RDONLY),0);
    IS(mkdir("/sys/fs/cgroup/pathways",0755),0); IS(rmdir("/sys/fs/cgroup/pathways"),0); CHECK(in_list("/proc","self")==1);
}
static void in_a_jail(void) {
    fflush(stdout);
    pid_t c=fork();
    if (!c) {
        FAILS(chroot("file"),ENOTDIR); FAILS(chroot("none"),ENOENT);
        IS(symlink("/file","dir/sub/rooted"),0); IS(symlink("../../../file","dir/sub/out"),0);
        IS(chroot("to_dir"),0); IS(chdir("/"),0); SAYS(getcwd(buf,sizeof buf),"/");
        IS(opens("file",O_RDONLY),0); IS(opens("/file",O_RDONLY),0); IS(opens("../../file",O_RDONLY),0); IS(ino("/.."),ino("/")); FAILS(opens("/dir",O_RDONLY),ENOENT);
        IS(ino("/sub/rooted"),ino("/file")); IS(ino("sub/out"),ino("/file")); IS(chdir("sub"),0); SAYS(getcwd(buf,sizeof buf),"/sub"); IS(ino("../file"),ino("/file"));
        IS(mkdir("/jail",0755),0); IS(chroot("/jail"),0); IS(chdir("/"),0); IS(ino(".."),ino("."));
        fflush(stdout); _exit(bad);
    }
    int st=0;
    waitpid(c,&st,0); IS(st,0); CHECK(S_ISDIR(mode("dir/jail")));
}
static void moved_away(void) { /* the directory one is in, or has open, gets another name: it may stay or be gone,
                                  but what now has its name is something else */
    struct stat s;
    IS(chdir("dir"),0);
    int d=open(".",O_RDONLY|O_DIRECTORY);
    IS(rename(in("dir"),in("old")),0); IS(mkdir(in("dir"),0755),0); IS(makes(in("dir/new")),0);
    FAILS(stat("new",&s),ENOENT); FAILS(fstatat(d,"new",&s,0),ENOENT); FAILS(unlink("new"),ENOENT); FAILS(unlinkat(d,"new",0),ENOENT);
    int f=open("x",O_WRONLY|O_CREAT,0644); if (f>=0) close(f); else CHECK(errno==ENOENT);
    f=openat(d,"y",O_WRONLY|O_CREAT,0644); if (f>=0) close(f); else CHECK(errno==ENOENT);
    IS(chdir(T),0); CHECK(!mode("dir/x") && !mode("dir/y")); CHECK(S_ISREG(mode("dir/new"))); close(d);
}

static const struct { const char *name; void (*f)(void); } all[]={
    {"links taken away",links_removed},{"links followed",links_followed},{"dots and slashes",dots_and_slashes},{"links read",links_read},{"hard links",hard_links},{"directories",directories},
    {"where one is",where_one_is},{"starting points",starting_points},{"a directory opened",directory_opened},{"without a path",without_a_path},
    {"without a name",without_a_name},{"of no use",of_no_use},{"below a mount",below_a_mount},{"mount points",mount_points},{"mounts in mounts",mounts_in_mounts},
    {"mounts refused",mounts_refused},{"mounts in use",mounts_in_use},{"mounts apart",mounts_apart},{"in a mounted jail",in_a_mounted_jail},{"an overlay",an_overlay},
    {"/proc and /sys",made_up},{"in a jail",in_a_jail},{"moved away",moved_away}};
int main(int c,char **v) {
    setvbuf(stdout,0,_IOLBF,0);
    int wrong=0, ran=0;
    umask(022);
    for (int fs=0;fs<2;fs++) {
        strcpy(T,fs?"/tmp/pathways":"/pathways.d");
        printf("  %s\n",fs?"tmpfs":"the disk");
        for (unsigned k=0;k<sizeof all/sizeof *all;k++) {
            if (c>1 && !strstr(all[k].name,v[1])) continue;
            fflush(stdout);
            pid_t pid=fork();
            if (!pid) { alarm(60); set_up(); all[k].f(); fflush(stdout); _exit(bad); }
            int st=0;
            waitpid(pid,&st,0);
            if (WIFSIGNALED(st)) printf("    WRONG ended by signal %d\n",WTERMSIG(st));
            printf("  %-24s %s\n",all[k].name,st?"WRONG":"ok");
            wrong+=!!st; ran++;
        }
        clear();
    }
    printf("PATHWAYS %s cases=%d wrong=%d\n",wrong?"FAIL":"PASS",ran,wrong);
    return wrong!=0;
}
