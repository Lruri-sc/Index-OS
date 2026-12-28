/* Directories, roots and mounts are things, not names: what somebody works in, has open or has
 * mounted stays that one, whatever happens to its name. The answers are those of Linux 6.12
 * (fs/namei.c, fs/namespace.c, fs/d_path.c, fs/notify/inotify).
 *   endymion [part of a name]                            Marker: ENDYMION PASS */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(t) do { if (!(t)) { printf("    WRONG line=%d errno=%d\n",__LINE__,errno); bad=1; } } while (0)
#define IS(got,want) do { errno=0; long g_=(long)(got), w_=(long)(want); if (g_!=w_) { \
    printf("    WRONG line=%d got=%ld want=%ld errno=%d\n",__LINE__,g_,w_,errno); bad=1; } } while (0)
#define FAILS(call,e) do { errno=0; long r_=(long)(call); if (r_!=-1 || errno!=(e)) { \
    printf("    WRONG line=%d rc=%ld errno=%d want=%d\n",__LINE__,r_,r_==-1?errno:0,(e)); bad=1; } } while (0)
#define SAYS(got,want) do { const char *g_=(got); if (!g_ || strcmp(g_,want)) { \
    printf("    WRONG line=%d \"%.300s\" instead of \"%.300s\"\n",__LINE__,g_?g_:"(none)",want); bad=1; } } while (0)
static int bad;
static char T[32], name_[8][160], me[256];
static const char *in(const char *leaf) { static int k; k=(k+1)%8; snprintf(name_[k],sizeof name_[k],"%s/%s",T,leaf); return name_[k]; }
static int makes(const char *p) { int f=open(p,O_WRONLY|O_CREAT|O_EXCL,0644); if (f<0) return -1; if (write(f,"text",4)<0) {} return close(f); }
static int opens(const char *p,int how) { int f=open(p,how,0644); return f<0?-1:close(f); }
static mode_t mode(const char *p) { struct stat s; return lstat(p,&s)?0:s.st_mode; }
static ino_t ino(const char *p) { struct stat s; return stat(p,&s)?0:s.st_ino; }
static const char *link_(const char *p) { static char b[4200]; ssize_t n=readlink(p,b,sizeof b-1); if (n<0) return "(none)"; b[n]=0; return b; }
static const char *of_fd(int f) { char p[40]; snprintf(p,sizeof p,"/proc/self/fd/%d",f); return link_(p); }
static const char *cwd(void) { static char b[4200]; return getcwd(b,sizeof b)?b:errno==ENOENT?"(gone)":"(none)"; }
static void clear(void) { char c[120]; if (chdir("/")) {} snprintf(c,sizeof c,"/bin/busybox rm -rf %s",T); if (system(c)) printf("    (rm)\n"); }
/* file, dir/{file,sub/file}, to_file, to_dir */
static void set_up(void) {
    clear();
    if (mkdir(T,0755) || chdir(T)) { printf("    no %s: %s\n",T,strerror(errno)); exit(3); }
    IS(makes("file"),0); IS(mkdir("dir",0755),0); IS(mkdir("dir/sub",0755),0); IS(makes("dir/file"),0); IS(makes("dir/sub/file"),0);
    IS(symlink("file","to_file"),0); IS(symlink("dir","to_dir"),0);
}
static int own_mounts(void) { /* what is mounted from here on nobody else sees */
    if (!unshare(CLONE_NEWNS) && !mount("none","/",0,MS_REC|MS_PRIVATE,0)) return 1;
    printf("    no namespace of mounts: %s\n",strerror(errno)); bad=1;
    return 0;
}
static int in_child(void (*f)(void),int how) { /* f in a process of its own; `how` for clone() */
    fflush(stdout);
    pid_t c=(pid_t)syscall(SYS_clone,(long)how|SIGCHLD,0L,0L,0L,0L);
    if (!c) { bad=0; f(); fflush(stdout); _exit(bad); }
    int st=-1;
    if (c<0 || waitpid(c,&st,0)!=c) printf("    (clone: %s)\n",strerror(errno));
    return st;
}

static void renamed(void) { /* the directory one is in, or has open, or one above it, gets another name */
    struct stat s;
    char b[300];
    IS(chdir("dir/sub"),0);
    int d=open(".",O_RDONLY|O_DIRECTORY), up=open("..",O_PATH|O_DIRECTORY);
    CHECK(d>=0 && up>=0); IS(rename(in("dir"),in("other")),0); SAYS(cwd(),in("other/sub")); SAYS(link_("/proc/self/cwd"),in("other/sub")); SAYS(of_fd(d),in("other/sub")); SAYS(of_fd(up),in("other"));
    IS(stat("file",&s),0); IS(s.st_ino,ino(in("other/sub/file"))); IS(makes("new"),0); CHECK(S_ISREG(mode(in("other/sub/new")))); IS(ino("../file"),ino(in("other/file")));
    /* and what has the old name now is something else */
    IS(mkdir(in("dir"),0755),0); IS(mkdir(in("dir/sub"),0755),0); IS(makes(in("dir/sub/else")),0); FAILS(stat("else",&s),ENOENT); FAILS(fstatat(d,"else",&s,0),ENOENT); IS(fstatat(d,"new",&s,0),0);
    IS(unlinkat(d,"new",0),0); IS(renameat(d,"file",up,"file2"),0); CHECK(S_ISREG(mode(in("other/file2")))); IS(mkdirat(up,"made",0700),0); IS(mode(in("other/made")),040700);
    /* into another directory, and what is above is that one then */
    IS(rename(in("other/sub"),in("dir/moved")),0); SAYS(cwd(),in("dir/moved")); IS(ino(".."),ino(in("dir"))); IS(ino("../.."),ino(T)); IS(chdir(".."),0); SAYS(cwd(),in("dir")); IS(ino("moved"),ino(in("dir/moved")));
    IS(fchdir(d),0); SAYS(cwd(),in("dir/moved")); IS(rename(T,"/tmp/endymion.x"),strncmp(T,"/tmp",4)?-1:0);
    if (!strncmp(T,"/tmp",4)) { SAYS(cwd(),"/tmp/endymion.x/dir/moved"); IS(rename("/tmp/endymion.x",T),0); }
    snprintf(b,sizeof b,"%s",in("dir/moved")); SAYS(cwd(),b); close(d); close(up);
}
static void removed(void) { /* it stays the one it was, and nothing can be made in there any more */
    struct stat s;
    char b[64];
    IS(mkdir("gone",0755),0); IS(chdir("gone"),0); int d=open(".",O_RDONLY|O_DIRECTORY); CHECK(d>=0);
    IS(rmdir(in("gone")),0); SAYS(cwd(),"(gone)"); FAILS(syscall(SYS_getcwd,b,sizeof b),ENOENT); snprintf(b,sizeof b,"%s/gone (deleted)",T); SAYS(link_("/proc/self/cwd"),b); SAYS(of_fd(d),b);
    IS(stat(".",&s),0); IS(s.st_nlink,0); CHECK(S_ISDIR(s.st_mode)); IS(fstat(d,&s),0); IS(s.st_nlink,0);
    FAILS(makes("x"),ENOENT); FAILS(mkdir("x",0755),ENOENT); FAILS(symlink("a","x"),ENOENT); FAILS(mkfifo("x",0644),ENOENT); FAILS(link(in("file"),"x"),ENOENT); FAILS(rename(in("file"),"x"),ENOENT); FAILS(opens(".",O_TMPFILE|O_RDWR),ENOENT);
    FAILS(stat("x",&s),ENOENT); FAILS(syscall(SYS_getdents64,d,me,sizeof me),ENOENT); FAILS(rmdir("../gone"),ENOENT);
    /* one of the same name is another one */
    IS(mkdir(in("gone"),0755),0); IS(makes(in("gone/new")),0); FAILS(stat("new",&s),ENOENT); CHECK(ino(".")!=ino(in("gone"))); SAYS(cwd(),"(gone)");
    IS(ino(".."),ino(T)); IS(chdir(".."),0); SAYS(cwd(),T); IS(fchdir(d),0); IS(chdir("../gone"),0); CHECK(S_ISREG(mode("new"))); close(d); IS(chdir(T),0);
    /* replaced by another one */
    IS(mkdir("a",0755),0); IS(mkdir("b",0755),0); IS(makes("a/in"),0); IS(chdir("b"),0); IS(rename(in("a"),in("b")),0); SAYS(cwd(),"(gone)"); FAILS(stat("in",&s),ENOENT); FAILS(makes("x"),ENOENT); IS(chdir(T),0); CHECK(S_ISREG(mode("b/in")));
}
static void names_told(void) { /* what an open file is called by now */
    char b[64];
    int f=open("dir/file",O_RDONLY), g=open("file",O_RDWR), l=open("to_file",O_PATH|O_NOFOLLOW);
    SAYS(of_fd(f),in("dir/file")); IS(rename("dir/file","dir/named"),0); SAYS(of_fd(f),in("dir/named")); IS(rename("dir/named","moved"),0); SAYS(of_fd(f),in("moved")); IS(rename("dir","dir2"),0); IS(rename("moved","dir2/sub/x"),0); SAYS(of_fd(f),in("dir2/sub/x"));
    IS(rename("dir2","dir"),0); SAYS(of_fd(f),in("dir/sub/x")); SAYS(of_fd(l),in("to_file")); IS(rename("to_file","to"),0); SAYS(of_fd(l),in("to"));
    IS(unlink("file"),0); snprintf(b,sizeof b,"%s/file (deleted)",T); SAYS(of_fd(g),b); IS(makes("file"),0); SAYS(of_fd(g),b);
    /* and through that link it is still to be had */
    char p[40]; snprintf(p,sizeof p,"/proc/self/fd/%d",g); int h=open(p,O_RDWR); struct stat s, t; CHECK(h>=0); IS(fstat(h,&s),0); IS(fstat(g,&t),0); IS(s.st_ino,t.st_ino); IS(s.st_nlink,0); IS(write(h,"new!",4),4); IS(pread(g,b,4,0),4); CHECK(!memcmp(b,"new!",4));
    IS(stat(p,&s),0); IS(s.st_ino,t.st_ino); IS(chmod(p,0600),0); IS(fstat(g,&t),0); IS(t.st_mode,0100600); IS(truncate(p,2),0); IS(fstat(g,&t),0); IS(t.st_size,2); close(h); close(f); close(g); close(l);
    int m=(int)syscall(SYS_memfd_create,"some name",0); CHECK(m>=0); SAYS(of_fd(m),"/memfd:some name (deleted)"); close(m);
}
static void of_a_program(void) { /* /proc/<pid>/exe, and what is mapped of it */
    char c[400], line[700], p[40], q[80];
    int go[2], said=0;
    snprintf(c,sizeof c,"/bin/busybox cp /proc/%d/exe %s/prog && /bin/busybox chmod 755 %s/prog",getpid(),T,T); IS(system(c),0); IS(pipe(go),0); fflush(stdout);
    pid_t k=fork();
    if (!k) { dup2(go[0],0); close(go[0]); close(go[1]); execl("prog","prog","--wait",(char *)0); _exit(9); }
    close(go[0]); snprintf(p,sizeof p,"/proc/%d/exe",k); for (int i=0;i<400 && strcmp(link_(p),in("prog"));i++) usleep(5000);
    SAYS(link_(p),in("prog")); IS(rename("prog","dir/called"),0); SAYS(link_(p),in("dir/called"));
    snprintf(q,sizeof q,"/proc/%d/maps",k); FILE *f=fopen(q,"r"); while (f && fgets(line,sizeof line,f)) said+=strstr(line,T)!=0; if (f) fclose(f); CHECK(said>=1);
    FAILS(opens("dir/called",O_WRONLY),ETXTBSY); IS(unlink("dir/called"),0); CHECK(strstr(link_(p)," (deleted)")!=0); IS(close(go[1]),0); int st=-1; IS(waitpid(k,&st,0),k); IS(st,0);
}
static void long_names(void) {
    static char n[300], path[4300];
    struct stat s;
    memset(n,'n',255); n[255]=0; IS(makes(n),0); IS(stat(n,&s),0); IS(rename(n,"short"),0); n[0]='m'; IS(rename("short",n),0); IS(opens(n,O_RDONLY),0);
    DIR *d=opendir("."); int found=0; for (struct dirent *e; d && (e=readdir(d));) found+=!strcmp(e->d_name,n); closedir(d); IS(found,1);
    int f=open(n,O_RDONLY); snprintf(path,sizeof path,"%s/%s",T,n); SAYS(of_fd(f),path); close(f); IS(unlink(n),0);
    n[255]='n'; n[256]=0; FAILS(makes(n),ENAMETOOLONG); FAILS(stat(n,&s),ENAMETOOLONG); FAILS(rename("file",n),ENAMETOOLONG); FAILS(symlink("x",n),ENAMETOOLONG); FAILS(mkdir(n,0755),ENAMETOOLONG);
    /* a path of 4095 bytes is one, a byte more is none; and one can go on from there */
    memset(n,'d',200); n[200]=0; size_t len=(size_t)snprintf(path,sizeof path,"%s",T);
    for (int i=0;i<20;i++) { IS(mkdir(n,0755),0); IS(chdir(n),0); len+=(size_t)snprintf(path+len,sizeof path-len,"/%s",n); }
    if (len>4020) printf("    (%zu)\n",len);
    SAYS(cwd(),path); IS(makes("end"),0); while (len+4<4095) { path[len++]='/'; path[len]=0; } strcpy(path+len,"/end"); IS(strlen(path),4095); IS(stat(path,&s),0); IS(s.st_size,4); IS(opens(path,O_RDWR),0); IS(ino(path),ino("end"));
    strcpy(path+len,"//end"); IS(strlen(path),4096); FAILS(stat(path,&s),ENAMETOOLONG); FAILS(opens(path,O_RDONLY),ENAMETOOLONG); FAILS(mkdir(path,0755),ENAMETOOLONG); FAILS(chdir(path),ENAMETOOLONG); FAILS(rename("end",path),ENAMETOOLONG);
    IS(mkdir(n,0755),0); IS(chdir(n),0); FAILS(syscall(SYS_getcwd,path,sizeof path),ENAMETOOLONG); IS(makes("deeper"),0); IS(ino("../end")!=0,1);
    f=open("deeper",O_RDONLY); FAILS(readlink("/proc/self/cwd",path,sizeof path),ENAMETOOLONG); close(f);
    /* (busybox's rm goes by whole paths: it does not come here) */
    IS(unlink("deeper"),0); IS(chdir(".."),0); IS(unlink("end"),0); IS(rmdir(n),0); for (int i=0;i<20;i++) { IS(chdir(".."),0); IS(rmdir(n),0); }
    SAYS(cwd(),T); IS(syscall(SYS_getcwd,n,strlen(T)+1),strlen(T)+1); FAILS(syscall(SYS_getcwd,n,strlen(T)),ERANGE);
}
static void long_links(void) { /* a link's text is where the numbers of the blocks are, or in a block */
    static char to[4200], got[4200];
    static const int lengths[]={1,58,59,60,61,255,256,1000,1023};
    struct stat s;
    char n[16];
    const int disk=strncmp(T,"/tmp",4);
    for (unsigned i=0;i<sizeof lengths/sizeof *lengths;i++) {
        const int l=lengths[i];
        snprintf(n,sizeof n,"l%d",l);
        for (int k=0;k<l;k++) to[k]=k<l-4 ? (l-4-k)%2 ? '/' : '.' : "file"[k-(l-4)]; /* "./././file" */
        if (l>=5 && (l-4)%2) to[0]='.', to[1]='/', to[2]='/';
        if (l<5) strcpy(to,"."); to[l]=0;
        IS(symlink(to,n),0); IS(lstat(n,&s),0); IS(s.st_size,l); memset(got,0,sizeof got); IS(readlink(n,got,sizeof got),l); SAYS(got,to); CHECK(ino(n)!=0); if (disk) IS(s.st_blocks!=0,l>=60);
    }
    memset(to,'x',4095); to[4095]=0; 
    if (disk) { FAILS(symlink(to,"long"),ENAMETOOLONG); to[1024]=0; FAILS(symlink(to,"long"),ENAMETOOLONG); } else { IS(symlink(to,"long"),0); IS(readlink("long",got,sizeof got),4095); FAILS(stat("long",&s),ENAMETOOLONG); }
    memset(to,'x',4096); to[4096]=0; FAILS(symlink(to,"longer"),ENAMETOOLONG); IS(unlink("l1000"),0); IS(unlink("l60"),0); IS(unlink("l59"),0);
}
static void over_one(void) { /* something is mounted where somebody is: they stay below */
    struct stat s;
    if (!own_mounts()) return;
    IS(chdir("dir"),0); int d=open(".",O_RDONLY|O_DIRECTORY); IS(mount("ram",in("dir"),"tmpfs",0,0),0); IS(stat("file",&s),0); CHECK(!S_ISREG(mode(in("dir/file")))); IS(stat("sub/..",&s),0); struct stat m; IS(stat(in("dir"),&m),0); CHECK(s.st_ino==m.st_ino && s.st_dev==m.st_dev); /* (up from below leads onto what is on top) */
    IS(makes("below"),0); CHECK(!mode(in("dir/below"))); IS(makes(in("dir/above")),0); FAILS(stat("above",&s),ENOENT); FAILS(fstatat(d,"above",&s,0),ENOENT); SAYS(cwd(),in("dir"));
    /* going up and in again leads into what is mounted */
    IS(chdir("../dir"),0); CHECK(S_ISREG(mode("above")) && !mode("below")); SAYS(cwd(),in("dir")); IS(ino("../file"),ino(in("file"))); IS(fchdir(d),0); CHECK(S_ISREG(mode("below")));
    IS(umount2(in("dir"),0),0); CHECK(S_ISREG(mode(in("dir/below")))); close(d);
    /* two on top of each other: up from the upper one is out of both */
    IS(chdir(T),0); IS(mount("one",in("dir"),"tmpfs",0,0),0); IS(makes("dir/one"),0); IS(mount("two",in("dir"),"tmpfs",0,0),0); IS(makes("dir/two"),0); CHECK(!mode("dir/one")); IS(ino("dir/../file"),ino("file")); IS(chdir("dir"),0); IS(chdir(".."),0); SAYS(cwd(),T);
    IS(umount2("dir",0),0); CHECK(S_ISREG(mode("dir/one"))); IS(umount2("dir",0),0); CHECK(S_ISREG(mode("dir/below")));
    /* a mount point gets another name: what is mounted goes along (its directory is not the mount point's name) */
    IS(mkdir("a",0755),0); IS(mkdir("a/at",0755),0); IS(mount("ram",in("a/at"),"tmpfs",0,0),0); IS(makes("a/at/x"),0); IS(rename("a","b"),0); CHECK(S_ISREG(mode("b/at/x"))); IS(chdir("b/at"),0); SAYS(cwd(),in("b/at")); IS(chdir(T),0); IS(umount2("b/at",0),0); CHECK(!mode("b/at/x"));
}
static int changes(const char *dir,int e) { /* everything that changes something in there answers `e` */
    const int before=bad;
    struct stat s;
    char n[4][100];
    const struct timespec t[2]={{5,0},{6,0}};
    snprintf(n[0],100,"%s/file",dir); snprintf(n[1],100,"%s/new",dir); snprintf(n[2],100,"%s/sub",dir); snprintf(n[3],100,"%s/none",dir);
    bad=0;
    FAILS(opens(n[0],O_WRONLY),e); FAILS(opens(n[0],O_RDWR),e); FAILS(opens(n[0],O_RDONLY|O_TRUNC),e); FAILS(opens(n[1],O_WRONLY|O_CREAT),e); IS(opens(n[0],O_RDONLY|O_CREAT),0); IS(opens(n[0],O_RDONLY),0); FAILS(opens(n[2],O_TMPFILE|O_RDWR),e);
    FAILS(mkdir(n[1],0755),e); FAILS(mkdir(n[2],0755),EEXIST); FAILS(rmdir(n[2]),e); FAILS(unlink(n[0]),e); FAILS(unlink(n[3]),e); FAILS(rename(n[0],n[1]),e); FAILS(rename(n[3],n[1]),e); FAILS(link(n[0],n[1]),e); FAILS(symlink("x",n[1]),e); FAILS(symlink("x",n[0]),EEXIST); FAILS(mkfifo(n[1],0644),e); FAILS(mknod(n[1],S_IFREG|0644,0),e);
    FAILS(chmod(n[0],0600),e); FAILS(chmod(n[3],0600),ENOENT); FAILS(chown(n[0],1,1),e); FAILS(lchown(n[0],1,1),e); FAILS(utimensat(AT_FDCWD,n[0],t,0),e); FAILS(truncate(n[0],0),e); FAILS(access(n[0],W_OK),e); FAILS(access(n[2],W_OK),e); IS(access(n[0],R_OK),0);
    int f=open(n[0],O_RDONLY); CHECK(f>=0); FAILS(fchmod(f,0600),e); FAILS(fchown(f,1,1),e); FAILS(futimens(f,t),e); close(f); IS(stat(n[0],&s),0); IS(s.st_size,4); IS(s.st_mode,0100644); IS(s.st_uid,0);
    const int ok=!bad; bad|=before;
    return ok;
}
static void read_only(void) {
    struct statvfs v;
    if (!own_mounts()) return;
    IS(mkdir("at",0755),0); IS(mount(in("dir"),in("at"),0,MS_BIND,0),0); IS(mount(0,in("at"),0,MS_REMOUNT|MS_BIND|MS_RDONLY,0),0); IS(changes(in("at"),EROFS),1); IS(statvfs("at",&v),0); CHECK(v.f_flag&ST_RDONLY); IS(statvfs("dir",&v),0); CHECK(!(v.f_flag&ST_RDONLY));
    /* only there: not where the directory is itself */
    IS(makes("dir/new"),0); CHECK(S_ISREG(mode("at/new"))); IS(unlink("dir/new"),0); IS(chdir("at/sub"),0); FAILS(makes("x"),EROFS); IS(chdir(T),0);
    /* who writes hinders it, who reads does not */
    IS(mount(0,in("at"),0,MS_REMOUNT|MS_BIND,0),0); int f=open("at/file",O_RDWR); FAILS(mount(0,in("at"),0,MS_REMOUNT|MS_BIND|MS_RDONLY,0),EBUSY); IS(write(f,"text",4),4); close(f);
    f=open("at/file",O_RDONLY); IS(mount(0,in("at"),0,MS_REMOUNT|MS_BIND|MS_RDONLY,0),0); close(f); FAILS(opens("at/file",O_WRONLY),EROFS); IS(umount2("at",0),0);
    /* the file system as a whole: in every mount of it */
    IS(mount("ram",in("at"),"tmpfs",0,0),0); IS(mkdir("at/sub",0755),0); IS(makes("at/file"),0); IS(mkdir("too",0755),0); IS(mount(in("at"),in("too"),0,MS_BIND,0),0); IS(mount(0,in("at"),0,MS_REMOUNT|MS_RDONLY,0),0);
    IS(changes(in("at"),EROFS),1); IS(changes(in("too"),EROFS),1); IS(mount(0,in("at"),0,MS_REMOUNT,0),0); IS(makes("too/new"),0); IS(umount2("too",0),0); IS(umount2("at",0),0);
    /* from the start; and a FIFO is no part of what may not be written */
    IS(mkfifo("dir/fifo",0644),0); IS(mount(in("dir"),in("at"),0,MS_BIND|MS_RDONLY,0),0); IS(makes("at/still"),0); IS(mount(0,in("at"),0,MS_REMOUNT|MS_BIND|MS_RDONLY,0),0); f=open("at/fifo",O_RDWR|O_NONBLOCK); CHECK(f>=0); close(f); IS(umount2("at",0),0);
    IS(mount("ram",in("at"),"tmpfs",MS_RDONLY,"mode=755"),0); FAILS(makes("at/x"),EROFS); IS(umount2("at",0),0);
}
static int runs(const char *p,int uid,const char *arg) { /* its exit code, or minus the errno */
    int go[2], e=0;
    if (pipe2(go,O_CLOEXEC)) return -999;
    fflush(stdout);
    pid_t c=fork();
    if (!c) { if (uid && (setgid(uid) || setuid(uid))) _exit(99); execl(p,p,arg,(char *)0); e=errno; if (write(go[1],&e,4)<0) {} _exit(98); }
    close(go[1]); int st=0, n=(int)read(go[0],&e,4); close(go[0]); waitpid(c,&st,0);
    return n==4 ? -e : WIFEXITED(st) ? WEXITSTATUS(st) : -1000-WTERMSIG(st);
}
static void flags_kept(void) { /* noexec, nosuid, nodev, nosymfollow */
    char c[400];
    if (!own_mounts()) return;
    snprintf(c,sizeof c,"/bin/busybox cp /proc/%d/exe %s/dir/prog && /bin/busybox chmod 4755 %s/dir/prog",getpid(),T,T); IS(system(c),0); IS(symlink("file","dir/link"),0); IS(symlink("sub","dir/linkdir"),0);
    IS(mkdir("at",0755),0); const int may=strncmp(T,"/tmp",4)?40:41; /* (/tmp itself is mounted nosuid, and a bind of what lies in it is, too) */ IS(mount(in("dir"),in("at"),0,MS_BIND,0),0); IS(runs(in("at/prog"),1000,"--euid"),may); IS(opens("at/link",O_RDONLY),0);
    IS(mount(0,in("at"),0,MS_REMOUNT|MS_BIND|MS_NOSUID,0),0); IS(runs(in("at/prog"),1000,"--euid"),41); IS(runs(in("dir/prog"),1000,"--euid"),may);
    IS(mount(0,in("at"),0,MS_REMOUNT|MS_BIND|MS_NOEXEC,0),0); IS(runs(in("at/prog"),0,"--euid"),-EACCES); FAILS(access("at/prog",X_OK),EACCES); IS(access("at/prog",R_OK),0); IS(access("at/sub",X_OK),0); IS(access("dir/prog",X_OK),0);
    int f=open("at/prog",O_RDONLY); void *m=mmap(0,4096,PROT_READ|PROT_EXEC,MAP_PRIVATE,f,0); CHECK(m==MAP_FAILED && errno==EPERM); m=mmap(0,4096,PROT_READ,MAP_PRIVATE,f,0); CHECK(m!=MAP_FAILED); if (m!=MAP_FAILED) { FAILS(mprotect(m,4096,PROT_READ|PROT_EXEC),EACCES); munmap(m,4096); } close(f);
    IS(mount(0,in("at"),0,MS_REMOUNT|MS_BIND|256 /* MS_NOSYMFOLLOW */,0),0); FAILS(opens("at/link",O_RDONLY),ELOOP); FAILS(opens("at/linkdir/file",O_RDONLY),ELOOP); CHECK(!strcmp(link_("at/link"),"file")); IS(opens("dir/link",O_RDONLY),0); IS(opens("to_dir/link",O_RDONLY),0); IS(umount2("at",0),0);
    IS(mount("/dev",in("at"),0,MS_BIND,0),0); IS(opens("at/null",O_RDWR),0); struct stat s, n; IS(stat("at/null",&s),0); CHECK(S_ISCHR(s.st_mode)); IS(stat("/dev/null",&n),0); IS(s.st_rdev,n.st_rdev); IS(mount(0,in("at"),0,MS_REMOUNT|MS_BIND|MS_NODEV,0),0); FAILS(opens("at/null",O_RDWR),EACCES); IS(opens("/dev/null",O_RDWR),0); IS(umount2("at",0),0);
}
static void moved_mounts(void) {
    if (!own_mounts()) return;
    IS(mkdir("a",0755),0); IS(mkdir("b",0755),0); IS(mount("ram",in("a"),"tmpfs",0,0),0); IS(mkdir("a/in",0755),0); IS(mount(in("dir"),in("a/in"),0,MS_BIND,0),0); IS(chdir("a/in/sub"),0);
    IS(mount(in("a"),in("b"),0,MS_MOVE,0),0); SAYS(cwd(),in("b/in/sub")); IS(chdir(T),0); CHECK(S_ISREG(mode("b/in/file")) && !mode("a/in")); FAILS(umount2("b",0),EBUSY); FAILS(umount2("a",0),EINVAL);
    FAILS(mount(in("dir"),in("a"),0,MS_MOVE,0),EINVAL); FAILS(mount(in("b"),in("b/in/sub"),0,MS_MOVE,0),ELOOP); FAILS(mount(in("b"),in("none"),0,MS_MOVE,0),ENOENT); FAILS(mount(in("b"),in("file"),0,MS_MOVE,0),EINVAL); IS(umount2("b/in",0),0); IS(umount2("b",0),0);
    /* a bind shows one mount, with MS_REC also those in it */
    IS(mount("ram",in("dir/sub"),"tmpfs",0,0),0); IS(makes("dir/sub/ram"),0); IS(mount(in("dir"),in("a"),0,MS_BIND,0),0); CHECK(!mode("a/sub/ram") && S_ISREG(mode("a/sub/file"))); IS(umount2("a",0),0); IS(mount(in("dir"),in("a"),0,MS_BIND|MS_REC,0),0); CHECK(S_ISREG(mode("a/sub/ram")));
    IS(umount2("dir/sub",0),0); CHECK(S_ISREG(mode("a/sub/ram")) && !mode("dir/sub/ram")); FAILS(umount2("a",0),EBUSY); IS(umount2("a",MNT_DETACH),0); IS(rmdir("a"),0);
}
static void new_root(void) { /* pivot_root(), as containers do it */
    char up[64];
    if (!own_mounts()) return;
    IS(mkdir("dir/old",0755),0); IS(mkdir("dir/proc",0755),0); IS(symlink("/file","dir/rooted"),0); const int e=strncmp(T,"/tmp",4)?EBUSY:EINVAL; /* (the root's own mount: EBUSY) */ FAILS(syscall(SYS_pivot_root,in("dir"),in("dir/old")),e); IS(mount(in("dir"),in("dir"),0,MS_BIND,0),0);
    FAILS(syscall(SYS_pivot_root,in("dir"),T),e); FAILS(syscall(SYS_pivot_root,in("none"),T),ENOENT); FAILS(syscall(SYS_pivot_root,in("file"),T),ENOTDIR); FAILS(syscall(SYS_pivot_root,"/","/"),EBUSY);
    IS(chdir("/"),0); const ino_t f=ino(in("dir/file")), was=ino("/"); IS(syscall(SYS_pivot_root,in("dir"),in("dir/old")),0); IS(ino("/file"),f); IS(ino("file"),f); IS(ino("/rooted"),f); SAYS(cwd(),"/"); IS(ino("/old"),was); IS(ino("/.."),ino("/"));
    snprintf(up,sizeof up,"/old%s/file",T); CHECK(ino(up)!=0); IS(mount("proc","/proc","proc",0,0),0); SAYS(link_("/proc/self/root"),"/"); FAILS(umount2("/old",0),EBUSY); IS(umount2("/old",MNT_DETACH),0); FAILS(stat(up,&(struct stat){0}),ENOENT); IS(rmdir("/old"),0); IS(umount2("/proc",0),0);
}
static void new_root_on_itself(void) { /* the way without a directory for the old one: pivot_root(".", ".") */
    if (!own_mounts()) return;
    IS(mount(in("dir"),in("dir"),0,MS_BIND,0),0); IS(chdir("dir"),0); const ino_t f=ino("file"); IS(syscall(SYS_pivot_root,".","."),0); IS(umount2(".",MNT_DETACH),0); IS(chdir("/"),0); IS(ino("/file"),f); IS(ino("/../file"),f); SAYS(cwd(),"/"); FAILS(stat("/tmp",&(struct stat){0}),ENOENT); IS(makes("/made"),0);
}
static void in_use(void) {
    char b[8]={0};
    struct stat s;
    if (!own_mounts()) return;
    IS(mkdir("at",0755),0); IS(mount(in("dir"),in("at"),0,MS_BIND,0),0); int f=open("at/file",O_RDONLY); FAILS(umount2("at",0),EBUSY); close(f); f=open("dir/file",O_RDONLY); IS(umount2("at",0),0); close(f);
    /* taken away all the same, it is there for whoever is in it */
    IS(mount("ram",in("at"),"tmpfs",0,0),0); IS(mkdir("at/in",0755),0); IS(makes("at/in/x"),0); f=open("at/in/x",O_RDWR); IS(chdir("at/in"),0); FAILS(umount2(in("at"),0),EBUSY); IS(umount2(in("at"),MNT_DETACH),0); CHECK(!mode(in("at/in")));
    IS(read(f,b,4),4); CHECK(!memcmp(b,"text",4)); IS(stat("x",&s),0); IS(makes("y"),0); IS(chdir(".."),0); IS(chdir(".."),0); CHECK(S_ISDIR(mode("in"))); IS(syscall(SYS_getcwd,me,sizeof me),15); SAYS(me,"(unreachable)/"); IS(chdir(T),0); IS(write(f,"more",4),4); close(f);
    /* MNT_EXPIRE: only if nobody has been in it since it was asked the last time */
    IS(mount("ram",in("at"),"tmpfs",0,0),0); FAILS(umount2("at",MNT_EXPIRE),EAGAIN); IS(makes("at/x"),0); FAILS(umount2("at",MNT_EXPIRE),EAGAIN); IS(umount2("at",MNT_EXPIRE),0); FAILS(umount2("at",MNT_EXPIRE),EINVAL); FAILS(umount2("at",MNT_EXPIRE|MNT_DETACH),EINVAL);
    /* the name of a mount point is taken away in another namespace: it is gone in this one */
    IS(mount("ram",in("at"),"tmpfs",0,0),0); FAILS(rmdir("at"),EBUSY);
    int go[2], back[2]; char c; IS(pipe(go),0); IS(pipe(back),0); fflush(stdout);
    pid_t k=fork(); if (!k) { bad=0; if (own_mounts()) IS(umount2(in("at"),0),0); if (write(back[1],"r",1)<0) {} if (read(go[0],&c,1)<0) {} CHECK(S_ISDIR(mode(in("at")))); fflush(stdout); _exit(bad); }
    IS(read(back[0],&c,1),1); IS(umount2("at",0),0); IS(write(go[1],"g",1),1); int st=1; IS(waitpid(k,&st,0),k); IS(st,0);
}
static void *goes(void *to) { umask(077); return (void *)(long)chdir(to); }
static void child_goes(void) { IS(chdir(in("dir")),0); umask(027); }
static void child_parts(void) { IS(unshare(CLONE_FS),0); IS(chdir(in("dir")),0); umask(027); }
static void child_new_root(void) { IS(chroot(in("dir")),0); }
static void shared(void) { /* CLONE_FS: one working directory, one root, one umask */
    pthread_t t; void *r=(void *)1;
    umask(022); IS(pthread_create(&t,0,goes,"dir"),0); IS(pthread_join(t,&r),0); IS((long)r,0); SAYS(cwd(),in("dir")); IS(umask(022),077); IS(chdir(T),0);
    IS(in_child(child_goes,0),0); SAYS(cwd(),T); IS(umask(022),022); IS(in_child(child_goes,CLONE_FS),0); SAYS(cwd(),in("dir")); IS(umask(022),027); IS(chdir(T),0);
    IS(in_child(child_parts,CLONE_FS),0); SAYS(cwd(),T); IS(umask(022),022); FAILS(syscall(SYS_clone,CLONE_FS|CLONE_NEWNS|SIGCHLD,0L,0L,0L,0L),EINVAL);
    IS(in_child(child_new_root,CLONE_FS),0); IS(ino("/file"),ino("dir/file")); SAYS(cwd(),"(gone)"); IS(syscall(SYS_getcwd,me,sizeof me)>0,1); IS(strncmp(me,"(unreachable)/",14),0); IS(ino("/../file"),ino("/file")); CHECK(ino("file")!=ino("/file")); /* (whoever was outside is outside) */
    IS(chroot("."),0);
}
static void jailed(void) {
    FAILS(chroot("file"),ENOTDIR); fflush(stdout);
    pid_t c=fork(); if (!c) { if (setuid(1000)) _exit(3); errno=0; int r=chroot("dir"); _exit(r==-1 && errno==EPERM ? 0 : 4); } int st=1; IS(waitpid(c,&st,0),c); IS(st,0);
    int out=open("/",O_RDONLY|O_DIRECTORY); IS(chroot("dir"),0); IS(ino("/file"),ino("dir/file")); IS(chdir("/"),0); SAYS(cwd(),"/"); IS(chdir(".."),0); SAYS(cwd(),"/"); IS(ino("../../file"),ino("/file"));
    IS(fchdir(out),0); CHECK(ino(".")!=ino("/")); IS(chdir(T+1),0); CHECK(S_ISLNK(mode("to_dir"))); close(out); IS(chroot("."),0); SAYS(cwd(),"/");
}
static const char *events(int f) { /* "create new, delete new" */
    static const struct { uint32_t bit; const char *name; } n[]={{IN_MODIFY,"modify"},{IN_ATTRIB,"attrib"},{IN_MOVED_FROM,"from"},{IN_MOVED_TO,"to"},{IN_CREATE,"create"},{IN_DELETE,"delete"},{IN_DELETE_SELF,"gone"},{IN_MOVE_SELF,"moved"},{IN_IGNORED,"ignored"}};
    static char b[2000]; char r[4096] __attribute__((aligned(8)));
    ssize_t l; size_t k=0; b[0]=0;
    while ((l=read(f,r,sizeof r))>0) for (char *p=r;p<r+l;) {
        struct inotify_event *e=(void *)p; const char *w="?"; for (unsigned i=0;i<sizeof n/sizeof *n;i++) if (e->mask&n[i].bit) w=n[i].name;
        k+=(size_t)snprintf(b+k,sizeof b-k,"%s%s%s%s%s",k?", ":"",w,e->mask&IN_ISDIR?"/":"",e->len?" ":"",e->len?e->name:""); p+=sizeof *e+e->len;
    }
    return b;
}
static void watched(void) { /* inotify: the thing itself, whatever it is called by now */
    int f=inotify_init1(IN_NONBLOCK), w;
    CHECK(f>=0); IS(w=inotify_add_watch(f,"dir",IN_ALL_EVENTS&~(IN_OPEN|IN_ACCESS|IN_CLOSE)),1); IS(rename("dir","named"),0); SAYS(events(f),"moved"); IS(makes("named/new"),0); IS(mkdir("named/d",0755),0); SAYS(events(f),"create new, modify new, create/ d");
    IS(chmod("named/new",0600),0); IS(chmod("named",0700),0); IS(rename("named/new","named/old"),0); IS(rename("named/old","x"),0); IS(unlink("named/file"),0); IS(rmdir("named/d"),0); SAYS(events(f),"attrib new, attrib/, from new, to old, from old, delete file, delete/ d");
    IS(inotify_add_watch(f,"named",IN_CREATE|IN_MASK_ADD),w); FAILS(inotify_add_watch(f,"named",IN_CREATE|IN_MASK_CREATE),EEXIST); FAILS(inotify_add_watch(f,"file",IN_MODIFY|IN_ONLYDIR),ENOTDIR); FAILS(inotify_add_watch(f,"none",IN_MODIFY),ENOENT); FAILS(inotify_add_watch(f,"file",0),EINVAL); FAILS(inotify_add_watch(0,"file",IN_MODIFY),EINVAL);
    IS(inotify_rm_watch(f,w),0); SAYS(events(f),"ignored"); FAILS(inotify_rm_watch(f,w),EINVAL); IS(makes("named/quiet"),0); SAYS(events(f),"");
    /* a file, by any of its names, and until the last one is gone */
    IS(link("file","second"),0); CHECK((w=inotify_add_watch(f,"file",IN_ALL_EVENTS&~(IN_OPEN|IN_ACCESS|IN_CLOSE)))>0); IS(inotify_add_watch(f,"second",IN_ALL_EVENTS&~(IN_OPEN|IN_ACCESS|IN_CLOSE)),w); IS(truncate("second",1),0); IS(rename("file","third"),0); IS(unlink("second"),0); SAYS(events(f),"modify, moved, attrib"); IS(unlink("third"),0); SAYS(events(f),"attrib, gone, ignored");
    /* once and no more */
    CHECK((w=inotify_add_watch(f,"named",IN_CREATE|IN_ONESHOT))>0); IS(makes("named/1"),0); IS(makes("named/2"),0); SAYS(events(f),"create 1, ignored"); close(f);
}
static void groups_kept(void) { /* what is made in a set-group-ID directory is of its group */
    struct stat s;
    umask(022); IS(mkdir("g",0755),0); IS(chown("g",0,77),0); IS(chmod("g",02775),0); IS(makes("g/f"),0); IS(stat("g/f",&s),0); IS(s.st_gid,77); IS(mkdir("g/d",0755),0); IS(stat("g/d",&s),0); IS(s.st_gid,77); IS(s.st_mode,042755); IS(symlink("x","g/l"),0); IS(lstat("g/l",&s),0); IS(s.st_gid,77); IS(mkfifo("g/p",0644),0); IS(stat("g/p",&s),0); IS(s.st_gid,77);
    IS(mkdir("n",0755),0); IS(chown("n",0,77),0); IS(makes("n/f"),0); IS(stat("n/f",&s),0); IS(s.st_gid,0); IS(stat("dir",&s),0); struct stat t; int d=open("dir",O_RDONLY); IS(fstat(d,&t),0); IS(s.st_size,t.st_size); if (strncmp(T,"/tmp",4)) CHECK(s.st_size>=512); close(d);
}
static int says(const char *path,const char *text) { int f=open(path,O_WRONLY), ok=f>=0 && write(f,text,strlen(text))==(ssize_t)strlen(text); if (f>=0) close(f); return ok; }
static void owners(void) { /* in a user namespace a file's owner is told by its numbers, and somebody it does not know is 65534 */
    struct stat s;
    int st=0, r=open("file",O_RDONLY|O_CREAT,0644), m=open("mine",O_RDWR|O_CREAT,0644);
    IS(chown("mine",1000,1001),0); IS(chown(".",1000,1001),0); IS(symlink("file","mine.l"),0); IS(lchown("mine.l",1000,1001),0);
    fflush(stdout);
    pid_t c=fork();
    if (!c) {
        bad=0;
        IS(syscall(SYS_setgroups,0,0),0); IS(syscall(SYS_setresgid,1001,1001,1001),0); IS(syscall(SYS_setresuid,1000,1000,1000),0); prctl(PR_SET_DUMPABLE,1);
        IS(unshare(CLONE_NEWUSER),0); IS(stat("mine",&s),0); IS(s.st_uid,65534); IS(s.st_gid,65534);
        CHECK(says("/proc/self/uid_map","0 1000 1") && says("/proc/self/setgroups","deny") && says("/proc/self/gid_map","3 1001 1"));
        IS(stat("mine",&s),0); IS(s.st_uid,0); IS(s.st_gid,3); IS(fstat(m,&s),0); IS(s.st_uid,0); IS(s.st_gid,3); IS(lstat("mine.l",&s),0); IS(s.st_uid,0); IS(s.st_gid,3);
        IS(stat("mine.l",&s),0); IS(s.st_uid,65534); IS(fstat(r,&s),0); IS(s.st_uid,65534); IS(s.st_gid,65534); IS(stat("/dev/null",&s),0); IS(s.st_uid,65534);
        IS(chown("mine",0,3),0); IS(fchown(m,0,-1),0); IS(fchown(m,-1,3),0); IS(lchown("mine.l",0,3),0); IS(chown("mine",-1,-1),0);
        FAILS(chown("mine",1000,-1),EINVAL); FAILS(fchown(m,-1,1001),EINVAL); FAILS(lchown("mine.l",5,5),EINVAL); FAILS(chown("file",0,3),EPERM); FAILS(chown("file",1,-1),EINVAL);
        IS(makes("new"),0); IS(stat("new",&s),0); IS(s.st_uid,0); IS(s.st_gid,3);
        fflush(stdout); _exit(bad);
    }
    IS(waitpid(c,&st,0),c); IS(st,0); IS(stat("mine",&s),0); IS(s.st_uid,1000); IS(s.st_gid,1001); IS(stat("new",&s),0); IS(s.st_uid,1000); IS(s.st_gid,1001); close(r); close(m);
}
static void listed(void) { /* /proc/self/mountinfo and mounts */
    char line[1024], at[64], opts[64], root[200], type[32], source[64], want[64];
    int id=0, up=0, lines=0, parent=0, mine=0;
    unsigned a, b;
    if (!own_mounts()) return;
    IS(mkdir("at",0755),0); IS(mount(in("dir"),in("at"),0,MS_BIND,0),0); IS(mount(0,in("at"),0,MS_REMOUNT|MS_BIND|MS_RDONLY|MS_NOSUID,0),0); IS(mkdir("dir/in here",0755),0); IS(mount("some source",in("at/in here"),"tmpfs",MS_NOEXEC,0),0);
    FILE *f=fopen("/proc/self/mountinfo","r"); CHECK(f!=0);
    while (f && fgets(line,sizeof line,f)) {
        if (sscanf(line,"%d %d %u:%u %199s %63s %63s - %31s %63s",&id,&up,&a,&b,root,at,opts,type,source)!=9) { printf("    WRONG %s",line); bad=1; continue; }
        lines++; snprintf(want,sizeof want,"%s/at",T);
        if (!strcmp(at,want)) { mine=id; CHECK(!strncmp(opts,"ro,nosuid",9)); if (strncmp(T,"/tmp",4)) SAYS(root,in("dir")); else SAYS(root,in("dir")+4); SAYS(type,strncmp(T,"/tmp",4)?"ext2":"tmpfs"); }
        snprintf(want,sizeof want,"%s/at/in\\040here",T); if (!strcmp(at,want)) { parent=up; SAYS(root,"/"); SAYS(type,"tmpfs"); SAYS(source,"some\\040source"); CHECK(!strncmp(opts,"rw,noexec",9)); }
    }
    if (f) fclose(f);
    CHECK(lines>=6 && mine && parent==mine); IS(umount2("at/in here",0),0); IS(umount2("at",0),0);
}

static const struct { const char *name; void (*f)(void); } all[]={
    {"renamed",renamed},{"removed",removed},{"names told",names_told},{"of a program",of_a_program},{"long names",long_names},{"long links",long_links},{"over one",over_one},{"read only",read_only},{"flags kept",flags_kept},
    {"moved mounts",moved_mounts},{"new root",new_root},{"new root on itself",new_root_on_itself},{"in use",in_use},{"shared",shared},{"jailed",jailed},{"watched",watched},{"groups kept",groups_kept},{"owners",owners},{"listed",listed}};
int main(int c,char **v) {
    if (c>1 && !strcmp(v[1],"--euid")) return geteuid()==0 ? 40 : 41;
    if (c>1 && !strcmp(v[1],"--wait")) { char b; while (read(0,&b,1)>0) {} return 0; }
    setvbuf(stdout,0,_IOLBF,0);
    int wrong=0, ran=0;
    umask(022);
    for (int fs=0;fs<2;fs++) {
        strcpy(T,fs?"/tmp/endymion":"/endymion.d");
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
    printf("ENDYMION %s cases=%d wrong=%d\n",wrong?"FAIL":"PASS",ran,wrong);
    return wrong!=0;
}
