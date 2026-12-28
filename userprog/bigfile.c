/* What a tmpfs holds: large files with nothing in most of them, room that is kept and given back, limits that hold,
 * and the times of files. The answers are those of Linux 6.12 (mm/shmem.c, fs/open.c, mm/madvise.c).
 *   bigfile [part of a name]                            Marker: BIGFILE PASS */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MADV_REMOVE
#define MADV_REMOVE 9
#endif
enum { KEEP=1, PUNCH=2, ZERO=0x10 };
#define P 4096L
#define MiB (1L<<20)
#define CHECK(t) do { if (!(t)) { printf("    WRONG line=%d errno=%d\n",__LINE__,errno); bad=1; } } while (0)
#define IS(got,want) do { errno=0; long g_=(long)(got), w_=(long)(want); if (g_!=w_) { \
    printf("    WRONG line=%d got=%ld want=%ld errno=%d\n",__LINE__,g_,w_,errno); bad=1; } } while (0)
#define FAILS(call,e) do { errno=0; long r_=(long)(call); if (r_!=-1 || errno!=(e)) { \
    printf("    WRONG line=%d rc=%ld errno=%d want=%d\n",__LINE__,r_,r_==-1?errno:0,(e)); bad=1; } } while (0)
static int bad;
static const char *const T="/tmp/bigfile", *const F="/tmp/bigfile/file";
static int with(const char *options) { return mount("none",T,"tmpfs",0,options); }
static int file(const char *p) { int f=open(p,O_RDWR|O_CREAT,0644); if (f<0) { printf("    no %s: %s\n",p,strerror(errno)); bad=1; } return f; }
static long blocks(int f) { struct stat s; return fstat(f,&s)?-1:(long)s.st_blocks; }
static long size(int f) { struct stat s; return fstat(f,&s)?-1:(long)s.st_size; }
static struct statfs use(void) { struct statfs s; memset(&s,0,sizeof s); if (statfs(T,&s)) { printf("    statfs: %s\n",strerror(errno)); bad=1; } return s; }
static long used(void) { struct statfs s=use(); return (long)(s.f_blocks-s.f_bfree); }
static long made(void) { struct statfs s=use(); return (long)(s.f_files-s.f_ffree); }
static long keep(int f,int mode,off_t off,off_t len) { return syscall(SYS_fallocate,f,mode,off,len); }
static char block[MiB];
static void paint(long n) { for (long i=0;i<MiB;i+=8) *(uint64_t*)(block+i)=(uint64_t)(n*MiB+i)*0x9E3779B97F4A7C15u|1; }
static int all_zero(const char *p,long n) { for (long i=0;i<n;i++) if (p[i]) return 0; return 1; }
static sigjmp_buf back;
static volatile int code;
static void caught(int s,siginfo_t *i,void *c) { (void)s;(void)c; code=i->si_code; siglongjmp(back,1); }
static int bus(volatile char *p,int write) { /* does touching it end in SIGBUS? */
    struct sigaction a={.sa_sigaction=caught,.sa_flags=SA_SIGINFO}, was;
    sigaction(SIGBUS,&a,&was);
    int hit=1; code=0;
    if (!sigsetjmp(back,1)) { if (write) *p=1; else (void)*p; hit=0; }
    sigaction(SIGBUS,&was,0);
    return hit;
}

static void usual(void) { /* half of the memory, and half as many inodes as there are pages */
    struct sysinfo m; IS(sysinfo(&m),0); IS(with(0),0);
    struct statfs s=use(); long half=(long)(m.totalram*m.mem_unit/P/2);
    IS(s.f_type,0x01021994); IS(s.f_bsize,P); IS(s.f_namelen,255); IS(s.f_bavail,s.f_bfree); IS(made(),1); IS(used(),0);
    if (labs((long)s.f_blocks-half)>64 || s.f_files!=s.f_blocks) { printf("    WRONG %ld blocks and %ld inodes, half of the memory is %ld\n",(long)s.f_blocks,(long)s.f_files,half); bad=1; }
    int f=(int)syscall(SYS_memfd_create,"m",0); IS(fstatfs(f,&s),0); IS(s.f_blocks,0); IS(s.f_files,0); /* one that belongs to nobody has no limit */
}
static void options(void) {
    char line[600]; struct stat s; int seen=0;
    IS(with("size=1m,nr_inodes=5,mode=0700,uid=1000,gid=1001"),0);
    IS(use().f_blocks,256); IS(use().f_files,5); IS(stat(T,&s),0); IS(s.st_mode,040700); IS(s.st_uid,1000); IS(s.st_gid,1001);
    FILE *f=fopen("/proc/mounts","r");
    while (f && fgets(line,sizeof line,f)) if (strstr(line," /tmp/bigfile tmpfs ")) { seen++; if (!strstr(line,"size=1024k") || !strstr(line,"nr_inodes=5") || !strstr(line,"mode=700") || !strstr(line,"uid=1000") || !strstr(line,"gid=1001")) { printf("    WRONG %s",line); bad=1; } }
    if (f) fclose(f);
    IS(seen,1); IS(umount(T),0);
    static const struct { const char *text; long pages; } good[]={{"size=65536",16},{"size=0x20000",32},{"size=64k",16},{"size=65537",17},{"nr_blocks=7",7},{"nr_blocks=1k",1024},{"size=0",0},{"size=2M,size=1M",256}};
    for (unsigned i=0;i<sizeof good/sizeof *good;i++) { if (with(good[i].text)) { printf("    WRONG %s: %s\n",good[i].text,strerror(errno)); bad=1; continue; } if ((long)use().f_blocks!=good[i].pages) { printf("    WRONG %s: %ld\n",good[i].text,(long)use().f_blocks); bad=1; } umount(T); }
    struct sysinfo m; sysinfo(&m); IS(with("size=25%"),0); { long q=(long)(m.totalram*m.mem_unit/P/4); CHECK(labs((long)use().f_blocks-q)<=64); } IS(umount(T),0);
    static const char *const none[]={"size=much","size=1m1","nr_inodes=x","mode=9","colour=red","size"};
    for (unsigned i=0;i<sizeof none/sizeof *none;i++) { errno=0; if (!with(none[i]) || errno!=EINVAL) { printf("    WRONG \"%s\": %s\n",none[i],strerror(errno)); bad=1; umount(T); } }
}
static void full(void) { /* what does not fit is not taken, and what goes makes room */
    IS(with("size=1m,nr_inodes=4"),0);
    int f=file(F); IS(write(f,block,MiB-5000),MiB-5000); IS(write(f,block,10000),5000); FAILS(write(f,block,1),ENOSPC); IS(size(f),MiB); IS(used(),256); IS(use().f_bfree,0);
    IS(pwrite(f,"over",4,100),4); IS(ftruncate(f,MiB/2),0); IS(used(),128); IS(pwrite(f,block,MiB,MiB/2),MiB/2);
    int g=file("/tmp/bigfile/b"); FAILS(write(g,"x",1),ENOSPC); IS(size(g),0); IS(used(),256);
    IS(link(F,"/tmp/bigfile/c"),0); IS(made(),4); FAILS(open("/tmp/bigfile/d",O_CREAT|O_WRONLY,0644),ENOSPC); FAILS(mkdir("/tmp/bigfile/d",0755),ENOSPC); FAILS(symlink("x","/tmp/bigfile/d"),ENOSPC); FAILS(link(F,"/tmp/bigfile/d"),ENOSPC);
    IS(unlink("/tmp/bigfile/c"),0); IS(made(),3); IS(rename(F,"/tmp/bigfile/b"),0); IS(made(),3); IS(close(g),0); IS(made(),2); IS(unlink("/tmp/bigfile/b"),0); IS(used(),256); IS(made(),2); IS(close(f),0); IS(used(),0); IS(made(),1);
}
static void other_limits(void) {
    IS(with("size=1m,nr_inodes=10"),0);
    int f=file(F); IS(write(f,block,MiB/2),MiB/2);
    IS(mount("none",T,0,MS_REMOUNT,"size=2m"),0); IS(use().f_blocks,512); IS(use().f_files,10); IS(pwrite(f,block,MiB,MiB/2),MiB);
    FAILS(mount("none",T,0,MS_REMOUNT,"size=1m"),EINVAL); IS(use().f_blocks,512); FAILS(mount("none",T,0,MS_REMOUNT,"nr_inodes=1"),EINVAL); IS(mount("none",T,0,MS_REMOUNT,"size=1536k,nr_inodes=2"),0); IS(use().f_bfree,0); IS(use().f_ffree,0);
    IS(mount("none",T,0,MS_REMOUNT,"size=0"),0); IS(use().f_blocks,0); IS(pwrite(f,block,MiB,2*MiB),MiB); FAILS(mount("none",T,0,MS_REMOUNT,"size=100m"),EINVAL);
}
static void holes(void) {
    IS(with(0),0);
    int f=file(F); char b[8192]; IS(ftruncate(f,300*MiB),0); IS(blocks(f),0); IS(used(),0);
    IS(pwrite(f,"here",4,200*MiB+10),4); IS(blocks(f),8); IS(pread(f,b,8192,200*MiB-4096),8192); CHECK(all_zero(b,4106) && !memcmp(b+4106,"here",4) && all_zero(b+4110,8192-4110));
    IS(lseek(f,0,SEEK_DATA),200*MiB); IS(lseek(f,0,SEEK_CUR),200*MiB); IS(lseek(f,200*MiB+3,SEEK_DATA),200*MiB+3); IS(lseek(f,200*MiB+3,SEEK_HOLE),200*MiB+P); IS(lseek(f,7,SEEK_HOLE),7);
    FAILS(lseek(f,200*MiB+P,SEEK_DATA),ENXIO); FAILS(lseek(f,300*MiB,SEEK_HOLE),ENXIO); FAILS(lseek(f,-1,SEEK_DATA),ENXIO);
    IS(pwrite(f,block,P,300*MiB-P),P); IS(lseek(f,300*MiB-1,SEEK_HOLE),300*MiB); IS(lseek(f,200*MiB+P,SEEK_DATA),300*MiB-P);
    char *m=mmap(0,300*MiB,PROT_READ|PROT_WRITE,MAP_SHARED,f,0); CHECK(m!=MAP_FAILED); if (m==MAP_FAILED) return;
    CHECK(!memcmp(m+200*MiB+10,"here",4)); CHECK(m[100*MiB]==0); IS(blocks(f),24); m[50*MiB]=5; IS(pread(f,b,2,50*MiB),2); IS(b[0],5); IS(blocks(f),32);
    IS(ftruncate(f,(1L<<62)),0); IS(pwrite(f,"far",3,(1L<<62)-3),3); IS(pread(f,b,10,(1L<<62)-3),3); CHECK(!memcmp(b,"far",3)); IS(blocks(f),40); IS(ftruncate(f,0),0); IS(used(),0);
}
static void large(void) { /* more than any piece of kernel memory: written, mapped, cut */
    IS(with("size=350m"),0);
    int f=file(F); static char got[MiB]; long n=300;
    for (long i=0;i<n;i++) { paint(i); if (write(f,block,MiB)!=MiB) { printf("    WRONG only %ld MiB: %s\n",i,strerror(errno)); bad=1; return; } }
    IS(size(f),n*MiB); IS(blocks(f),n*2048); IS(used(),n*256);
    char *m=mmap(0,(size_t)(n*MiB),PROT_READ|PROT_WRITE,MAP_SHARED,f,0); CHECK(m!=MAP_FAILED); if (m==MAP_FAILED) return;
    long wrong=0; for (long i=n-1;i>=0;i-=7) { paint(i); wrong+=memcmp(m+i*MiB,block,MiB)!=0; memset(m+i*MiB,(int)i|1,MiB); wrong+=pread(f,got,MiB,i*MiB)!=MiB || memcmp(m+i*MiB,got,MiB)!=0; }
    IS(wrong,0); IS(used(),n*256);
    m[0]='z'; IS(ftruncate(f,10),0); IS(used(),1); CHECK(m[0]=='z' && all_zero(m+10,P-10)); CHECK(bus(m+P,0) && code==BUS_ADRERR); m[20]=7; IS(ftruncate(f,3*P),0); CHECK(m[20]==0 && m[P]==0 && m[2*P]==0); IS(used(),3);
}
static void room_kept(void) {
    IS(with("size=4m"),0);
    int f=file(F), g=file("/tmp/bigfile/b"), p[2]; char b[16];
    IS(keep(f,0,0,2*MiB),0); IS(size(f),2*MiB); IS(blocks(f),4096); IS(used(),512); IS(pread(f,b,16,MiB),16); CHECK(all_zero(b,16));
    IS(keep(f,KEEP,2*MiB+5,P),0); IS(size(f),2*MiB); IS(blocks(f),4096+16); IS(ftruncate(f,2*MiB),0); IS(blocks(f),4096);
    FAILS(keep(f,0,0,64*MiB),ENOSPC); FAILS(keep(f,KEEP,0,1L<<62),ENOSPC); IS(size(f),2*MiB); IS(used(),512);
    long n=0; while (write(g,block,64*1024)==64*1024) n++; IS(n,32); IS(used(),1024); paint(1); IS(pwrite(f,block,MiB,MiB),MiB); IS(used(),1024); /* what was kept is still there */
    FAILS(keep(f,0,0,0),EINVAL); FAILS(keep(f,0,-1,5),EINVAL); FAILS(keep(f,0,5,-1),EINVAL); FAILS(keep(f,0,INT64_MAX-5,10),EFBIG); FAILS(keep(f,ZERO,0,P),EOPNOTSUPP); FAILS(keep(f,0x100,0,P),EOPNOTSUPP); FAILS(keep(f,PUNCH,0,P),EOPNOTSUPP); FAILS(keep(99,0,0,P),EBADF);
    int r=open(F,O_RDONLY); FAILS(keep(r,0,0,P),EBADF); IS(pipe(p),0); FAILS(keep(p[1],0,0,P),ESPIPE); int d=open(T,O_RDONLY); FAILS(keep(d,0,0,P),EBADF);
    struct stat was, now; stat(F,&was); IS(keep(f,0,0,P),0); stat(F,&now); CHECK(now.st_ctim.tv_sec!=was.st_ctim.tv_sec || now.st_ctim.tv_nsec!=was.st_ctim.tv_nsec);
}
static void taken_out(void) {
    IS(with("size=8m"),0);
    int f=file(F); char b[3*P]; memset(block,'x',MiB); IS(write(f,block,MiB),MiB);
    char *s=mmap(0,MiB,PROT_READ|PROT_WRITE,MAP_SHARED,f,0), *q=mmap(0,MiB,PROT_READ|PROT_WRITE,MAP_PRIVATE,f,0); CHECK(s!=MAP_FAILED && q!=MAP_FAILED);
    q[5*P]='q'; CHECK(q[6*P]=='x'); CHECK(s[5*P]=='x');
    IS(keep(f,KEEP|PUNCH,4*P+100,4*P),0); IS(size(f),MiB); IS(blocks(f),2048-24); IS(used(),256-3);
    IS(pread(f,b,3*P,4*P),3*P); CHECK(b[99]=='x' && all_zero(b+100,3*P-100)); IS(pread(f,b,P,8*P),P); CHECK(all_zero(b,100) && b[100]=='x');
    CHECK(s[4*P+99]=='x' && s[4*P+100]==0 && s[5*P]==0 && s[8*P+99]==0 && s[8*P+100]=='x');
    CHECK(q[5*P]=='q' && q[5*P+1]=='x'); CHECK(q[6*P]==0); /* a copy of one's own stays; what was only the file's does not */
    IS(ftruncate(f,3*P),0); IS(ftruncate(f,MiB),0); CHECK(q[5*P]==0 && s[5*P]==0); /* cut, it goes, too */
    IS(pwrite(f,block,MiB,0),MiB); long was=used();
    IS(madvise(s+10*P,5*P,MADV_REMOVE),0); IS(used(),was-5); CHECK(all_zero(s+10*P,5*P) && s[15*P]=='x'); 
    FAILS(madvise(q,P,MADV_REMOVE),EACCES); char *a=mmap(0,2*P,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0); FAILS(madvise(a,P,MADV_REMOVE),EINVAL);
    a=mmap(0,2*P,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0); a[0]=a[P]=9; IS(madvise(a,P,MADV_REMOVE),0); CHECK(a[0]==0 && a[P]==9);
    int r=open(F,O_RDONLY); a=mmap(0,P,PROT_READ,MAP_SHARED,r,0); FAILS(madvise(a,P,MADV_REMOVE),EACCES);
    IS(mlock(s+20*P,P),0); FAILS(madvise(s+20*P,P,MADV_REMOVE),EINVAL); IS(munlock(s+20*P,P),0);
    IS(keep(f,KEEP|PUNCH,0,1L<<60),0); IS(used(),0); IS(size(f),MiB);
    q[40*P]='q'; IS(keep(f,KEEP|PUNCH,0,1L<<60),0); IS(used(),0); CHECK(q[40*P]=='q'); /* the only one that has anything there */
    IS(ftruncate(f,P),0); CHECK(bus(q+40*P,0)); IS(ftruncate(f,MiB),0); CHECK(q[40*P]==0);
}
static void at_the_limit(void) { /* a page that cannot be had is SIGBUS */
    IS(with("size=64k"),0);
    int f=file(F); IS(ftruncate(f,MiB),0); char *m=mmap(0,MiB,PROT_READ|PROT_WRITE,MAP_SHARED,f,0); CHECK(m!=MAP_FAILED);
    for (int i=0;i<16;i++) CHECK(!bus(m+i*P,1));
    CHECK(bus(m+16*P,1) && code==BUS_ADRERR); CHECK(bus(m+17*P,0)); CHECK(!bus(m+3*P,1)); IS(keep(f,KEEP|PUNCH,0,P),0); CHECK(!bus(m+16*P,1)); IS(used(),16);
}
static void removed(void) { /* a file that is mapped is there, name or not */
    IS(with("size=1m,nr_inodes=3"),0);
    int f=file(F); IS(write(f,block,10*P),10*P); char *m=mmap(0,10*P,PROT_READ|PROT_WRITE,MAP_SHARED,f,0); CHECK(m!=MAP_FAILED); IS(close(f),0);
    IS(unlink(F),0); IS(used(),10); IS(made(),2); m[3*P]='m'; f=file(F); IS(made(),3); FAILS(open("/tmp/bigfile/c",O_CREAT|O_WRONLY,0644),ENOSPC); IS(close(f),0); IS(unlink(F),0);
    FAILS(umount(T),EBUSY); IS(m[3*P],'m'); IS(munmap(m,10*P),0); IS(used(),0); IS(made(),1); IS(umount(T),0);
}
static void when(void) { /* to the nanosecond, and by the clock that date(1) sets */
    IS(with(0),0);
    struct stat a, b; struct timespec t[2]={{1234567890,123456789},{-5,999999999}}, now; int f=file(F);
    IS(futimens(f,t),0); IS(fstat(f,&a),0); IS(a.st_atim.tv_sec,1234567890); IS(a.st_atim.tv_nsec,123456789); IS(a.st_mtim.tv_sec,-5); IS(a.st_mtim.tv_nsec,999999999);
    IS(write(f,"x",1),1); IS(fstat(f,&a),0); IS(write(f,"x",1),1); IS(fstat(f,&b),0); CHECK(a.st_mtim.tv_nsec!=b.st_mtim.tv_nsec || a.st_mtim.tv_sec!=b.st_mtim.tv_sec);
    IS(stat(T,&a),0); IS(a.st_size,60); usleep(2000); IS(mkdir("/tmp/bigfile/d",0755),0); IS(stat(T,&b),0); IS(b.st_size,80); IS(b.st_nlink,3); CHECK(a.st_mtim.tv_nsec!=b.st_mtim.tv_nsec); IS(rmdir("/tmp/bigfile/d"),0); IS(stat(T,&a),0); CHECK(a.st_mtim.tv_nsec!=b.st_mtim.tv_nsec); IS(a.st_nlink,2);
    struct timeval was, then; gettimeofday(&was,0); then=was; then.tv_sec+=100000; IS(settimeofday(&then,0),0);
    IS(write(f,"y",1),1); IS(fstat(f,&a),0); int g=open("/bigfile.d",O_CREAT|O_WRONLY,0644); IS(write(g,"y",1),1); IS(fstat(g,&b),0); IS(futimens(f,0),0); struct stat c; IS(fstat(f,&c),0);
    clock_gettime(CLOCK_REALTIME,&now); now.tv_sec-=100000; struct timeval again={now.tv_sec,now.tv_nsec/1000}; IS(settimeofday(&again,0),0);
    now.tv_sec+=100000; CHECK(labs(a.st_mtim.tv_sec-now.tv_sec)<=2); CHECK(labs(b.st_mtim.tv_sec-now.tv_sec)<=2); CHECK(labs(c.st_mtim.tv_sec-now.tv_sec)<=2); IS(unlink("/bigfile.d"),0); close(g);
}
static void on_the_disk(void) { /* which keeps no room and has no holes that it tells of (ext2) */
    int f=open("/bigfile.d",O_CREAT|O_RDWR|O_TRUNC,0644); CHECK(f>=0); IS(unlink("/bigfile.d"),0); IS(write(f,block,10000),10000);
    FAILS(keep(f,KEEP,0,P),EOPNOTSUPP); FAILS(keep(f,KEEP|PUNCH,0,P),EOPNOTSUPP); char b[8]; IS(pread(f,b,8,0),8); CHECK(!memcmp(b,block,8));
    IS(lseek(f,5,SEEK_DATA),5); IS(lseek(f,5,SEEK_HOLE),10000); FAILS(lseek(f,10000,SEEK_DATA),ENXIO);
    char *m=mmap(0,P,PROT_READ|PROT_WRITE,MAP_SHARED,f,0); CHECK(m!=MAP_FAILED); FAILS(madvise(m,P,MADV_REMOVE),EOPNOTSUPP); close(f);
}
static void given_back(void) { /* all of it, ten times */
    struct sysinfo a, b; long most=0;
    for (int round=0;round<11;round++) {
        if (round==1) sysinfo(&a);
        IS(with(0),0);
        int f=file(F); IS(keep(f,0,0,40*MiB),0); char *m=mmap(0,50*MiB,PROT_READ|PROT_WRITE,round&1?MAP_SHARED:MAP_PRIVATE,f,0); for (long i=0;i<40*MiB;i+=64*P) m[i]=1;
        for (int i=0;i<300;i++) { char n[60]; snprintf(n,sizeof n,"%s/%d",T,i); int g=open(n,O_CREAT|O_WRONLY,0600); if (g<0 || write(g,n,60)!=60) { bad=1; break; } close(g); }
        if (round==5) { sysinfo(&b); most=(long)((a.freeram-b.freeram)*b.mem_unit/MiB); }
        if (round%3) IS(unlink(F),0); 
        close(f); if (round%2) FAILS(umount(T),EBUSY); IS(munmap(m,50*MiB),0); IS(umount(T),0);
    }
    sysinfo(&b); long less=(long)((int64_t)(a.freeram-b.freeram)*b.mem_unit/1024);
    if (most<38) { printf("    WRONG only %ld MiB were in use\n",most); bad=1; }
    if (less>1024) { printf("    WRONG %ld KiB have not come back\n",less); bad=1; }
}

static const struct { const char *name; void (*f)(void); } all[]={
    {"as much as is usual",usual},{"options",options},{"full",full},{"other limits",other_limits},{"holes",holes},{"large",large},{"room kept",room_kept},{"taken out",taken_out},
    {"at the limit",at_the_limit},{"removed",removed},{"when",when},{"on the disk",on_the_disk},{"given back",given_back}};
int main(int c,char **v) {
    setvbuf(stdout,0,_IOLBF,0); umask(022);
    int wrong=0, ran=0;
    mkdir(T,0755); paint(0);
    for (unsigned k=0;k<sizeof all/sizeof *all;k++) {
        if (c>1 && !strstr(all[k].name,v[1])) continue;
        pid_t pid=fork();
        if (!pid) {
            alarm(120);
            if (unshare(CLONE_NEWNS) || mount("none","/",0,MS_REC|MS_PRIVATE,0)) { printf("    no namespace of mounts: %s\n",strerror(errno)); _exit(1); }
            all[k].f(); fflush(stdout); _exit(bad);
        }
        int st=0; waitpid(pid,&st,0);
        if (WIFSIGNALED(st)) printf("    WRONG ended by signal %d\n",WTERMSIG(st));
        printf("  %-24s %s\n",all[k].name,st?"WRONG":"ok"); wrong+=!!st; ran++;
    }
    rmdir(T);
    printf("BIGFILE %s cases=%d wrong=%d\n",wrong?"FAIL":"PASS",ran,wrong);
    return wrong!=0;
}
