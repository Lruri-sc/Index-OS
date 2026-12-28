/* Sparse ext2 files. Exercise both words of i_size, including the limit of
 * the indirect tree. Leave the first inode on the disposable disk for the
 * harness's independent e2fsck check. Success marker: LARGEFILE PASS. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define GIB (1LL << 30)
#define HIGH (5 * GIB)
#define CHECK(c, ...) do { if (!(c)) { printf("    line %d: ", __LINE__); \
    printf(__VA_ARGS__); putchar('\n'); return 1; } } while (0)
#define EXPECT_ERR(expr, err) do { errno=0; long res=(expr); int e=errno; \
    CHECK(res == -1 && e == (err), "%s returned %ld errno=%d, want %d", #expr, res, e, (err)); } while (0)
static char path[64];
static int fresh(void) {
    return open(path, O_CREAT|O_EXCL|O_RDWR, 0600);
}
static off_t size_at(int fd) {
    struct stat st;
    return fstat(fd,&st) ? -1 : st.st_size;
}
static int bytes(int fd, off_t at, const char *expected, size_t n) {
    char buf[16];
    return n <= sizeof buf && pread(fd,buf,n,at) == (ssize_t)n && !memcmp(buf,expected,n);
}
static int sparse(void) {
    int fd=fresh();
    CHECK(fd>=0 && lseek(fd,HIGH,SEEK_SET)==HIGH,"seek errno=%d",errno);
    long w=write(fd,"z",1);
    struct stat a={0}, b={0}, c={0};
    CHECK(!fstat(fd,&a) && !stat(path,&b) && !lstat(path,&c),"stat errno=%d",errno);
    printf("    5 GiB + one byte: write=%ld sizes=%lld/%lld/%lld sectors=%lld\n",
           w,(long long)a.st_size,(long long)b.st_size,(long long)c.st_size,(long long)a.st_blocks);
    CHECK(w==1 && a.st_size==HIGH+1 && b.st_size==a.st_size && c.st_size==a.st_size,"size mismatch");
    CHECK(a.st_blocks>0 && a.st_blocks<2048 && b.st_blocks==a.st_blocks && c.st_blocks==a.st_blocks,
          "sparse allocation count");
    CHECK(lseek(fd,0,SEEK_CUR)==HIGH+1 && lseek(fd,-1,SEEK_END)==HIGH,"cursor");
    char z;
    CHECK(read(fd,&z,1)==1 && z=='z' && read(fd,&z,1)==0,"tail");
    CHECK(bytes(fd,GIB,"\0",1) && bytes(fd,HIGH-1,"\0z",2),"hole or high byte");
    close(fd);
    fd=open(path,O_RDONLY);
    CHECK(fd>=0 && bytes(fd,HIGH,"z",1),"reopen");
    const char *m=mmap(NULL,4096,PROT_READ,MAP_PRIVATE,fd,HIGH);
    CHECK(m!=MAP_FAILED && m[0]=='z',"mapped high page");
    munmap((void *)m,4096);
    return 0;
}
static int vectors(void) {
    int fd=fresh();
    const off_t edge=4*GIB;
    struct iovec v[]={{"ab",2},{"cd",2}};
    CHECK(fd>=0 && pwritev(fd,v,2,edge-2)==4,"writev errno=%d",errno);
    CHECK(size_at(fd)==edge+2 && lseek(fd,0,SEEK_CUR)==0,"size=%lld or position",(long long)size_at(fd));
    char a[2],b[2];
    struct iovec in[]={{a,2},{b,2}};
    CHECK(preadv(fd,in,2,edge-2)==4 && !memcmp(a,"ab",2) && !memcmp(b,"cd",2),"read across 4 GiB");
    CHECK(pwrite(fd,"L",1,0)==1 && size_at(fd)==edge+2,"low overwrite shrank file");
    int app=open(path,O_WRONLY|O_APPEND);
    CHECK(app>=0 && write(app,"e",1)==1 && lseek(app,0,SEEK_CUR)==edge+3,"append errno=%d",errno);
    CHECK(!unlink(path) && pwrite(app,"f",1,0)==1 && lseek(app,0,SEEK_CUR)==edge+3,"unnamed append");
    CHECK(size_at(fd)==edge+4 && bytes(fd,edge-2,"abcdef",6) && bytes(fd,0,"L",1),"alias or append");
    return 0;
}
static int resize(void) {
    int fd=fresh();
    CHECK(fd>=0 && !ftruncate(fd,HIGH+19) && size_at(fd)==HIGH+19,"extend=%lld",(long long)size_at(fd));
    CHECK(bytes(fd,HIGH,"\0",1) && pwrite(fd,"abc",3,HIGH)==3,"sparse extension");
    CHECK(!truncate(path,HIGH+1) && !ftruncate(fd,HIGH+3) && bytes(fd,HIGH,"a\0\0",3),"partial tail");
    CHECK(!ftruncate(fd,4*GIB-1) && size_at(fd)==4*GIB-1,"shrink to 32-bit boundary");
    struct stat st;
    CHECK(!fstat(fd,&st) && st.st_blocks==0,"triple-indirect tables still attached");
    CHECK(!fallocate(fd,0,HIGH,3) && size_at(fd)==HIGH+3 && bytes(fd,HIGH,"\0\0\0",3),"regrow");
    CHECK(!truncate(path,2) && size_at(fd)==2,"high word survived shrink");
    return 0;
}
static int empty(void) {
    int fd=fresh();
    CHECK(fd>=0 && write(fd,"ok",2)==2 && lseek(fd,HIGH,SEEK_SET)==HIGH,"prepare");
    CHECK(write(fd,"",0)==0 && size_at(fd)==2 && lseek(fd,0,SEEK_CUR)==HIGH,
          "empty write grew file to %lld",(long long)size_at(fd));
    CHECK(pwrite(fd,"",0,HIGH)==0 && size_at(fd)==2,"empty pwrite grew file");
    EXPECT_ERR(ftruncate(fd,-1),EINVAL);
    EXPECT_ERR(truncate(path,-1),EINVAL);
    EXPECT_ERR(fallocate(fd,0,-1,3),EINVAL);
    EXPECT_ERR(fallocate(fd,0,1,0),EINVAL);
    EXPECT_ERR(fallocate(fd,0,0x7fffffffffffffffLL,2),EFBIG);
    EXPECT_ERR(pwrite(fd,"z",1,-1),EINVAL);
    EXPECT_ERR(pread(fd,path,1,-1),EINVAL);
    CHECK(size_at(fd)==2 && bytes(fd,0,"ok",2),"bad length changed contents");
    return 0;
}
static volatile sig_atomic_t hits;
static void caught(int s) { (void)s; ++hits; }
static int limits(void) {
    int fd=fresh();
    struct sigaction sa={0}; sa.sa_handler=caught;
    CHECK(fd>=0 && !sigaction(SIGXFSZ,&sa,NULL) && write(fd,"A",1)==1,"prepare");
    /* If narrowed to a 32-bit logical block, this write hits block zero. */
    const off_t far=1LL<<44;
    long w=pwrite(fd,"B",1,far); int e=errno;
    printf("    16 TiB: write=%ld errno=%d size=%lld first intact=%d signals=%d\n",
           w,e,(long long)size_at(fd),bytes(fd,0,"A",1),(int)hits);
    CHECK(w==-1 && e==EFBIG && !hits && bytes(fd,0,"A",1),"out of range");
    struct iovec v={"Z",1};
    EXPECT_ERR(pwritev(fd,&v,1,far),EFBIG);
    EXPECT_ERR(ftruncate(fd,far),EFBIG);
    EXPECT_ERR(truncate(path,far),EFBIG);
    EXPECT_ERR(fallocate(fd,0,far,1),EFBIG);
    CHECK(size_at(fd)==1 && !hits,"bad growth changed size or raised signal");
    struct rlimit lim={HIGH,RLIM_INFINITY};
    CHECK(!setrlimit(RLIMIT_FSIZE,&lim),"rlimit errno=%d",errno);
    CHECK(pwrite(fd,"xy",2,HIGH-1)==1 && size_at(fd)==HIGH && !hits,"limit prefix");
    EXPECT_ERR(pwrite(fd,"z",1,HIGH),EFBIG);
    CHECK(hits==1 && bytes(fd,HIGH-1,"x",1),"limit signal or prefix");
    return 0;
}
static int lastblock(void) {
    int fd=fresh();
    struct statfs fs;
    CHECK(fd>=0 && !fstatfs(fd,&fs),"statfs errno=%d",errno);
    /* 1/2 KiB volumes fit the entire tree within i_blocks. */
    CHECK(fs.f_bsize==1024 || fs.f_bsize==2048 || fs.f_bsize==4096,"block size %ld",(long)fs.f_bsize);
    const off_t n=fs.f_bsize/4;
    off_t end=(12+n+n*n+n*n*n)*fs.f_bsize;
    if (fs.f_bsize==4096) {
        const off_t blocks=0xffffffffLL/8;
        const off_t left=blocks-12-n-n*n;
        end=(blocks-3-n-(left+n-1)/n-(left+n*n-1)/(n*n))*fs.f_bsize;
    }
    CHECK(lseek(fd,end-1,SEEK_SET)==end-1,"seek");
    CHECK(write(fd,"xy",2)==1 && size_at(fd)==end && bytes(fd,end-1,"x",1),"last byte size=%lld",(long long)size_at(fd));
    EXPECT_ERR(write(fd,"z",1),EFBIG);
    struct iovec v={"Z",1};
    EXPECT_ERR(writev(fd,&v,1),EFBIG);
    EXPECT_ERR(lseek(fd,1,SEEK_END),EINVAL);
    CHECK(lseek(fd,0,SEEK_CUR)==end && !ftruncate(fd,0),"size/cursor");
    struct stat st;
    CHECK(!fstat(fd,&st) && !st.st_size && !st.st_blocks,"released");
    return 0;
}
int main(void) {
    setvbuf(stdout,NULL,_IONBF,0);
    static const struct { const char *name; int (*run)(void); } cases[]={
        {"sparse",sparse},{"vectors",vectors},{"resize",resize},
        {"empty",empty},{"limits",limits},{"last block",lastblock}
    };
    int failures=0;
    const int count=(int)(sizeof cases/sizeof *cases);
    for (int i=0;i<count;++i) {
        snprintf(path,sizeof path,"/largefile.%d.%d",(int)getpid(),i);
        pid_t c=fork();
        if (!c) { alarm(90); _exit(cases[i].run()); }
        int st=-1;
        int ok=c>0 && waitpid(c,&st,0)==c && WIFEXITED(st) && WEXITSTATUS(st)==0;
        printf("  %s: %s status=%x\n",cases[i].name,ok?"ok":"WRONG",st);
        failures+=!ok;
        if (i!=0) unlink(path);
    }
    printf("LARGEFILE %s cases=%d failures=%d\n",failures?"FAIL":"PASS",count,failures);
    return failures!=0;
}
