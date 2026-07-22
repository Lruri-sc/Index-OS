// AF_UNIX SOCK_DGRAM torn-frame regression test.
// Exercises inc_sendto/inc_recvfrom (imaginary_number_channel.cpp): queues several
// back-to-back datagrams into the shared rx ring BEFORE receiving any, then reads
// them one at a time and checks that (a) message boundaries are preserved, (b) each
// payload arrives intact with no cross-datagram contamination, and (c) rx_avail
// never underflows (which used to make the socket permanently "readable").
#include <sys/socket.h>
#include <sys/un.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>
#include <errno.h>

static int fails = 0;

static void bind_path(int fd, const char *p) {
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, p, sizeof a.sun_path - 1);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) {
        printf("BIND-FAIL %s errno=%d\n", p, errno);
        fails++;
    }
}

int main(void) {
    int srv = socket(AF_UNIX, SOCK_DGRAM, 0);
    int cli = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (srv < 0 || cli < 0) { printf("AFUNIXDG SOCKET-FAIL\n"); return 1; }

    unlink("/tmp/dg_srv"); unlink("/tmp/dg_cli");
    bind_path(srv, "/tmp/dg_srv");
    bind_path(cli, "/tmp/dg_cli");

    struct sockaddr_un to;
    memset(&to, 0, sizeof to);
    to.sun_family = AF_UNIX;
    strcpy(to.sun_path, "/tmp/dg_srv");

    // Sizes chosen to include boundaries: empty, single byte, mid, max (1024).
    const int sizes[] = {0, 1, 100, 1024, 512};
    const int N = (int)(sizeof sizes / sizeof sizes[0]);
    unsigned char buf[2048];

    // Phase 1: queue ALL N datagrams back-to-back (fills the ring with multiple
    // frames), each filled with a distinct byte so cross-frame bleed is visible.
    for (int i = 0; i < N; ++i) {
        for (int j = 0; j < sizes[i]; ++j) buf[j] = (unsigned char)(0x41 + i);
        ssize_t s = sendto(cli, buf, sizes[i], 0,
                           (struct sockaddr *)&to, sizeof to);
        if (s != sizes[i]) {
            printf("SEND-FAIL i=%d want=%d got=%zd errno=%d\n", i, sizes[i], s, errno);
            fails++;
        }
    }

    // Phase 2: drain them one at a time; each recv must be a WHOLE, correct frame.
    for (int i = 0; i < N; ++i) {
        struct sockaddr_un from;
        socklen_t fl = sizeof from;
        memset(&from, 0, sizeof from);
        memset(buf, 0xEE, sizeof buf);
        ssize_t r = recvfrom(srv, buf, sizeof buf, 0,
                             (struct sockaddr *)&from, &fl);
        if (r != sizes[i]) {
            printf("RECV-LEN-FAIL i=%d want=%d got=%zd errno=%d\n", i, sizes[i], r, errno);
            fails++;
            continue;
        }
        int bad = 0;
        for (int j = 0; j < sizes[i]; ++j)
            if (buf[j] != (unsigned char)(0x41 + i)) { bad = 1; break; }
        if (bad) { printf("RECV-DATA-FAIL i=%d contaminated\n", i); fails++; }
        if (from.sun_family == AF_UNIX && strcmp(from.sun_path, "/tmp/dg_cli") != 0) {
            printf("RECV-SRC-FAIL i=%d path='%s'\n", i, from.sun_path);
            fails++;
        }
    }

    // Phase 3: single send/recv round-trips (steady-state path).
    for (int i = 0; i < 8; ++i) {
        unsigned char one = (unsigned char)(0x30 + i);
        sendto(cli, &one, 1, 0, (struct sockaddr *)&to, sizeof to);
        unsigned char got = 0;
        ssize_t r = recvfrom(srv, &got, 1, 0, NULL, NULL);
        if (r != 1 || got != one) {
            printf("RTT-FAIL i=%d r=%zd got=%02x\n", i, r, got);
            fails++;
        }
    }

    if (fails == 0) printf("AFUNIXDG PASS\n");
    else printf("AFUNIXDG FAIL count=%d\n", fails);
    return fails == 0 ? 0 : 1;
}
