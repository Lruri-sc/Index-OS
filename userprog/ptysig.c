// pty input line discipline (termios ISIG). sr_master_write used to copy every
// byte from the master straight into the slave ring, so a Ctrl-C typed in an SSH
// session arrived at the shell as a literal 0x03 and NO SIGINT was ever raised:
// the pty's fg_pgid was maintained by TIOCSPGRP but nothing read it. `sleep 30`
// and any runaway program were uninterruptible over SSH, and Ctrl-Z did nothing.
//
// This test puts ITSELF in the pty's foreground process group, writes
// "ab" <Ctrl-C> "cd" to the master, and checks all three properties at once:
//   1. the data runs around the control byte still reach the slave intact
//   2. the control byte is CONSUMED (the slave must read "abcd", not "ab\x03cd")
//   3. SIGINT is raised on the foreground pgrp
// Then Ctrl-Z (VSUSP) must likewise raise SIGTSTP. Handlers are installed for
// both, so the default terminate/stop actions never fire.
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t got_int = 0;
static volatile sig_atomic_t got_tstp = 0;
static void on_int(int s)  { (void)s; got_int = 1; }
static void on_tstp(int s) { (void)s; got_tstp = 1; }

static void settle(void) { struct timespec ts = {0, 20 * 1000 * 1000}; nanosleep(&ts, 0); }

static int test(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_int;  sigaction(SIGINT,  &sa, 0);
    sa.sa_handler = on_tstp; sigaction(SIGTSTP, &sa, 0);

    // Begin a session of our OWN. The line discipline kill_pgrp's this pty's
    // foreground group -- if we stayed in the invoking shell's pgrp (a
    // non-interactive sh does not put each command in its own group), the Ctrl-Z
    // below would job-stop the SHELL too, which is correct kernel behaviour and a
    // broken test. And only who sits at a terminal says which group is in front.
    if (setsid() < 0) { printf("PTYSIG FAIL setsid\n"); return 1; }

    int m = posix_openpt(O_RDWR | O_NOCTTY);
    if (m < 0) { printf("PTYSIG FAIL openpt\n"); return 1; }
    grantpt(m); unlockpt(m);
    char *sn = ptsname(m);
    if (!sn) { printf("PTYSIG FAIL ptsname\n"); return 1; }
    int s = open(sn, O_RDWR | O_NOCTTY);
    if (s < 0) { printf("PTYSIG FAIL open slave\n"); return 1; }
    if (ioctl(s, TIOCSCTTY, 0) != 0) { printf("PTYSIG FAIL TIOCSCTTY\n"); return 1; }

    // ISIG on (that is what we are testing); ICANON/ECHO off so the slave read
    // below returns without waiting for a newline. NOFLSH: what was typed before
    // the key stays (without it Linux drops that; the test `ttyjobs` looks at it).
    struct termios t;
    if (tcgetattr(s, &t) != 0) { printf("PTYSIG FAIL tcgetattr\n"); return 1; }
    t.c_lflag |= ISIG | NOFLSH;
    t.c_lflag &= (unsigned)~(ICANON | ECHO);
    t.c_cc[VINTR] = 3;
    t.c_cc[VSUSP] = 26;
    if (tcsetattr(s, TCSANOW, &t) != 0) { printf("PTYSIG FAIL tcsetattr\n"); return 1; }

    // Become this pty's foreground process group, so the line discipline's
    // kill_pgrp lands on us.
    if (tcsetpgrp(s, getpgrp()) != 0) { printf("PTYSIG FAIL tcsetpgrp\n"); return 1; }

    const char in[] = { 'a', 'b', 3, 'c', 'd' };
    long w = write(m, in, sizeof in);
    if (w != (long)sizeof in) { printf("PTYSIG FAIL master write=%ld\n", w); return 1; }
    settle();

    char out[8];
    int n = 0;
    for (int tries = 0; tries < 50 && n < 4; ++tries) {
        long r = read(s, out + n, (size_t)(4 - n));
        if (r > 0) n += (int)r; else settle();
    }
    out[n < 0 ? 0 : n] = 0;
    if (n != 4 || memcmp(out, "abcd", 4) != 0) {
        printf("PTYSIG FAIL data: %d bytes '%s' want 'abcd'\n", n, out);
        return 1;
    }
    for (int tries = 0; tries < 50 && !got_int; ++tries) settle();
    if (!got_int) { printf("PTYSIG FAIL VINTR raised no SIGINT\n"); return 1; }

    const char z[] = { 26 };
    if (write(m, z, 1) != 1) { printf("PTYSIG FAIL master write2\n"); return 1; }
    for (int tries = 0; tries < 50 && !got_tstp; ++tries) settle();
    if (!got_tstp) { printf("PTYSIG FAIL VSUSP raised no SIGTSTP\n"); return 1; }

    printf("PTYSIG PASS\n");
    return 0;
}

// (In a child: the head of a process group cannot begin a session.)
int main(void) {
    fflush(stdout);
    pid_t c = fork();
    if (c == 0) { int bad = test(); fflush(stdout); _exit(bad); }
    int st = -1;
    if (c < 0 || waitpid(c, &st, 0) != c || !WIFEXITED(st)) { printf("PTYSIG FAIL child status %x\n", st); return 1; }
    return WEXITSTATUS(st);
}
