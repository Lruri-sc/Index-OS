// TLS milestone 1: a self-contained TLS 1.2/1.3 handshake over loopback. A forked
// server and client each build an OpenSSL context (the same libssl/libcrypto that
// OpenSSH already links on Index), complete a real handshake on 127.0.0.1 with an
// embedded self-signed EC cert, and exchange PING/PONG through the encrypted
// channel. Proves the full TLS record + handshake + ECDHE/AEAD crypto path runs
// at EL0 -- no external network needed. (Client uses VERIFY_NONE: this tests the
// TLS protocol + crypto, not PKI trust, so cert validity dates don't matter.)
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <signal.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

static const char CERT_PEM[] =
"-----BEGIN CERTIFICATE-----\n"
"MIIBiTCCAS+gAwIBAgIUEl2HAaaaISZnkut3LkwPy7Ey8FYwCgYIKoZIzj0EAwIw\n"
"GTEXMBUGA1UEAwwOaW5kZXgtdGxzLXRlc3QwIBcNMjYwNzE2MTc0MDIxWhgPMjEy\n"
"NjA2MjIxNzQwMjFaMBkxFzAVBgNVBAMMDmluZGV4LXRscy10ZXN0MFkwEwYHKoZI\n"
"zj0CAQYIKoZIzj0DAQcDQgAENaKBAyUqho88cM6mC1wicpS0xQ6fmmTm08Ll8Pob\n"
"WkBIzMVx7xbi/eI/plXMBPBohzn+iSXL0jUAl+cKmmiB46NTMFEwHQYDVR0OBBYE\n"
"FNlmfcjNEAHIdTc6FTmfoPHXsODAMB8GA1UdIwQYMBaAFNlmfcjNEAHIdTc6FTmf\n"
"oPHXsODAMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhAJ4+f6M6\n"
"3D/+ql0dtHrwgmPN/5ukSeaBAQGjYpDltR+cAiBXi9CK6csgcGBG1bLWjnyRBIYT\n"
"ZwynvSrXlf2mG3iGyA==\n"
"-----END CERTIFICATE-----\n";

static const char KEY_PEM[] =
"-----BEGIN PRIVATE KEY-----\n"
"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQguCjtsdS65pHFrzaX\n"
"5M8F5B+1cOaN9swdWpLz5PcgsqmhRANCAAQ1ooEDJSqGjzxwzqYLXCJylLTFDp+a\n"
"ZObTwuXw+htaQEjMxXHvFuL94j+mVcwE8GiHOf6JJcvSNQCX5wqaaIHj\n"
"-----END PRIVATE KEY-----\n";

#define PORT 44300

static int load_keypair(SSL_CTX *ctx) {
    BIO *cb = BIO_new_mem_buf(CERT_PEM, -1);
    X509 *cert = PEM_read_bio_X509(cb, NULL, NULL, NULL);
    BIO_free(cb);
    BIO *kb = BIO_new_mem_buf(KEY_PEM, -1);
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(kb, NULL, NULL, NULL);
    BIO_free(kb);
    if (cert == NULL || pkey == NULL) return -1;
    if (SSL_CTX_use_certificate(ctx, cert) != 1) return -1;
    if (SSL_CTX_use_PrivateKey(ctx, pkey) != 1) return -1;
    return 0;
}

static int run_server(int listenfd) {
    struct sockaddr_in ca; socklen_t cl = sizeof ca;
    int fd = accept(listenfd, (struct sockaddr *)&ca, &cl);
    if (fd < 0) { printf("TLS FAIL server accept\n"); return 1; }
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL || load_keypair(ctx) != 0) { printf("TLS FAIL server ctx/cert\n"); return 1; }
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    if (SSL_accept(ssl) != 1) { printf("TLS FAIL SSL_accept err=%lu\n", ERR_peek_last_error()); return 1; }
    char buf[16] = {0};
    int n = SSL_read(ssl, buf, sizeof buf - 1);
    if (n <= 0 || strcmp(buf, "PING") != 0) { printf("TLS FAIL server read='%s'\n", buf); return 1; }
    if (SSL_write(ssl, "PONG", 4) != 4) { printf("TLS FAIL server write\n"); return 1; }
    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);
    return 0;
}

static int run_client(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa; memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET; sa.sin_port = htons(PORT);
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    for (int tries = 0; connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0; ++tries) {
        if (tries > 50) { printf("TLS FAIL client connect\n"); return 1; }
        usleep(50000);
    }
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) { printf("TLS FAIL client ctx\n"); return 1; }
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) != 1) { printf("TLS FAIL SSL_connect err=%lu\n", ERR_peek_last_error()); return 1; }
    if (SSL_write(ssl, "PING", 4) != 4) { printf("TLS FAIL client write\n"); return 1; }
    char buf[16] = {0};
    int n = SSL_read(ssl, buf, sizeof buf - 1);
    if (n <= 0 || strcmp(buf, "PONG") != 0) { printf("TLS FAIL client read='%s'\n", buf); return 1; }
    printf("TLS PASS (%s handshake over 127.0.0.1, cipher %s, PING/PONG through TLS)\n",
           SSL_get_version(ssl), SSL_get_cipher(ssl));
    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);
    return 0;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    int lf = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1; setsockopt(lf, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa; memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET; sa.sin_port = htons(PORT);
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    if (bind(lf, (struct sockaddr *)&sa, sizeof sa) != 0) { printf("TLS FAIL bind\n"); return 1; }
    if (listen(lf, 1) != 0) { printf("TLS FAIL listen\n"); return 1; }

    pid_t pid = fork();
    if (pid < 0) { printf("TLS FAIL fork\n"); return 1; }
    if (pid == 0) { _exit(run_client()); }

    int srv = run_server(lf);
    close(lf);
    int st = 0; waitpid(pid, &st, 0);
    int cli = (WIFEXITED(st) ? WEXITSTATUS(st) : 1);
    return (srv == 0 && cli == 0) ? 0 : 1;
}
