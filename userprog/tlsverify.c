// TLS milestone 2: PKI trust-path validation on loopback -- cert-chain building,
// issuer-signature verification, trust-anchor matching, and SAN hostname check
// (M1 tested only the crypto with VERIFY_NONE). Zero kernel changes: pure userspace
// over already-working socket/fork/getrandom/gettimeofday, same vendored OpenSSL as
// tlstest. Three scenarios prove the check is real, not a no-op:
//   S1 GOOD    server=CA-signed leaf (SAN index.local); client trusts the CA and
//              verifies host "index.local"       -> handshake OK, X509_V_OK.
//   S2 BADCA   server=untrusted self-signed cert  -> client rejects (verify error).
//   S3 BADHOST server=leaf, client verifies "wrong.example" -> HOSTNAME_MISMATCH.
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
#include <openssl/x509v3.h>

static const char CA_CERT_PEM[] =
"-----BEGIN CERTIFICATE-----\n"
"MIIBoTCCAUegAwIBAgIUW153g3f41+a0YWDFQEXYZSH25zkwCgYIKoZIzj0EAwIw\n"
"HTEbMBkGA1UEAwwSSW5kZXggVGVzdCBSb290IENBMCAXDTI2MDcxNzIzMjkyOFoY\n"
"DzIxMjYwNjIzMjMyOTI4WjAdMRswGQYDVQQDDBJJbmRleCBUZXN0IFJvb3QgQ0Ew\n"
"WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQwI/ME+KrZqkPKePdzQZl1Wtxf+cmB\n"
"yoxOyiE/4/MjehRrvNXor4VdRopxj/BzEoAaSEMKbBUk3zcfpvrK48I2o2MwYTAd\n"
"BgNVHQ4EFgQUEL/gWaByDHPpuzi9p05FhfE+kTowHwYDVR0jBBgwFoAUEL/gWaBy\n"
"DHPpuzi9p05FhfE+kTowDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAgQw\n"
"CgYIKoZIzj0EAwIDSAAwRQIhAK6FHcDyJ0SrMMz4vMR1oJ9BJ4fRdgdtrRF3SQyI\n"
"DROIAiAqJJ0H1R+10Ievth5y9i4CPm/5BeqIB331V+mUcBD/jw==\n"
"-----END CERTIFICATE-----\n";
static const char LEAF_CERT_PEM[] =
"-----BEGIN CERTIFICATE-----\n"
"MIIBwzCCAWmgAwIBAgIUDdpiXp2qf/80vIgTsvSgI30jpHEwCgYIKoZIzj0EAwIw\n"
"HTEbMBkGA1UEAwwSSW5kZXggVGVzdCBSb290IENBMCAXDTI2MDcxNzIzMjkyOFoY\n"
"DzIxMjYwNjIzMjMyOTI4WjAWMRQwEgYDVQQDDAtpbmRleC5sb2NhbDBZMBMGByqG\n"
"SM49AgEGCCqGSM49AwEHA0IABHnptfH70qZJBbiuHCSpKzKlrHsemJlnufBQLtcA\n"
"OeUKEESEcZnL+/YnqppJVkZR6bYihVFEdwv3j1aXFl/OrWijgYswgYgwFgYDVR0R\n"
"BA8wDYILaW5kZXgubG9jYWwwCQYDVR0TBAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYD\n"
"VR0lBAwwCgYIKwYBBQUHAwEwHQYDVR0OBBYEFHC1iLDpP03VGa4m5dAD6TKQuZpL\n"
"MB8GA1UdIwQYMBaAFBC/4Fmgcgxz6bs4vadORYXxPpE6MAoGCCqGSM49BAMCA0gA\n"
"MEUCIFGlw0hTjtntGB9U+HDdIxbwygbLXZsm377/3NXdWMzFAiEAyMNPGsyYcV6G\n"
"KoNZkpU3AH93hb/ijSt2jOpLVjBwY2M=\n"
"-----END CERTIFICATE-----\n";
static const char LEAF_KEY_PEM[] =
"-----BEGIN EC PRIVATE KEY-----\n"
"MHcCAQEEIG6Sn8UQxwrjzteAnq7Kw8v+EUPGOnkvYVHx73aWrtVwoAoGCCqGSM49\n"
"AwEHoUQDQgAEeem18fvSpkkFuK4cJKkrMqWsex6YmWe58FAu1wA55QoQRIRxmcv7\n"
"9ieqmklWRlHptiKFUUR3C/ePVpcWX86taA==\n"
"-----END EC PRIVATE KEY-----\n";
static const char SELF_CERT_PEM[] =
"-----BEGIN CERTIFICATE-----\n"
"MIIBmzCCAUGgAwIBAgIUSBUq+L4uCteGDEuLh0Ik2+K0F80wCgYIKoZIzj0EAwIw\n"
"FjEUMBIGA1UEAwwLaW5kZXgubG9jYWwwIBcNMjYwNzE3MjMzMDM4WhgPMjEyNjA2\n"
"MjMyMzMwMzhaMBYxFDASBgNVBAMMC2luZGV4LmxvY2FsMFkwEwYHKoZIzj0CAQYI\n"
"KoZIzj0DAQcDQgAEBuiWAgQYiw373gY8i4l1AlOUXVKSoYuFCN5oqj/Z3ptQQNjm\n"
"pMsghBSaI1U08d0oXcwgWNXGs+ZoDVCAFAIGgaNrMGkwHQYDVR0OBBYEFAxiAUD/\n"
"4OX/9iJArndbg6AwatbeMB8GA1UdIwQYMBaAFAxiAUD/4OX/9iJArndbg6Awatbe\n"
"MA8GA1UdEwEB/wQFMAMBAf8wFgYDVR0RBA8wDYILaW5kZXgubG9jYWwwCgYIKoZI\n"
"zj0EAwIDSAAwRQIhAKZCwhK66LaDZdnGACtAgFsbLUPmyNr4vYlYkmE/u6cGAiAv\n"
"2y1WG+plchvVvz69AQFYIMZ98DTuLQRUlbr1ZwQaug==\n"
"-----END CERTIFICATE-----\n";
static const char SELF_KEY_PEM[] =
"-----BEGIN EC PRIVATE KEY-----\n"
"MHcCAQEEIPoYV2vgZihmWnLKLgWJYtuF2dD16PfgoeYGlAJVT+LQoAoGCCqGSM49\n"
"AwEHoUQDQgAEBuiWAgQYiw373gY8i4l1AlOUXVKSoYuFCN5oqj/Z3ptQQNjmpMsg\n"
"hBSaI1U08d0oXcwgWNXGs+ZoDVCAFAIGgQ==\n"
"-----END EC PRIVATE KEY-----\n";

static int load_pair(SSL_CTX *ctx, const char *cert_pem, const char *key_pem) {
    BIO *cb = BIO_new_mem_buf(cert_pem, -1);
    X509 *cert = PEM_read_bio_X509(cb, NULL, NULL, NULL);
    BIO_free(cb);
    BIO *kb = BIO_new_mem_buf(key_pem, -1);
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(kb, NULL, NULL, NULL);
    BIO_free(kb);
    if (!cert || !pkey) return -1;
    if (SSL_CTX_use_certificate(ctx, cert) != 1) return -1;
    if (SSL_CTX_use_PrivateKey(ctx, pkey) != 1) return -1;
    return 0;
}

static int run_server(int listenfd, const char *cert_pem, const char *key_pem, int expect_ok) {
    struct sockaddr_in ca; socklen_t cl = sizeof ca;
    int fd = accept(listenfd, (struct sockaddr *)&ca, &cl);
    if (fd < 0) return 1;
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx || load_pair(ctx, cert_pem, key_pem) != 0) return 1;
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    int r = SSL_accept(ssl);
    if (expect_ok && r == 1) { char b[8] = {0}; SSL_read(ssl, b, 7); SSL_write(ssl, "PONG", 4); }
    SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
    return 0; // a failed accept on the reject cases is EXPECTED, not an error
}

static int run_client(int port, const char *verify_host, int expect_ok, long want_verr) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa; memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET; sa.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) { close(fd); return -1; }
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) { close(fd); return -1; }
    BIO *cb = BIO_new_mem_buf(CA_CERT_PEM, -1);
    X509 *ca = PEM_read_bio_X509(cb, NULL, NULL, NULL);
    BIO_free(cb);
    if (!ca || X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), ca) != 1) { close(fd); return -1; }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    SSL_set1_host(ssl, verify_host);
    int r = SSL_connect(ssl);
    long verr = SSL_get_verify_result(ssl);
    int ok;
    if (expect_ok) {
        ok = (r == 1 && verr == X509_V_OK);
        if (ok) { SSL_write(ssl, "PING", 4); char b[8] = {0}; SSL_read(ssl, b, 7); }
    } else {
        ok = (r != 1 && verr != X509_V_OK && (want_verr == 0 || verr == want_verr));
    }
    SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
    return ok ? 0 : -1;
}

static int scenario(int port, const char *scert, const char *skey,
                    const char *host, int expect_ok, long want_verr) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1; setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (bind(srv, (struct sockaddr *)&a, sizeof a) != 0 || listen(srv, 1) != 0) { close(srv); return -1; }
    pid_t c = fork();
    if (c < 0) { close(srv); return -1; }
    if (c == 0) { close(srv); usleep(50000); _exit(run_client(port, host, expect_ok, want_verr) == 0 ? 0 : 1); }
    int srv_rc = run_server(srv, scert, skey, expect_ok);
    int st = 0; waitpid(c, &st, 0);
    close(srv);
    return (srv_rc == 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    if (scenario(44310, LEAF_CERT_PEM, LEAF_KEY_PEM, "index.local", 1, 0) != 0) {
        printf("TLSVERIFY FAIL S1 (good chain+host not accepted)\n"); return 1; }
    if (scenario(44311, SELF_CERT_PEM, SELF_KEY_PEM, "index.local", 0,
                 X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT) != 0) {
        printf("TLSVERIFY FAIL S2 (untrusted self-signed not rejected)\n"); return 1; }
    if (scenario(44312, LEAF_CERT_PEM, LEAF_KEY_PEM, "wrong.example", 0,
                 X509_V_ERR_HOSTNAME_MISMATCH) != 0) {
        printf("TLSVERIFY FAIL S3 (wrong hostname not rejected)\n"); return 1; }
    printf("TLSVERIFY PASS (chain+host verified vs embedded CA; untrusted+badhost rejected)\n");
    return 0;
}
