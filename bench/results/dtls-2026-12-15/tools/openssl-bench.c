/* openssl-bench.c — in-memory DTLS records and handshakes with OpenSSL (libssl), the reference
 * for akio-dtls's dtls-bench and dtls-hs-bench.
 *
 *   openssl-bench records <payload> <n> <aes128|chacha> <dtls12|dtls13>
 *   openssl-bench handshakes <n> <dtls12|dtls13>
 *
 * One process, one thread, no sockets: the client and the server SSL objects share a pair of
 * datagram memory BIOs (BIO_s_dgram_mem, OpenSSL >= 3.2; DTLS 1.3 needs OpenSSL >= 4.0), so the
 * measurement is the record layer and the handshake only, as akio's examples measure them.
 * The identity is an ECDSA P-256 certificate and key in PEM, CERT and KEY (default cert.pem,
 * key.pem) — the same key type akio's Identity::generate_self_signed makes.
 *
 * One measurement per invocation (the driver alternates the tools round by round), printed as
 *   openssl <op> <version> <suite> <payload> <rate> <MB/s>
 * where <op> is `records` or `handshakes`. No resumption mode: OpenSSL 4.1's DTLS 1.3 did not
 * resume from `SSL_set_session` in this harness (`SSL_session_reused` stayed 0), so resumption
 * has no reference number here.
 */
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char *cert = "cert.pem";
static const char *key = "key.pem";

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void die(const char *what) {
    fprintf(stderr, "openssl-bench: %s\n", what);
    ERR_print_errors_fp(stderr);
    exit(1);
}

struct pair {
    SSL *c, *s;
};

/* Two SSL objects on a pair of datagram memory BIOs: `c2s` carries the client's datagrams to
 * the server and `s2c` the server's to the client. */
static struct pair make_pair(SSL_CTX *cctx, SSL_CTX *sctx) {
    BIO *c2s = BIO_new(BIO_s_dgram_mem());
    BIO *s2c = BIO_new(BIO_s_dgram_mem());
    if (!c2s || !s2c) die("BIO_new(BIO_s_dgram_mem)");
    if (BIO_up_ref(c2s) != 1 || BIO_up_ref(s2c) != 1) die("BIO_up_ref");
    struct pair p;
    p.c = SSL_new(cctx);
    p.s = SSL_new(sctx);
    if (!p.c || !p.s) die("SSL_new");
    SSL_set_bio(p.c, s2c, c2s);
    SSL_set_bio(p.s, c2s, s2c);
    SSL_set_connect_state(p.c);
    SSL_set_accept_state(p.s);
    return p;
}

static void pump(struct pair *p) {
    for (int i = 0; i < 1000; i++) {
        int rc = SSL_do_handshake(p->c);
        int ec = rc == 1 ? 0 : SSL_get_error(p->c, rc);
        int rs = SSL_do_handshake(p->s);
        int es = rs == 1 ? 0 : SSL_get_error(p->s, rs);
        if (SSL_is_init_finished(p->c) && SSL_is_init_finished(p->s)) return;
        if (rc <= 0 && ec != SSL_ERROR_WANT_READ && ec != SSL_ERROR_WANT_WRITE) {
            fprintf(stderr, "client handshake rc=%d err=%d\n", rc, ec);
            die("client handshake");
        }
        if (rs <= 0 && es != SSL_ERROR_WANT_READ && es != SSL_ERROR_WANT_WRITE) {
            fprintf(stderr, "server handshake rc=%d err=%d\n", rs, es);
            die("server handshake");
        }
    }
    die("handshake did not finish");
}

static void unsent(struct pair *p) {
    SSL_free(p->c);
    SSL_free(p->s);
}

static SSL_CTX *ctx(int server, int v13, const char *suite) {
    SSL_CTX *ctx = SSL_CTX_new(server ? DTLS_server_method() : DTLS_client_method());
    if (!ctx) die("SSL_CTX_new");
    if (v13) {
        if (!SSL_CTX_set_min_proto_version(ctx, DTLS1_3_VERSION) ||
            !SSL_CTX_set_max_proto_version(ctx, DTLS1_3_VERSION))
            die("DTLS 1.3 version");
        if (suite && !SSL_CTX_set_ciphersuites(ctx, suite)) die("ciphersuites");
    } else {
        if (!SSL_CTX_set_min_proto_version(ctx, DTLS1_2_VERSION) ||
            !SSL_CTX_set_max_proto_version(ctx, DTLS1_2_VERSION))
            die("DTLS 1.2 version");
        if (suite && !SSL_CTX_set_cipher_list(ctx, suite)) die("cipher_list");
    }
    if (server) {
        if (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1) die("certificate");
        if (SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1) die("private key");
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    return ctx;
}

static const char *suite_name(const char *arg, int v13) {
    if (v13) {
        if (strcmp(arg, "aes128") == 0) return "AES-128-GCM";
        if (strcmp(arg, "chacha") == 0) return "CHACHA20-POLY1305";
    } else {
        if (strcmp(arg, "aes128") == 0) return "ECDHE-ECDSA-AES128-GCM-SHA256";
        if (strcmp(arg, "chacha") == 0) return "ECDHE-ECDSA-CHACHA20-POLY1305";
    }
    die("suite: aes128 or chacha");
    return NULL;
}

static const char *cipher_list(const char *arg, int v13) {
    if (v13) {
        if (strcmp(arg, "aes128") == 0) return "TLS_AES_128_GCM_SHA256";
        if (strcmp(arg, "chacha") == 0) return "TLS_CHACHA20_POLY1305_SHA256";
    } else {
        if (strcmp(arg, "aes128") == 0) return "ECDHE-ECDSA-AES128-GCM-SHA256";
        if (strcmp(arg, "chacha") == 0) return "ECDHE-ECDSA-CHACHA20-POLY1305";
    }
    die("suite: aes128 or chacha");
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 2) die("usage: openssl-bench records|handshakes|resume ...");
    if (getenv("CERT")) cert = getenv("CERT");
    if (getenv("KEY")) key = getenv("KEY");
    const char *mode = argv[1];

    if (strcmp(mode, "records") == 0) {
        if (argc != 6) die("records <payload> <n> <aes128|chacha> <dtls12|dtls13>");
        int size = atoi(argv[2]);
        long n = atol(argv[3]);
        int v13 = strcmp(argv[5], "dtls13") == 0;
        if (strcmp(argv[5], "dtls12") != 0 && !v13) die("version");
        const char *suite = argv[4];
        SSL_CTX *cctx = ctx(0, v13, cipher_list(suite, v13));
        SSL_CTX *sctx = ctx(1, v13, NULL);

        struct pair p = make_pair(cctx, sctx);
        pump(&p);
        unsigned char *payload = malloc((size_t)size);
        unsigned char *rbuf = malloc((size_t)size);
        if (!payload || !rbuf) die("malloc");
        memset(payload, 0x5a, (size_t)size);

        double t0 = now_s();
        for (long i = 0; i < n; i++) {
            int w = SSL_write(p.c, payload, size);
            if (w != size) die("SSL_write");
            int r = SSL_read(p.s, rbuf, size);
            if (r != size) die("SSL_read");
        }
        double took = now_s() - t0;
        unsent(&p);
        SSL_CTX_free(cctx);
        SSL_CTX_free(sctx);
        free(payload);
        free(rbuf);
        printf("openssl records %s %s %d %.0f %.1f\n", v13 ? "dtls1.3" : "dtls1.2",
               suite_name(suite, v13), size, (double)n / took, (double)n * size / took / 1e6);
        return 0;
    }

    if (strcmp(mode, "handshakes") == 0) {
        if (argc != 4) die("handshakes <n> <dtls12|dtls13>");
        long n = atol(argv[2]);
        int v13 = strcmp(argv[3], "dtls13") == 0;
        if (strcmp(argv[3], "dtls12") != 0 && !v13) die("version");
        SSL_CTX *cctx = ctx(0, v13, NULL);
        SSL_CTX *sctx = ctx(1, v13, NULL);
        double t0 = now_s();
        for (long i = 0; i < n; i++) {
            struct pair p = make_pair(cctx, sctx);
            pump(&p);
            unsent(&p);
        }
        double took = now_s() - t0;
        SSL_CTX_free(cctx);
        SSL_CTX_free(sctx);
        printf("openssl handshakes %s full 0 %.0f 0\n", v13 ? "dtls1.3" : "dtls1.2",
               (double)n / took);
        return 0;
    }

    die("unknown mode");
    return 1;
}
