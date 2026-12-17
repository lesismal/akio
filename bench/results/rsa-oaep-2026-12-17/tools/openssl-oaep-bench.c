/* openssl-oaep-bench.c — RSA-OAEP encrypt/decrypt through OpenSSL 3 EVP_PKEY,
 * the C reference for akio-crypto's RSA-OAEP (ADR-203, akit A329;
 * bench/results/rsa-oaep-2026-12-17).
 *
 *   openssl-oaep-bench --check
 *   openssl-oaep-bench <case> [ms=500]
 *   openssl-oaep-bench [all] [ms=500]
 *
 * Reads KEY2048 / KEY4096 env vars (defaulting to
 * crates/akio-crypto/tests/data/rsa{2048,4096}_test_key.pem).
 */
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static volatile unsigned char g_sink = 0;

/* Known Go 1.27 rsa.EncryptOAEP ciphertexts from crates/akio-crypto/tests/data/go_rsa_oaep.txt
 * (lines 4 and 8): rsa2048_test_key.pem, empty label, message "password\0", SHA-1 and SHA-256. */
static const char *GO_VEC_2048_SHA1_HEX =
    "5db12eca3c5cb3d2ecd7a0776c64f30a6346f8f326c932ae4e716e4248535663"
    "59a3b07757b5c9600027a7f03179a7875409cd7b486031bf53657c2f2d0079e2"
    "da4571e2e1874fb84b2abcedca5a144545a72eb1b2688e2f9fff3231cabf50bc"
    "6057d97f721bb28b60fe5c7980965daaef5ba455bd0d5d900376f959b1a58914"
    "9852dbc972c153a94dce6a04e39ca3e674943210deebd984da278eb89ef324fc"
    "4498435249c0d27a43411727c1c719ed02e69011cd710f87b0aef1e441eb8225"
    "c40276739c39217b2c3e734a3b604b851fbfe531466c792afed1fe044af4baee"
    "5cd8e825e1819308afb2d31b41e75f98a198c19d881f388296b3aa5a830f6fe7";

static const char *GO_VEC_2048_SHA256_HEX =
    "7981e4602fb3b506cbb16325f11fe2abb4877359bce5fa4872bdc3f39139db05"
    "c1163e9168fd35c87e4a35742a08458383cd83094688934edf148c5aa5e9cc01"
    "6c41bfb1c57418527fd542a02996d20095379bea85ca6dda0fc5e34ab7f96ca6"
    "7d9e4976bedfa4ab8fe96b94749592237286e6779a927d40dadb51c50e50af21"
    "cd900447ed53dd98047e5d18816b7a6780431571b1a9e26e62371230131a7af2"
    "7750e964dd975d6f57d44a776821bd3eb8ff547a65b319a8a17c093f8a5566fe"
    "90b289efc005f11dac586dbc98293d2e72bbb517f71805510b55666b9fe02570"
    "20b1830f9118019d4750c336813031d6505326398afd37592afd3e8b8a5c1de9";

static const char *ALL_CASES[] = {
    "rsa2048_enc_sha1",
    "rsa2048_enc_sha256",
    "rsa2048_dec_sha1",
    "rsa2048_dec_sha256",
    "rsa4096_enc_sha1",
    "rsa4096_enc_sha256",
    "rsa4096_dec_sha1",
    "rsa4096_dec_sha256",
    "rsa2048_pem_enc_sha1",
};

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void die(const char *what) {
    fprintf(stderr, "openssl-oaep-bench: %s\n", what);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t unhex(const char *hex, unsigned char *out, size_t max_len) {
    size_t n = strlen(hex);
    if ((n & 1) != 0 || n / 2 > max_len) die("unhex size");
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hex_val(hex[2 * i]);
        int lo = hex_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) die("unhex char");
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return n / 2;
}

static EVP_PKEY *load_key(const char *env_name, const char *def_path) {
    const char *path = getenv(env_name);
    if (!path || !path[0]) path = def_path;
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "openssl-oaep-bench: fopen(%s) failed\n", path);
        exit(1);
    }
    EVP_PKEY *key = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
    fclose(fp);
    if (!key) die("PEM_read_PrivateKey");
    return key;
}

static char *export_spki_pem(EVP_PKEY *key, size_t *out_len) {
    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio) die("BIO_new");
    if (!PEM_write_bio_PUBKEY(bio, key)) die("PEM_write_bio_PUBKEY");
    char *data = NULL;
    long len = BIO_get_mem_data(bio, &data);
    if (len <= 0 || !data) die("BIO_get_mem_data");
    char *copy = malloc((size_t)len + 1);
    if (!copy) die("malloc");
    memcpy(copy, data, (size_t)len);
    copy[len] = '\0';
    *out_len = (size_t)len;
    BIO_free(bio);
    return copy;
}

static EVP_PKEY_CTX *make_oaep_ctx(EVP_PKEY *key, int encrypt, const EVP_MD *md) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
    if (!ctx) die("EVP_PKEY_CTX_new");
    if (encrypt) {
        if (EVP_PKEY_encrypt_init(ctx) <= 0) die("EVP_PKEY_encrypt_init");
    } else {
        if (EVP_PKEY_decrypt_init(ctx) <= 0) die("EVP_PKEY_decrypt_init");
    }
    if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0)
        die("set_rsa_padding");
    if (EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md) <= 0)
        die("set_rsa_oaep_md");
    if (EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, md) <= 0)
        die("set_rsa_mgf1_md");
    return ctx;
}

static void check_go_vec(EVP_PKEY *k2048, const EVP_MD *md, const char *hex_ct) {
    unsigned char ct[512];
    size_t ct_len = unhex(hex_ct, ct, sizeof ct);
    EVP_PKEY_CTX *dec = make_oaep_ctx(k2048, 0, md);
    unsigned char pt[512];
    size_t pt_len = sizeof pt;
    if (EVP_PKEY_decrypt(dec, pt, &pt_len, ct, ct_len) <= 0) die("decrypt Go vec");
    if (pt_len != 9 || memcmp(pt, "password\0", 9) != 0) die("Go vec plaintext mismatch");
    EVP_PKEY_CTX_free(dec);
}

static void check_roundtrip(EVP_PKEY *key, const EVP_MD *md, const unsigned char *msg, size_t msg_len) {
    EVP_PKEY_CTX *enc = make_oaep_ctx(key, 1, md);
    EVP_PKEY_CTX *dec = make_oaep_ctx(key, 0, md);
    unsigned char ct[1024], pt[1024];
    for (int i = 0; i < 3; i++) {
        size_t ct_len = sizeof ct;
        if (EVP_PKEY_encrypt(enc, ct, &ct_len, msg, msg_len) <= 0) die("check encrypt");
        size_t pt_len = sizeof pt;
        if (EVP_PKEY_decrypt(dec, pt, &pt_len, ct, ct_len) <= 0) die("check decrypt");
        if (pt_len != msg_len || memcmp(pt, msg, msg_len) != 0) die("check roundtrip mismatch");
    }
    EVP_PKEY_CTX_free(enc);
    EVP_PKEY_CTX_free(dec);
}

static void run_check(EVP_PKEY *k2048, EVP_PKEY *k4096, const char *pub2048_pem, size_t pub2048_pem_len,
                      const unsigned char *msg, size_t msg_len) {
    check_go_vec(k2048, EVP_sha1(), GO_VEC_2048_SHA1_HEX);
    check_go_vec(k2048, EVP_sha256(), GO_VEC_2048_SHA256_HEX);
    check_roundtrip(k2048, EVP_sha1(), msg, msg_len);
    check_roundtrip(k2048, EVP_sha256(), msg, msg_len);
    check_roundtrip(k4096, EVP_sha1(), msg, msg_len);
    check_roundtrip(k4096, EVP_sha256(), msg, msg_len);

    /* Verify PEM parse + encrypt roundtrip. */
    BIO *b = BIO_new_mem_buf(pub2048_pem, (int)pub2048_pem_len);
    if (!b) die("BIO_new_mem_buf");
    EVP_PKEY *pk = PEM_read_bio_PUBKEY(b, NULL, NULL, NULL);
    BIO_free(b);
    if (!pk) die("PEM_read_bio_PUBKEY");
    EVP_PKEY_CTX *enc = make_oaep_ctx(pk, 1, EVP_sha1());
    unsigned char ct[512], pt[512];
    size_t ct_len = sizeof ct;
    if (EVP_PKEY_encrypt(enc, ct, &ct_len, msg, msg_len) <= 0) die("pem check encrypt");
    EVP_PKEY_CTX_free(enc);
    EVP_PKEY_free(pk);
    EVP_PKEY_CTX *dec = make_oaep_ctx(k2048, 0, EVP_sha1());
    size_t pt_len = sizeof pt;
    if (EVP_PKEY_decrypt(dec, pt, &pt_len, ct, ct_len) <= 0) die("pem check decrypt");
    EVP_PKEY_CTX_free(dec);
    if (pt_len != msg_len || memcmp(pt, msg, msg_len) != 0) die("pem roundtrip mismatch");

    unsigned char sha[32];
    unsigned int shalen = 0;
    if (!EVP_Digest(pub2048_pem, pub2048_pem_len, sha, &shalen, EVP_sha256(), NULL))
        die("EVP_Digest");
    printf("openssl check=OK spki_pem_sha256=");
    for (unsigned int i = 0; i < shalen; i++) printf("%02x", sha[i]);
    printf(" rsa2048_bits=%d rsa4096_bits=%d version=\"%s\"\n",
           EVP_PKEY_get_bits(k2048), EVP_PKEY_get_bits(k4096),
           OpenSSL_version(OPENSSL_VERSION));
}

static void print_row(const char *case_name, uint64_t ops, double elapsed) {
    double ops_per_s = (double)ops / elapsed;
    double us_per_op = elapsed * 1e6 / (double)ops;
    printf("rsa-oaep-bench tool=openssl case=%s ops=%llu elapsed_s=%.6f ops_per_s=%.1f us_per_op=%.3f\n",
           case_name, (unsigned long long)ops, elapsed, ops_per_s, us_per_op);
}

static void bench_enc(const char *case_name, long ms, EVP_PKEY *key, const EVP_MD *md,
                      const unsigned char *msg, size_t msg_len) {
    EVP_PKEY_CTX *ctx = make_oaep_ctx(key, 1, md);
    unsigned char out[1024];
    for (int i = 0; i < 5; i++) {
        size_t outlen = sizeof out;
        if (EVP_PKEY_encrypt(ctx, out, &outlen, msg, msg_len) <= 0) die("warmup encrypt");
        g_sink ^= out[0];
    }
    double target = (double)ms / 1000.0;
    double t0 = now_s();
    uint64_t ops = 0;
    while (now_s() - t0 < target || ops < 10) {
        size_t outlen = sizeof out;
        if (EVP_PKEY_encrypt(ctx, out, &outlen, msg, msg_len) <= 0) die("encrypt");
        g_sink ^= out[0];
        ops++;
    }
    double elapsed = now_s() - t0;
    EVP_PKEY_CTX_free(ctx);
    print_row(case_name, ops, elapsed);
}

static void bench_dec(const char *case_name, long ms, EVP_PKEY *key, const EVP_MD *md,
                      const unsigned char *msg, size_t msg_len) {
    EVP_PKEY_CTX *enc = make_oaep_ctx(key, 1, md);
    unsigned char ct[1024];
    size_t ct_len = sizeof ct;
    if (EVP_PKEY_encrypt(enc, ct, &ct_len, msg, msg_len) <= 0) die("prep encrypt");
    EVP_PKEY_CTX_free(enc);

    EVP_PKEY_CTX *ctx = make_oaep_ctx(key, 0, md);
    unsigned char out[1024];
    for (int i = 0; i < 5; i++) {
        size_t outlen = sizeof out;
        if (EVP_PKEY_decrypt(ctx, out, &outlen, ct, ct_len) <= 0) die("warmup decrypt");
        if (outlen != msg_len || memcmp(out, msg, msg_len) != 0) die("warmup decrypt mismatch");
        g_sink ^= out[0];
    }
    double target = (double)ms / 1000.0;
    double t0 = now_s();
    uint64_t ops = 0;
    while (now_s() - t0 < target || ops < 10) {
        size_t outlen = sizeof out;
        if (EVP_PKEY_decrypt(ctx, out, &outlen, ct, ct_len) <= 0) die("decrypt");
        g_sink ^= out[0];
        ops++;
    }
    double elapsed = now_s() - t0;
    EVP_PKEY_CTX_free(ctx);
    print_row(case_name, ops, elapsed);
}

static void bench_pem_enc(const char *case_name, long ms, const char *pub_pem, size_t pub_pem_len,
                          const EVP_MD *md, const unsigned char *msg, size_t msg_len) {
    unsigned char out[1024];
    for (int i = 0; i < 5; i++) {
        BIO *b = BIO_new_mem_buf(pub_pem, (int)pub_pem_len);
        EVP_PKEY *pk = PEM_read_bio_PUBKEY(b, NULL, NULL, NULL);
        if (!pk) die("warmup PEM_read_bio_PUBKEY");
        EVP_PKEY_CTX *ctx = make_oaep_ctx(pk, 1, md);
        size_t outlen = sizeof out;
        if (EVP_PKEY_encrypt(ctx, out, &outlen, msg, msg_len) <= 0) die("warmup pem encrypt");
        g_sink ^= out[0];
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pk);
        BIO_free(b);
    }
    double target = (double)ms / 1000.0;
    double t0 = now_s();
    uint64_t ops = 0;
    while (now_s() - t0 < target || ops < 10) {
        BIO *b = BIO_new_mem_buf(pub_pem, (int)pub_pem_len);
        EVP_PKEY *pk = PEM_read_bio_PUBKEY(b, NULL, NULL, NULL);
        if (!pk) die("PEM_read_bio_PUBKEY");
        EVP_PKEY_CTX *ctx = make_oaep_ctx(pk, 1, md);
        size_t outlen = sizeof out;
        if (EVP_PKEY_encrypt(ctx, out, &outlen, msg, msg_len) <= 0) die("pem encrypt");
        g_sink ^= out[0];
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pk);
        BIO_free(b);
        ops++;
    }
    double elapsed = now_s() - t0;
    print_row(case_name, ops, elapsed);
}

static void run_case(const char *c, long ms, EVP_PKEY *k2048, EVP_PKEY *k4096,
                     const char *pub2048_pem, size_t pub2048_pem_len,
                     const unsigned char *msg, size_t msg_len) {
    if (strcmp(c, "rsa2048_enc_sha1") == 0) {
        bench_enc(c, ms, k2048, EVP_sha1(), msg, msg_len);
    } else if (strcmp(c, "rsa2048_enc_sha256") == 0) {
        bench_enc(c, ms, k2048, EVP_sha256(), msg, msg_len);
    } else if (strcmp(c, "rsa2048_dec_sha1") == 0) {
        bench_dec(c, ms, k2048, EVP_sha1(), msg, msg_len);
    } else if (strcmp(c, "rsa2048_dec_sha256") == 0) {
        bench_dec(c, ms, k2048, EVP_sha256(), msg, msg_len);
    } else if (strcmp(c, "rsa4096_enc_sha1") == 0) {
        bench_enc(c, ms, k4096, EVP_sha1(), msg, msg_len);
    } else if (strcmp(c, "rsa4096_enc_sha256") == 0) {
        bench_enc(c, ms, k4096, EVP_sha256(), msg, msg_len);
    } else if (strcmp(c, "rsa4096_dec_sha1") == 0) {
        bench_dec(c, ms, k4096, EVP_sha1(), msg, msg_len);
    } else if (strcmp(c, "rsa4096_dec_sha256") == 0) {
        bench_dec(c, ms, k4096, EVP_sha256(), msg, msg_len);
    } else if (strcmp(c, "rsa2048_pem_enc_sha1") == 0) {
        bench_pem_enc(c, ms, pub2048_pem, pub2048_pem_len, EVP_sha1(), msg, msg_len);
    } else {
        fprintf(stderr, "openssl-oaep-bench: unknown case '%s'\n", c);
        exit(2);
    }
}

int main(int argc, char **argv) {
    EVP_PKEY *k2048 = load_key("KEY2048", "crates/akio-crypto/tests/data/rsa2048_test_key.pem");
    EVP_PKEY *k4096 = load_key("KEY4096", "crates/akio-crypto/tests/data/rsa4096_test_key.pem");
    size_t pub2048_pem_len = 0;
    char *pub2048_pem = export_spki_pem(k2048, &pub2048_pem_len);
    unsigned char msg[32];
    memset(msg, 0x5a, sizeof msg);

    const char *mode = argc > 1 ? argv[1] : "all";
    if (strcmp(mode, "--check") == 0) {
        run_check(k2048, k4096, pub2048_pem, pub2048_pem_len, msg, sizeof msg);
    } else {
        long ms = argc > 2 ? atol(argv[2]) : 500;
        if (ms <= 0) ms = 500;
        if (strcmp(mode, "all") == 0) {
            size_t n = sizeof ALL_CASES / sizeof ALL_CASES[0];
            for (size_t i = 0; i < n; i++) {
                run_case(ALL_CASES[i], ms, k2048, k4096, pub2048_pem, pub2048_pem_len, msg, sizeof msg);
            }
        } else {
            run_case(mode, ms, k2048, k4096, pub2048_pem, pub2048_pem_len, msg, sizeof msg);
        }
    }

    free(pub2048_pem);
    EVP_PKEY_free(k4096);
    EVP_PKEY_free(k2048);
    return 0;
}
