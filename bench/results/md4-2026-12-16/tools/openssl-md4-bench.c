/* openssl-md4-bench.c — MD4 through OpenSSL's legacy provider, the reference for
 * akio-crypto's Md4 (ADR-202, NTLM's NT hash; bench/results/md4-2026-12-16).
 *
 *   openssl-md4-bench [ms=300]
 *
 * Prints the RFC 1320 "abc" digest (the akio side prints the same check), the OpenSSL
 * version, and two measurements over `ms` milliseconds: MD4 of a 16 KiB buffer in MB/s
 * (the size the crypto table's MD5 row uses), and one MD4 of 32 bytes — a 16-character
 * password in UTF-16LE, one NTLM NT hash — in nanoseconds per digest. Both sides use the
 * one-shot digest the protocol path uses (EVP_Digest here, `Md4::digest` there).
 */
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/provider.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void die(const char *what) {
    fprintf(stderr, "openssl-md4-bench: %s\n", what);
    ERR_print_errors_fp(stderr);
    exit(1);
}

int main(int argc, char **argv) {
    long ms = argc > 1 ? atol(argv[1]) : 300;
    if (ms <= 0) ms = 300;
    if (!OSSL_PROVIDER_load(NULL, "legacy")) die("legacy provider");
    if (!OSSL_PROVIDER_load(NULL, "default")) die("default provider");
    const EVP_MD *md = EVP_md4();
    if (!md) die("EVP_md4");
    unsigned char abc[16];
    unsigned int n = 0;
    if (!EVP_Digest("abc", 3, abc, &n, md, NULL)) die("EVP_Digest(abc)");
    printf("openssl MD4(\"abc\") = ");
    for (unsigned int i = 0; i < n; i++) printf("%02x", abc[i]);
    printf("\n%s\n", OpenSSL_version(OPENSSL_VERSION));
    static unsigned char big[16 * 1024];
    static unsigned char pw[32];
    static unsigned char out[EVP_MAX_MD_SIZE];
    memset(big, 0x5a, sizeof big);
    memset(pw, 0x41, sizeof pw);
    for (int i = 0; i < 3; i++)
        if (!EVP_Digest(big, sizeof big, out, &n, md, NULL)) die("EVP_Digest");
    double t0 = now_s();
    long it = 0;
    while (now_s() - t0 < ms / 1000.0) {
        for (int i = 0; i < 16; i++)
            if (!EVP_Digest(big, sizeof big, out, &n, md, NULL)) die("EVP_Digest");
        it += 16;
    }
    double el = now_s() - t0;
    printf("BENCH 16384-MB/s %.1f\n", (double)it * (double)sizeof big / el / 1e6);
    for (int i = 0; i < 100; i++)
        if (!EVP_Digest(pw, sizeof pw, out, &n, md, NULL)) die("EVP_Digest");
    t0 = now_s();
    it = 0;
    while (now_s() - t0 < ms / 1000.0) {
        for (int i = 0; i < 64; i++)
            if (!EVP_Digest(pw, sizeof pw, out, &n, md, NULL)) die("EVP_Digest");
        it += 64;
    }
    el = now_s() - t0;
    printf("BENCH 32-ns %.1f\n", el * 1e9 / (double)it);
    return 0;
}
