// libsrtp side of the SRTP microbenchmark (M15-T22): protect / unprotect cost per packet into
// reused buffers, the same loop, cases and output as
// crates/akio-srtp/examples/srtp_into_bench.rs:
//
//   bench [packets per case, default 100000] [filter]
//
// One SSRC, packets in order, batches of 1024, protect out of place into one reused buffer per
// packet and unprotect out of place into one reused buffer, best of 5 runs. Prints one line per
// case:
//   <profile> <payload> B  protect <ns> ns <MB/s> MB/s  unprotect <ns> ns <MB/s> MB/s
//
// Built and run by run.sh against libsrtp main (OpenSSL crypto backend: the host's AES-NI/VAES).
// AES-f8 and SEED are akio-srtp only and have no libsrtp profile; every profile below exists in
// both.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "srtp.h"

#define BATCH 1024
#define MAXPKT 2048

typedef struct {
    const char *label;
    srtp_profile_t prof;
    size_t klen, slen;
} prof_t;

// The labels match srtp_into_bench.rs (SDES suite names; SRTP profile names for NULL).
static const prof_t P[] = {
    {"AEAD_AES_128_GCM", srtp_profile_aead_aes_128_gcm, 16, 12},
    {"AEAD_AES_256_GCM", srtp_profile_aead_aes_256_gcm, 32, 12},
    {"AES_CM_128_HMAC_SHA1_80", srtp_profile_aes128_cm_sha1_80, 16, 14},
    {"AES_CM_128_HMAC_SHA1_32", srtp_profile_aes128_cm_sha1_32, 16, 14},
    {"AES_192_CM_HMAC_SHA1_80", srtp_profile_aes192_cm_sha1_80, 24, 14},
    {"AES_192_CM_HMAC_SHA1_32", srtp_profile_aes192_cm_sha1_32, 24, 14},
    {"AES_256_CM_HMAC_SHA1_80", srtp_profile_aes256_cm_sha1_80, 32, 14},
    {"AES_256_CM_HMAC_SHA1_32", srtp_profile_aes256_cm_sha1_32, 32, 14},
    {"SRTP_NULL_HMAC_SHA1_80", srtp_profile_null_sha1_80, 16, 14},
    {"SRTP_NULL_HMAC_SHA1_32", srtp_profile_null_sha1_32, 16, 14},
};

#define CHECK(x)                                                                      \
    do {                                                                              \
        srtp_err_status_t e_ = (x);                                                   \
        if (e_) {                                                                     \
            fprintf(stderr, "%s:%d %s -> %d\n", __FILE__, __LINE__, #x, (int)e_);     \
            exit(1);                                                                  \
        }                                                                             \
    } while (0)

// One direction of an SRTP session under the profile, keyed like the akio side: key 7, salt 9.
static srtp_t make(const prof_t *p, int inbound) {
    srtp_policy_t pol;
    CHECK(srtp_policy_create(&pol));
    CHECK(srtp_policy_set_profile(pol, p->prof));
    srtp_ssrc_t ssrc = {inbound ? ssrc_any_inbound : ssrc_any_outbound, 0};
    CHECK(srtp_policy_set_ssrc(pol, ssrc));
    uint8_t k[32], s[14];
    memset(k, 7, p->klen);
    memset(s, 9, p->slen);
    CHECK(srtp_policy_add_key(pol, k, p->klen, s, p->slen, NULL, 0));
    srtp_t sess;
    CHECK(srtp_create(&sess, pol));
    srtp_policy_destroy(pol);
    return sess;
}

static double now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static uint8_t tmpl[BATCH][MAXPKT];
static uint8_t plain[BATCH][MAXPKT];
static uint8_t sealed[BATCH][MAXPKT];
static uint8_t opened[MAXPKT];
static size_t sealed_len[BATCH];

// The template batch, as rtp(i, payload) on the akio side: seq i, timestamp i * 3000, SSRC
// 0x12345678, payload 0x5a. The running sequence number is overwritten per batch.
static void build_template(size_t payload) {
    for (int i = 0; i < BATCH; i++) {
        uint8_t *p = tmpl[i];
        uint32_t ts = (uint32_t)i * 3000;
        p[0] = 0x80;
        p[1] = 96;
        p[2] = (uint8_t)(i >> 8);
        p[3] = (uint8_t)i;
        p[4] = (uint8_t)(ts >> 24);
        p[5] = (uint8_t)(ts >> 16);
        p[6] = (uint8_t)(ts >> 8);
        p[7] = (uint8_t)ts;
        p[8] = 0x12;
        p[9] = 0x34;
        p[10] = 0x56;
        p[11] = 0x78;
        memset(p + 12, 0x5a, payload);
    }
}

// Best of 5 runs: (protect ns/packet, unprotect ns/packet).
static void run(const prof_t *p, size_t payload, size_t n, double *protect_ns,
                double *unprotect_ns) {
    const size_t pkt = 12 + payload;
    double best_p = 1e30, best_u = 1e30;
    for (int rep = 0; rep < 5; rep++) {
        srtp_t tx = make(p, 0), rx = make(p, 1);
        double tp = 0, tu = 0;
        uint16_t seq = 0;
        size_t done = 0;
        while (done < n) {
            for (int i = 0; i < BATCH; i++) {
                memcpy(plain[i], tmpl[i], pkt);
                plain[i][2] = (uint8_t)(seq >> 8);
                plain[i][3] = (uint8_t)seq;
                seq++;
            }
            double t0 = now_ns();
            for (int i = 0; i < BATCH; i++) {
                size_t m = MAXPKT;
                CHECK(srtp_protect(tx, plain[i], pkt, sealed[i], &m, 0));
                sealed_len[i] = m;
            }
            double t1 = now_ns();
            for (int i = 0; i < BATCH; i++) {
                size_t k = MAXPKT;
                CHECK(srtp_unprotect(rx, sealed[i], sealed_len[i], opened, &k));
                if (k != pkt) {
                    fprintf(stderr, "unprotect gave %zu bytes, expected %zu\n", k, pkt);
                    exit(1);
                }
            }
            double t2 = now_ns();
            tp += t1 - t0;
            tu += t2 - t1;
            done += BATCH;
        }
        srtp_dealloc(tx);
        srtp_dealloc(rx);
        if (tp / (double)done < best_p)
            best_p = tp / (double)done;
        if (tu / (double)done < best_u)
            best_u = tu / (double)done;
    }
    *protect_ns = best_p;
    *unprotect_ns = best_u;
}

int main(int argc, char **argv) {
    size_t n = argc > 1 ? strtoul(argv[1], NULL, 10) : 100000;
    const char *filter = argc > 2 ? argv[2] : "";
    if (n == 0)
        n = 100000;
    CHECK(srtp_init());
    const size_t payloads[2] = {160, 1200};
    for (size_t i = 0; i < sizeof P / sizeof *P; i++) {
        for (int j = 0; j < 2; j++) {
            size_t payload = payloads[j];
            char label[64];
            snprintf(label, sizeof label, "%s %zu", P[i].label, payload);
            if (filter[0] && !strstr(label, filter))
                continue;
            build_template(payload);
            double p, u;
            run(&P[i], payload, n, &p, &u);
            double size = (double)(12 + payload);
            printf("%-24s %5zu B  protect %7.1f ns %6.0f MB/s  unprotect %7.1f ns %6.0f MB/s\n",
                   P[i].label, payload, p, size / p * 1e3, u, size / u * 1e3);
        }
    }
    return 0;
}
