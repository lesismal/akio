/* usrsctp-bench.c — in-memory SCTP data-channel throughput with usrsctp, the reference for
 * akio-sctp's examples/sctp_bench.rs.
 *
 *   usrsctp-bench [MB per scenario, default 200]
 *
 * Same four scenarios and the same output shape as akio's sctp_bench: 1 channel 64 KiB,
 * 1 channel 1 KiB, 1 unordered 16 KiB, 4 channels 64 KiB, DATA chunks (usrsctp's default, no
 * I-DATA), total payload per scenario as akio's (the 1 KiB one a quarter of the others).
 *
 * Two associations in one process with AF_CONN addresses: conn_output copies a packet into a
 * queue and the loop delivers it with usrsctp_conninput after the call returns, so the two ends
 * exchange datagrams in memory with no socket. Single thread: usrsctp_init_nothreads, timers by
 * usrsctp_handle_timers. Built against usrsctp c8aebc9 (tag-free master, 2026-12-16).
 */
#include <usrsctp.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

#define MAX_PKT 65536
#define QMAX 16384
struct pkt {
    void *addr;
    unsigned len;
    unsigned char data[];
};
static struct pkt *q[QMAX];
static int client_id, server_id;          /* the addresses of the running scenario */
static int client_ids[4], server_ids[4];  /* one pair per scenario: fresh names and ports */
static int scenario_no;
static int qh, qt, qn;

static int conn_output(void *addr, void *buf, size_t length, uint8_t tos, uint8_t set_df) {
    (void)tos;
    (void)set_df;
    if (qn >= QMAX || length > MAX_PKT) {
        return ENOBUFS;
    }
    struct pkt *p = malloc(sizeof(struct pkt) + length);
    if (!p) {
        return ENOMEM;
    }
    if (getenv("USRSCTP_BENCH_DEBUG")) {
        fprintf(stderr, "out addr=%p len=%zu\n", addr, length);
        char *dump = usrsctp_dumppacket(buf, length, SCTP_DUMP_OUTBOUND);
        if (dump) {
            fprintf(stderr, "%s\n", dump);
            usrsctp_freedumpbuffer(dump);
        }
    }
    p->addr = addr;
    p->len = (unsigned)length;
    memcpy(p->data, buf, length);
    q[qt] = p;
    qt = (qt + 1) % QMAX;
    qn++;
    return 0;
}

/* usrsctp names each end by its own AF_CONN address (the socket's bound sconn_addr, and the
 * client connects to its own name too — the convention of usrsctp's ekr_loop): conn_output's
 * `addr` is the name of the sending end, so the packet is delivered to the other end's name. */
static void pump(void) {
    while (qn) {
        struct pkt *p = q[qh];
        qh = (qh + 1) % QMAX;
        qn--;
        void *to = (p->addr == (void *)&client_id) ? (void *)&server_id : (void *)&client_id;
        usrsctp_conninput(to, p->data, p->len, 0);
        free(p);
    }
}

static void silent(const char *format, ...) {
    (void)format;
}

static struct socket *mk_socket(void *addr, uint16_t port) {
    usrsctp_register_address(addr);
    struct socket *s = usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP, NULL, NULL, 0, NULL);
    if (!s) {
        fprintf(stderr, "usrsctp_socket: %s\n", strerror(errno));
        exit(1);
    }
    usrsctp_set_non_blocking(s, 1);
    struct sockaddr_conn sc;
    memset(&sc, 0, sizeof sc);
    sc.sconn_family = AF_CONN;
    sc.sconn_port = htons(port);
    sc.sconn_addr = addr;
    if (usrsctp_bind(s, (struct sockaddr *)&sc, sizeof sc) < 0) {
        fprintf(stderr, "usrsctp_bind: %s\n", strerror(errno));
        exit(1);
    }
    return s;
}

/* One established association: `client` (sender) and `accepted` (receiver). */
static void connect_pair(struct socket **client, struct socket **accepted) {
    client_id = client_ids[scenario_no];
    server_id = server_ids[scenario_no];
    struct socket *c = mk_socket(&client_id, 5000 + scenario_no);
    struct socket *l = mk_socket(&server_id, 5001 + scenario_no);
    if (usrsctp_listen(l, 1) < 0) {
        fprintf(stderr, "usrsctp_listen: %s\n", strerror(errno));
        exit(1);
    }
    struct sockaddr_conn dst;
    memset(&dst, 0, sizeof dst);
    dst.sconn_family = AF_CONN;
    dst.sconn_port = htons(5001 + scenario_no);
    dst.sconn_addr = &client_id;
    int r = usrsctp_connect(c, (struct sockaddr *)&dst, sizeof dst);
    if (getenv("USRSCTP_BENCH_DEBUG")) {
        fprintf(stderr, "connect r=%d errno=%d (%s)\n", r, errno, strerror(errno));
    }
    if (r < 0 && errno != EINPROGRESS && errno != EWOULDBLOCK) {
        fprintf(stderr, "usrsctp_connect: %s\n", strerror(errno));
        exit(1);
    }
    double t0 = now_s();
    for (;;) {
        pump();
        struct socket *a = usrsctp_accept(l, NULL, NULL);
        if (!a && getenv("USRSCTP_BENCH_DEBUG")) {
            static double last;
            double n = now_s();
            if (n - last > 0.5) { last = n; fprintf(stderr, "waiting accept: %s\n", strerror(errno)); }
        }
        if (a) {
            pump();
            *client = c;
            *accepted = a;
            return;
        }
        if (now_s() - t0 > 10.0) {
            fprintf(stderr, "handshake did not finish\n");
            exit(1);
        }
        usrsctp_handle_timers(1);
        usleep(200);
    }
}

static void run(const char *name, size_t total, size_t msg, int channels, int ordered) {
    struct socket *client, *accepted;
    connect_pair(&client, &accepted);
    unsigned char *payload = malloc(msg);
    if (!payload) {
        exit(1);
    }
    memset(payload, 0x5a, msg);
    unsigned char *rbuf = malloc(msg + 64);
    if (!rbuf) {
        exit(1);
    }

    size_t received = 0;
    size_t next_ch = 0;
    unsigned long long packets = 0;
    double wall = now_s();
    double last_timer = wall;
    while (received < total) {
        int progress = 0;
        for (int ch = 0; ch < channels; ch++) {
            struct sctp_sndinfo si;
            memset(&si, 0, sizeof si);
            si.snd_sid = (uint16_t)ch;
            si.snd_flags = ordered ? 0 : SCTP_UNORDERED;
            si.snd_ppid = htonl(53);
            for (;;) {
                ssize_t n = usrsctp_sendv(client, payload, msg, NULL, 0, &si,
                                          (socklen_t)sizeof si, SCTP_SENDV_SNDINFO, 0);
                if (n < 0) {
                    if (errno != EWOULDBLOCK && errno != EAGAIN) {
                        fprintf(stderr, "usrsctp_sendv: %s\n", strerror(errno));
                        exit(1);
                    }
                    break;
                }
                progress = 1;
            }
        }
        pump();
        for (;;) {
            union sctp_sockstore addr;
            socklen_t fromlen = sizeof addr;
            struct sctp_rcvinfo rcv;
            socklen_t infolen = sizeof rcv;
            unsigned int infotype = 0;
            int flags = 0;
            ssize_t n = usrsctp_recvv(accepted, rbuf, msg + 64, (struct sockaddr *)&addr,
                                      &fromlen, &rcv, &infolen, &infotype, &flags);
            if (n < 0) {
                if (errno != EWOULDBLOCK && errno != EAGAIN) {
                    fprintf(stderr, "usrsctp_recvv: %s\n", strerror(errno));
                    exit(1);
                }
                break;
            }
            if (n == 0) {
                break;
            }
            if (flags & MSG_NOTIFICATION) {
                continue;
            }
            received += (size_t)n;
            packets++;
            progress = 1;
            if (received >= total) {
                break;
            }
        }
        double t = now_s();
        if (t - last_timer >= 0.001) {
            usrsctp_handle_timers((uint32_t)((t - last_timer) * 1000.0));
            last_timer = t;
        }
        if (!progress) {
            usleep(200);
        }
    }
    double secs = now_s() - wall;
    printf("%-28s %9.1f MB/s  (%llu packets, %.3f s)\n", name,
           (double)received / secs / 1e6, packets, secs);
    fflush(stdout);
    (void)next_ch;
    free(payload);
    free(rbuf);
    usrsctp_close(client);
    usrsctp_close(accepted);
}

int main(int argc, char **argv) {
    unsigned long mb = argc > 1 ? strtoul(argv[1], NULL, 10) : 200;
    size_t total = (size_t)mb << 20;
    usrsctp_init_nothreads(0, conn_output, silent);
    usrsctp_sysctl_set_sctp_ecn_enable(0);
    scenario_no = 0;
    run("1 channel, 64 KiB messages", total, 64 << 10, 1, 1);
    scenario_no = 1;
    run("1 channel, 1 KiB messages", total / 4, 1 << 10, 1, 1);
    scenario_no = 2;
    run("1 unordered, 16 KiB", total, 16 << 10, 1, 0);
    scenario_no = 3;
    run("4 channels, 64 KiB messages", total, 64 << 10, 4, 1);
    return 0;
}
