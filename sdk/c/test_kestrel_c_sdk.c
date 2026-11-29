/*
 * Regression test suite for Kestrel C SDK (OT-S27, RV-37(3)):
 * 1. Multi-line batch framing: multiple kst_push() calls between kst_poll() ticks are packed
 *    into a single T_DATA frame with row_count > 1 (and auto-split at batch_max_rows).
 * 2. Configurable stale_after_sec: kst_set_default_stale_after() and kst_object_ex() encode
 *    the exact ttl_s into T_OBJECT on wire instead of hardcoded 0.
 * 3. Same-connection multi-object UNKNOWN_OBJECT (code=4) recovery + dead-slot reuse after GONE+ACK.
 */
#define _GNU_SOURCE
#include "kestrel.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static uint64_t rd_le(const uint8_t *p, int n)
{
    uint64_t v = 0;
    for (int i = 0; i < n; i++) {
        v |= (uint64_t)p[i] << (8 * i);
    }
    return v;
}

static void wr_le(uint8_t *p, uint64_t v, int n)
{
    for (int i = 0; i < n; i++) {
        p[i] = (uint8_t)(v >> (8 * i));
    }
}

static int read_exact(int fd, void *buf, size_t n)
{
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, p + got, n - got, 0);
        if (r == 0) {
            return -1;
        }
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

static int write_all(int fd, const void *buf, size_t n)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < n) {
        ssize_t r = send(fd, p + sent, n - sent, MSG_NOSIGNAL);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        sent += (size_t)r;
    }
    return 0;
}

static int recv_frame(int fd, uint8_t *ty_out, uint8_t **pl_out, uint32_t *plen_out)
{
    uint8_t hdr[5];
    if (read_exact(fd, hdr, 5) < 0) {
        return -1;
    }
    uint32_t flen = (uint32_t)rd_le(hdr, 4);
    assert(flen >= 1 && flen <= (1u << 20));
    *ty_out = hdr[4];
    uint32_t plen = flen - 1;
    *plen_out = plen;
    uint8_t *pl = plen ? (uint8_t *)malloc(plen) : NULL;
    if (plen > 0) {
        assert(pl != NULL);
        if (read_exact(fd, pl, plen) < 0) {
            free(pl);
            return -1;
        }
    }
    *pl_out = pl;
    return 0;
}

static void send_welcome(int fd, uint64_t last_seq)
{
    uint8_t f[4 + 1 + 18];
    wr_le(f, 1 + 18, 4);
    f[4] = 0x81; /* T_WELCOME */
    wr_le(f + 5, 1, 2);
    wr_le(f + 7, 1700000000000ULL, 8);
    wr_le(f + 15, last_seq, 8);
    assert(write_all(fd, f, sizeof(f)) == 0);
}

static void send_ack(int fd, uint64_t seq)
{
    uint8_t f[4 + 1 + 8];
    wr_le(f, 1 + 8, 4);
    f[4] = 0x84; /* T_ACK */
    wr_le(f + 5, seq, 8);
    assert(write_all(fd, f, sizeof(f)) == 0);
}

static void send_unknown_obj_err(int fd, uint32_t oid)
{
    const char *msg = "retired";
    size_t mlen = strlen(msg);
    size_t plen = 2 + 4 + 2 + mlen;
    uint8_t buf[64];
    wr_le(buf, 1 + plen, 4);
    buf[4] = 0x8E; /* T_ERROR */
    wr_le(buf + 5, 4, 2); /* UNKNOWN_OBJECT */
    wr_le(buf + 7, oid, 4);
    wr_le(buf + 11, mlen, 2);
    memcpy(buf + 13, msg, mlen);
    assert(write_all(fd, buf, 5 + plen) == 0);
}

struct srv_result {
    int lfd;
    unsigned ttl0;
    unsigned ttl1;
    uint16_t first_batch_rows;
    uint16_t second_batch_rows;
    int redeclared_o0;
    int redeclared_o1;
    int saw_gone_o0;
    int reused_slot0;
};

static uint32_t parse_object_ttl(const uint8_t *pl, uint32_t plen, uint32_t *oid_out, char *key_buf, size_t ksz)
{
    assert(plen >= 16);
    *oid_out = (uint32_t)rd_le(pl, 4);
    uint16_t klen = (uint16_t)rd_le(pl + 6, 2);
    assert(8u + klen + 10u <= plen);
    size_t cp = klen < ksz - 1 ? klen : ksz - 1;
    memcpy(key_buf, pl + 8, cp);
    key_buf[cp] = '\0';
    return (uint32_t)rd_le(pl + 8 + klen + 4, 4);
}

static void *mock_server_thread(void *arg)
{
    struct srv_result *res = (struct srv_result *)arg;
    int cfd = accept(res->lfd, NULL, NULL);
    assert(cfd >= 0);

    uint8_t ty = 0, *pl = NULL;
    uint32_t plen = 0;

    /* 1. HELLO -> WELCOME */
    assert(recv_frame(cfd, &ty, &pl, &plen) == 0);
    assert(ty == 1);
    free(pl);
    send_welcome(cfd, 0);

    /* 2. Initial SCHEMA + 2 OBJECTs */
    assert(recv_frame(cfd, &ty, &pl, &plen) == 0 && ty == 2);
    free(pl);

    for (int i = 0; i < 2; i++) {
        uint32_t oid = 99;
        char key[64];
        assert(recv_frame(cfd, &ty, &pl, &plen) == 0 && ty == 3);
        uint32_t ttl = parse_object_ttl(pl, plen, &oid, key, sizeof(key));
        if (oid == 0) {
            res->ttl0 = ttl;
        } else if (oid == 1) {
            res->ttl1 = ttl;
        }
        free(pl);
    }

    /* 3. Receive two batched T_DATA frames (batch_max_rows=4: 4 rows in seq=1, 2 rows in seq=2) */
    assert(recv_frame(cfd, &ty, &pl, &plen) == 0 && ty == 4);
    res->first_batch_rows = (uint16_t)rd_le(pl + 8, 2);
    free(pl);

    assert(recv_frame(cfd, &ty, &pl, &plen) == 0 && ty == 4);
    res->second_batch_rows = (uint16_t)rd_le(pl + 8, 2);
    free(pl);

    /* Send UNKNOWN_OBJECT for BOTH oid 0 and oid 1 in 1 round! */
    send_unknown_obj_err(cfd, 0);
    send_unknown_obj_err(cfd, 1);
    send_ack(cfd, 2);

    /* 4. Expect automatic re-registration for both oid 0 and oid 1, then GONE(0), then reused slot 0 */
    while (recv_frame(cfd, &ty, &pl, &plen) == 0) {
        if (ty == 3) {
            uint32_t oid = 99;
            char key[64];
            (void)parse_object_ttl(pl, plen, &oid, key, sizeof(key));
            if (oid == 0 && strcmp(key, "vm/zero") == 0) {
                res->redeclared_o0 = 1;
            } else if (oid == 1 && strcmp(key, "vm/one") == 0) {
                res->redeclared_o1 = 1;
            } else if (oid == 0 && strcmp(key, "vm/reused") == 0) {
                res->reused_slot0 = 1;
                free(pl);
                break;
            }
        } else if (ty == 6 && plen >= 4) {
            if (rd_le(pl, 4) == 0) {
                res->saw_gone_o0 = 1;
                /* Push a dummy ACK to sweep GONE from client queue */
                send_ack(cfd, 3);
            }
        }
        free(pl);
    }
    close(cfd);
    return NULL;
}

static void pump_until(kst_client *c, int ms_budget)
{
    int elapsed = 0;
    while (elapsed < ms_budget) {
        kst_poll(c);
        struct pollfd pfd = { kst_fd(c), POLLIN | (kst_want_write(c) ? POLLOUT : 0), 0 };
        if (pfd.fd >= 0) {
            (void)poll(&pfd, 1, 10);
        }
        elapsed += 10;
    }
    kst_poll(c);
}

int main(void)
{
    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(lfd >= 0);
    int one = 1;
    assert(setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    assert(bind(lfd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
    assert(listen(lfd, 4) == 0);
    socklen_t slen = sizeof(sin);
    assert(getsockname(lfd, (struct sockaddr *)&sin, &slen) == 0);
    int port = ntohs(sin.sin_port);

    struct srv_result res;
    memset(&res, 0, sizeof(res));
    res.lfd = lfd;

    pthread_t th;
    assert(pthread_create(&th, NULL, mock_server_thread, &res) == 0);

    kst_client *c = kst_open("127.0.0.1", port, "c-sdk-test", NULL);
    assert(c != NULL);
    kst_set_default_stale_after(c, 45);
    kst_set_batch_max_rows(c, 4);

    kst_field fields[] = {
        { "cpu", KST_GAUGE, "%", 5.0, 0 },
        { "bytes", KST_COUNTER, "B", 0.0, 0 },
    };
    int sid = kst_schema(c, "vm.basic", fields, 2);
    assert(sid == 1);

    const char *attrs[] = { "host", "node1", NULL };
    int o0 = kst_object(c, "vm/zero", sid, 10, attrs);
    int o1 = kst_object_ex(c, "vm/one", sid, 10, 90, attrs);
    assert(o0 == 0 && o1 == 1);

    /* Push 6 rows BEFORE first poll: with batch_max_rows=4, first 4 seal into frame #1, remaining 2 stay in row_buf until kst_poll seals frame #2! */
    for (int i = 0; i < 6; i++) {
        kst_value v[] = { KST_F(10.0 + i), KST_U((uint64_t)i * 100) };
        int target = (i % 2 == 0) ? o0 : o1;
        assert(kst_push(c, target, 1700000000000LL + i * 10000LL, v, 2) == 0);
    }
    assert(kst_pending_rows(c) == 2);

    pump_until(c, 120);
    assert(kst_pending_rows(c) == 0);
    assert(kst_server_errors(c) == 2);

    /* Retire o0 + push 1 event so seq=3 ACK sweeps GONE, then verify slot 0 reuse! */
    assert(kst_gone(c, o0) == 0);
    assert(kst_event(c, o1, KST_INFO, "chk", "after-gone") == 0);
    pump_until(c, 120);

    int o2 = kst_object(c, "vm/reused", sid, 10, attrs);
    assert(o2 == 0);
    pump_until(c, 80);

    kst_close(c);
    assert(pthread_join(th, NULL) == 0);
    close(lfd);

    assert(res.ttl0 == 45);
    assert(res.ttl1 == 90);
    assert(res.first_batch_rows == 4);
    assert(res.second_batch_rows == 2);
    assert(res.redeclared_o0 == 1);
    assert(res.redeclared_o1 == 1);
    assert(res.saw_gone_o0 == 1);
    assert(res.reused_slot0 == 1);

    printf("test_kestrel_c_sdk: ALL PASSED (batch=%u+%u, ttl=%u/%u, 1-round multi-oid recovery, slot reuse)\n",
           res.first_batch_rows, res.second_batch_rows, res.ttl0, res.ttl1);
    return 0;
}
