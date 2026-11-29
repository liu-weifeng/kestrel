/*
 * kestrel C SDK 实现（设计 §3、§10；OT-S27 批量多行 DATA 帧 + 可配置失联时限 + 同连接重注册 + 槽位复用）。
 * 说明见 kestrel.h。
 */
#define _GNU_SOURCE
#include "kestrel.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define KST_MAGIC 0x4C54534Bu
#define KST_PROTO_VERSION 1
#define KST_MAX_FRAME (1u << 20)
#define KST_DEFAULT_BATCH_ROWS 1000u
#define KST_ERR_UNKNOWN_OBJECT 4u

enum { T_HELLO = 1, T_SCHEMA = 2, T_OBJECT = 3, T_DATA = 4, T_EVENT = 5, T_GONE = 6, T_PING = 7,
       T_WELCOME = 0x81, T_ACK = 0x84, T_PONG = 0x87, T_ERROR = 0x8E };

enum { ST_IDLE = 0, ST_CONNECTING = 1, ST_HELLO = 2, ST_READY = 3 };

typedef struct {
    uint8_t *p;
    uint32_t len, cap;
} buf_t;

struct schema_decl {
    char *name;
    int nfields;
    kst_field *fields;
};

struct object_decl {
    char *key;
    int sid;
    unsigned interval;
    unsigned stale_after;
    char **attrs;
    int nattrs;
    int alive;
    int gone_pending;
};

struct kst_client {
    char *host, *source, *token;
    int port;
    char hostname[256];
    uint64_t session;
    uint32_t max_buffer;
    unsigned default_stale_after;
    uint16_t batch_max_rows;

    int fd, state;
    int64_t next_try_ms, backoff_ms, last_tx_ms, connect_started_ms;

    struct schema_decl *schemas;
    int nschemas;
    struct object_decl *objects;
    int nobjects;

    buf_t ctrl;
    uint32_t ctrl_sent;
    buf_t row_buf;
    uint16_t row_count;
    buf_t q;
    uint32_t q_sent;
    uint32_t q_cur_end;
    buf_t rbuf, tmp;

    uint64_t next_seq, acked, dropped, server_errors;
};

/* ---------- 小工具 ---------- */

static void kst_close_fd(int *fdp)
{
    if (!fdp || *fdp < 0) {
        return;
    }
    int fd = *fdp;
    *fdp = -1;
    if (close(fd) != 0 && errno != EINTR) {
        fprintf(stderr, "kestrel-c-sdk: close(fd=%d) failed: %s\n", fd, strerror(errno));
    }
}

static int64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int64_t real_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static char *dup_str(const char *s)
{
    return strdup(s ? s : "");
}

static int buf_reserve(buf_t *b, uint32_t extra)
{
    if (b->len + extra <= b->cap) {
        return 0;
    }
    uint32_t cap = b->cap ? b->cap : 256;
    while (cap < b->len + extra) {
        cap *= 2;
    }
    uint8_t *p = realloc(b->p, cap);
    if (!p) {
        return -1;
    }
    b->p = p;
    b->cap = cap;
    return 0;
}

static int put_bytes(buf_t *b, const void *src, uint32_t n)
{
    if (n == 0) {
        return 0;
    }
    if (buf_reserve(b, n) < 0) {
        return -1;
    }
    memcpy(b->p + b->len, src, n);
    b->len += n;
    return 0;
}

static int put_le(buf_t *b, uint64_t v, int nbytes)
{
    uint8_t t[8];
    for (int i = 0; i < nbytes; i++) {
        t[i] = (uint8_t)(v >> (8 * i));
    }
    return put_bytes(b, t, (uint32_t)nbytes);
}

static int put_f64(buf_t *b, double d)
{
    uint64_t v;
    memcpy(&v, &d, 8);
    return put_le(b, v, 8);
}

static int put_str(buf_t *b, const char *s)
{
    size_t n = s ? strlen(s) : 0;
    if (n > 0xFFFF) {
        n = 0xFFFF;
        /* OT-S27: 在 UTF-8 字符边界处截断，避免切碎多字节字符导致服务端判 BAD_UTF8 断连。 */
        while (n > 0 && (((unsigned char)s[n]) & 0xC0) == 0x80) {
            n--;
        }
    }
    if (put_le(b, n, 2) < 0) {
        return -1;
    }
    return put_bytes(b, s, (uint32_t)n);
}

static uint64_t rd_le(const uint8_t *p, int nbytes)
{
    uint64_t v = 0;
    for (int i = 0; i < nbytes; i++) {
        v |= (uint64_t)p[i] << (8 * i);
    }
    return v;
}

static uint32_t frame_begin(buf_t *b, uint8_t type)
{
    uint32_t start = b->len;
    if (put_le(b, 0, 4) < 0 || put_le(b, type, 1) < 0) {
        b->len = start;
        return UINT32_MAX;
    }
    return start;
}

static void frame_end(buf_t *b, uint32_t start)
{
    uint32_t n = b->len - start - 4;
    for (int i = 0; i < 4; i++) {
        b->p[start + i] = (uint8_t)(n >> (8 * i));
    }
}

static void free_object_decl(struct object_decl *o)
{
    if (!o) {
        return;
    }
    for (int k = 0; k < 2 * o->nattrs; k++) {
        free(o->attrs[k]);
    }
    free(o->attrs);
    free(o->key);
    memset(o, 0, sizeof(*o));
}

/* ---------- 声明帧 ---------- */

static int enc_schema(buf_t *b, int sid, const struct schema_decl *s)
{
    uint32_t st = frame_begin(b, T_SCHEMA);
    if (st == UINT32_MAX) {
        return -1;
    }
    int r = put_le(b, (uint64_t)sid, 2);
    r |= put_str(b, s->name);
    r |= put_le(b, (uint64_t)s->nfields, 2);
    for (int i = 0; i < s->nfields; i++) {
        const kst_field *f = &s->fields[i];
        r |= put_str(b, f->name);
        r |= put_le(b, (uint64_t)f->kind, 1);
        r |= put_le(b, f->no_burst ? 1 : 0, 1);
        r |= put_str(b, f->unit);
        r |= put_f64(b, f->floor);
    }
    if (r < 0) {
        b->len = st;
        return -1;
    }
    frame_end(b, st);
    return 0;
}

static int enc_object(buf_t *b, int oid, const struct object_decl *o)
{
    uint32_t st = frame_begin(b, T_OBJECT);
    if (st == UINT32_MAX) {
        return -1;
    }
    int r = put_le(b, (uint64_t)oid, 4);
    r |= put_le(b, (uint64_t)o->sid, 2);
    r |= put_str(b, o->key);
    r |= put_le(b, o->interval, 4);
    r |= put_le(b, o->stale_after, 4); /* OT-S27：传递可配置失联时限（0 = 服务端默认） */
    r |= put_le(b, (uint64_t)o->nattrs, 2);
    for (int i = 0; i < 2 * o->nattrs; i++) {
        r |= put_str(b, o->attrs[i]);
    }
    if (r < 0) {
        b->len = st;
        return -1;
    }
    frame_end(b, st);
    return 0;
}

/* ---------- 等确认的队列与批量行封帧 ---------- */

static void q_drop_front(kst_client *c, uint32_t n)
{
    memmove(c->q.p, c->q.p + n, c->q.len - n);
    c->q.len -= n;
    c->q_sent = c->q_sent > n ? c->q_sent - n : 0;
    c->q_cur_end = c->q_cur_end > n ? c->q_cur_end - n : 0;
}

static void q_note_dropped(kst_client *c, const uint8_t *frame)
{
    if (frame[4] == T_GONE) {
        uint32_t oid = (uint32_t)rd_le(frame + 5, 4);
        if (oid < (uint32_t)c->nobjects) {
            c->objects[oid].gone_pending = 0;
        }
    }
}

static void q_ack(kst_client *c, uint64_t seq)
{
    uint32_t off = 0;
    while (off + 5 <= c->q.len) {
        const uint8_t *f = c->q.p + off;
        uint32_t flen = (uint32_t)rd_le(f, 4) + 4;
        if (f[4] == T_GONE) {
            if (off + flen > c->q_sent) {
                break;
            }
        } else if (rd_le(f + 5, 8) > seq) {
            break;
        }
        q_note_dropped(c, f);
        off += flen;
    }
    if (off > 0) {
        q_drop_front(c, off);
    }
    if (seq > c->acked) {
        c->acked = seq;
    }
}

static int q_append_tmp(kst_client *c)
{
    uint32_t flen = c->tmp.len;
    while (c->q.len > 0 && c->q.len + flen > c->max_buffer) {
        uint32_t first = (uint32_t)rd_le(c->q.p, 4) + 4;
        if (c->q_sent > 0 && c->q_sent < first) {
            break;
        }
        q_note_dropped(c, c->q.p);
        q_drop_front(c, first);
        c->dropped++;
    }
    if (c->q.len > 0 && c->q.len + flen > c->max_buffer) {
        c->dropped++;
        return -1;
    }
    return put_bytes(&c->q, c->tmp.p, flen);
}

/* OT-S27：将 row_buf 里累积的多行一次性封为一帧 T_DATA 入队。 */
static int seal_rows(kst_client *c)
{
    if (!c || c->row_count == 0) {
        return 0;
    }
    buf_t *b = &c->tmp;
    b->len = 0;
    uint32_t st = frame_begin(b, T_DATA);
    if (st == UINT32_MAX) {
        return -1;
    }
    int r = put_le(b, c->next_seq, 8);
    r |= put_le(b, c->row_count, 2);
    r |= put_bytes(b, c->row_buf.p, c->row_buf.len);
    if (r < 0) {
        b->len = 0;
        return -1;
    }
    frame_end(b, st);
    c->next_seq++;
    c->row_buf.len = 0;
    c->row_count = 0;
    return q_append_tmp(c);
}

/* ---------- 连接 ---------- */

static void conn_fail(kst_client *c, int64_t now)
{
    kst_close_fd(&c->fd);
    c->state = ST_IDLE;
    c->ctrl.len = 0;
    c->ctrl_sent = 0;
    c->rbuf.len = 0;
    c->q_sent = 0;
    c->q_cur_end = 0;
    c->next_try_ms = now + c->backoff_ms;
    c->backoff_ms = c->backoff_ms * 2 > 30000 ? 30000 : c->backoff_ms * 2;
}

static int start_connect(kst_client *c, int64_t now)
{
    char port[16];
    struct addrinfo hints, *res = NULL;
    snprintf(port, sizeof(port), "%d", c->port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(c->host, port, &hints, &res) != 0 || !res) {
        return -1;
    }
    int fd = socket(res->ai_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        freeaddrinfo(res);
        return -1;
    }
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    int rc = connect(fd, res->ai_addr, res->ai_addrlen);
    freeaddrinfo(res);
    if (rc < 0 && errno != EINPROGRESS) {
        kst_close_fd(&fd);
        return -1;
    }
    c->fd = fd;
    c->state = ST_CONNECTING;
    c->connect_started_ms = now;
    return 0;
}

static int queue_hello(kst_client *c)
{
    uint32_t st = frame_begin(&c->ctrl, T_HELLO);
    if (st == UINT32_MAX) {
        return -1;
    }
    int r = put_le(&c->ctrl, KST_MAGIC, 4);
    r |= put_le(&c->ctrl, KST_PROTO_VERSION, 2);
    r |= put_str(&c->ctrl, c->source);
    r |= put_str(&c->ctrl, c->hostname);
    r |= put_le(&c->ctrl, c->session, 8);
    r |= put_str(&c->ctrl, c->token);
    if (r < 0) {
        c->ctrl.len = st;
        return -1;
    }
    frame_end(&c->ctrl, st);
    return 0;
}

static int send_some(kst_client *c, const uint8_t *p, uint32_t len, uint32_t *sent, int64_t now)
{
    while (*sent < len) {
        ssize_t n = send(c->fd, p + *sent, len - *sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return 0;
            }
            return -1;
        }
        *sent += (uint32_t)n;
        c->last_tx_ms = now;
    }
    return 1;
}

static int do_write(kst_client *c, int64_t now)
{
    if (c->state == ST_READY && c->row_count > 0) {
        (void)seal_rows(c);
    }
    for (;;) {
        if (c->q_sent == c->q_cur_end && c->ctrl_sent < c->ctrl.len) {
            int r = send_some(c, c->ctrl.p, c->ctrl.len, &c->ctrl_sent, now);
            if (r <= 0) {
                return r;
            }
            c->ctrl.len = 0;
            c->ctrl_sent = 0;
            continue;
        }
        if (c->state != ST_READY) {
            return 0;
        }
        if (c->q_sent == c->q_cur_end) {
            if (c->q_sent >= c->q.len) {
                return 0;
            }
            c->q_cur_end = c->q.len;
        }
        int r = send_some(c, c->q.p, c->q_cur_end, &c->q_sent, now);
        if (r <= 0) {
            return r;
        }
    }
}

static int on_welcome(kst_client *c, const uint8_t *payload, uint32_t len)
{
    if (len < 18) {
        return -1;
    }
    q_ack(c, rd_le(payload + 10, 8));
    for (int i = 0; i < c->nschemas; i++) {
        if (enc_schema(&c->ctrl, i + 1, &c->schemas[i]) < 0) {
            return -1;
        }
    }
    for (int i = 0; i < c->nobjects; i++) {
        if ((c->objects[i].alive || c->objects[i].gone_pending) && enc_object(&c->ctrl, i, &c->objects[i]) < 0) {
            return -1;
        }
    }
    c->state = ST_READY;
    c->backoff_ms = 1000;
    return 0;
}

static void on_error_frame(kst_client *c, const uint8_t *payload, uint32_t plen)
{
    c->server_errors++;
    if (plen < 6) {
        return;
    }
    uint16_t code = (uint16_t)rd_le(payload, 2);
    uint32_t ref_oid = (uint32_t)rd_le(payload + 2, 4);
    if (code == KST_ERR_UNKNOWN_OBJECT && ref_oid < (uint32_t)c->nobjects && c->objects[ref_oid].alive) {
        int sid = c->objects[ref_oid].sid;
        if (sid >= 1 && sid <= c->nschemas) {
            (void)enc_schema(&c->ctrl, sid, &c->schemas[sid - 1]);
        }
        (void)enc_object(&c->ctrl, (int)ref_oid, &c->objects[ref_oid]);
    }
}

static int do_read(kst_client *c)
{
    for (;;) {
        if (buf_reserve(&c->rbuf, 4096) < 0) {
            return -1;
        }
        ssize_t n = recv(c->fd, c->rbuf.p + c->rbuf.len, c->rbuf.cap - c->rbuf.len, 0);
        if (n == 0) {
            return -1;
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            return -1;
        }
        c->rbuf.len += (uint32_t)n;
    }
    uint32_t off = 0;
    while (c->rbuf.len - off >= 4) {
        uint32_t flen = (uint32_t)rd_le(c->rbuf.p + off, 4);
        if (flen == 0 || flen > KST_MAX_FRAME) {
            return -1;
        }
        if (c->rbuf.len - off < 4 + flen) {
            break;
        }
        uint8_t type = c->rbuf.p[off + 4];
        const uint8_t *payload = c->rbuf.p + off + 5;
        uint32_t plen = flen - 1;
        off += 4 + flen;
        if (c->state == ST_HELLO) {
            if (type != T_WELCOME || on_welcome(c, payload, plen) < 0) {
                if (type == T_ERROR) {
                    c->server_errors++;
                }
                return -1;
            }
        } else if (type == T_ACK && plen >= 8) {
            q_ack(c, rd_le(payload, 8));
        } else if (type == T_ERROR) {
            on_error_frame(c, payload, plen);
        }
    }
    if (off > 0) {
        memmove(c->rbuf.p, c->rbuf.p + off, c->rbuf.len - off);
        c->rbuf.len -= off;
    }
    return 0;
}

/* ---------- 对外接口 ---------- */

kst_client *kst_open(const char *host, int port, const char *source, const char *token)
{
    kst_client *c = calloc(1, sizeof(*c));
    if (!c) {
        return NULL;
    }
    c->host = dup_str(host);
    c->source = dup_str(source);
    c->token = dup_str(token);
    if (!c->host || !c->source || !c->token) {
        free(c->host);
        free(c->source);
        free(c->token);
        free(c);
        return NULL;
    }
    c->port = port > 0 ? port : 7410;
    if (gethostname(c->hostname, sizeof(c->hostname) - 1) != 0) {
        strcpy(c->hostname, "unknown");
    }
    c->hostname[sizeof(c->hostname) - 1] = '\0';
    c->session = ((uint64_t)real_ms() * 1000003u) ^ ((uint64_t)getpid() << 40) ^ (uint64_t)(uintptr_t)c;
    c->session |= 1;
    c->max_buffer = 4u << 20;
    c->default_stale_after = 0;
    c->batch_max_rows = KST_DEFAULT_BATCH_ROWS;
    c->fd = -1;
    c->state = ST_IDLE;
    c->backoff_ms = 1000;
    c->next_seq = 1;
    return c;
}

void kst_set_max_buffer(kst_client *c, uint32_t bytes)
{
    if (!c) {
        return;
    }
    c->max_buffer = bytes < 65536 ? 65536 : bytes;
}

void kst_set_default_stale_after(kst_client *c, unsigned stale_after_sec)
{
    if (!c) {
        return;
    }
    c->default_stale_after = stale_after_sec;
}

void kst_set_batch_max_rows(kst_client *c, uint16_t max_rows)
{
    if (!c) {
        return;
    }
    if (max_rows < 1) {
        max_rows = 1;
    } else if (max_rows > KST_DEFAULT_BATCH_ROWS) {
        max_rows = KST_DEFAULT_BATCH_ROWS;
    }
    c->batch_max_rows = max_rows;
}

int kst_flush_batch(kst_client *c)
{
    return seal_rows(c);
}

void kst_close(kst_client *c)
{
    if (!c) {
        return;
    }
    (void)seal_rows(c);
    if (c->state == ST_READY) {
        (void)do_write(c, mono_ms());
    }
    kst_close_fd(&c->fd);
    for (int i = 0; i < c->nschemas; i++) {
        for (int k = 0; k < c->schemas[i].nfields; k++) {
            free((char *)c->schemas[i].fields[k].name);
            free((char *)c->schemas[i].fields[k].unit);
        }
        free(c->schemas[i].fields);
        free(c->schemas[i].name);
    }
    for (int i = 0; i < c->nobjects; i++) {
        free_object_decl(&c->objects[i]);
    }
    free(c->schemas);
    free(c->objects);
    free(c->ctrl.p);
    free(c->row_buf.p);
    free(c->q.p);
    free(c->rbuf.p);
    free(c->tmp.p);
    free(c->host);
    free(c->source);
    free(c->token);
    free(c);
}

int kst_schema(kst_client *c, const char *name, const kst_field *fields, int nfields)
{
    if (!c || !name || !fields || nfields < 1 || nfields > 64 || c->nschemas >= 0xFFFF) {
        return -1;
    }
    struct schema_decl *arr = realloc(c->schemas, sizeof(*arr) * (size_t)(c->nschemas + 1));
    if (!arr) {
        return -1;
    }
    c->schemas = arr;
    struct schema_decl *s = &arr[c->nschemas];
    s->name = dup_str(name);
    s->nfields = nfields;
    s->fields = calloc((size_t)nfields, sizeof(kst_field));
    if (!s->name || !s->fields) {
        free(s->name);
        free(s->fields);
        return -1;
    }
    for (int i = 0; i < nfields; i++) {
        s->fields[i] = fields[i];
        s->fields[i].name = dup_str(fields[i].name);
        s->fields[i].unit = dup_str(fields[i].unit);
        if (!s->fields[i].name || !s->fields[i].unit) {
            for (int k = 0; k <= i; k++) {
                free((char *)s->fields[k].name);
                free((char *)s->fields[k].unit);
            }
            free(s->fields);
            free(s->name);
            return -1;
        }
    }
    c->nschemas++;
    if (c->state == ST_READY) {
        (void)enc_schema(&c->ctrl, c->nschemas, s);
    }
    return c->nschemas;
}

static int fill_object_decl(
    struct object_decl *out,
    const char *key,
    int sid,
    unsigned interval_s,
    unsigned stale_after_sec,
    const char *const *attrs,
    int nattrs
)
{
    memset(out, 0, sizeof(*out));
    out->key = dup_str(key);
    out->attrs = calloc((size_t)(2 * nattrs + 1), sizeof(char *));
    if (!out->key || !out->attrs) {
        free(out->key);
        free(out->attrs);
        return -1;
    }
    for (int i = 0; i < 2 * nattrs; i++) {
        out->attrs[i] = dup_str(attrs[i]);
        if (!out->attrs[i]) {
            for (int k = 0; k < i; k++) {
                free(out->attrs[k]);
            }
            free(out->attrs);
            free(out->key);
            return -1;
        }
    }
    out->nattrs = nattrs;
    out->sid = sid;
    out->interval = interval_s ? interval_s : 1;
    out->stale_after = stale_after_sec;
    out->alive = 1;
    return 0;
}

int kst_object_ex(
    kst_client *c,
    const char *key,
    int sid,
    unsigned interval_s,
    unsigned stale_after_sec,
    const char *const *attrs
)
{
    if (!c || !key || sid < 1 || sid > c->nschemas) {
        return -1;
    }
    int nattrs = 0;
    if (attrs) {
        while (attrs[2 * nattrs] && attrs[2 * nattrs + 1]) {
            nattrs++;
        }
    }
    if (nattrs > 64) {
        return -1;
    }

    struct object_decl fresh;
    if (fill_object_decl(&fresh, key, sid, interval_s, stale_after_sec, attrs, nattrs) < 0) {
        return -1;
    }

    int oid = -1;
    for (int i = 0; i < c->nobjects; i++) {
        if (c->objects[i].alive && c->objects[i].sid == sid && strcmp(c->objects[i].key, key) == 0) {
            free_object_decl(&c->objects[i]);
            c->objects[i] = fresh;
            oid = i;
            break;
        }
    }
    if (oid < 0) {
        for (int i = 0; i < c->nobjects; i++) {
            if (!c->objects[i].alive && !c->objects[i].gone_pending) {
                free_object_decl(&c->objects[i]);
                c->objects[i] = fresh;
                oid = i;
                break;
            }
        }
    }
    if (oid < 0) {
        struct object_decl *arr = realloc(c->objects, sizeof(*arr) * (size_t)(c->nobjects + 1));
        if (!arr) {
            free_object_decl(&fresh);
            return -1;
        }
        c->objects = arr;
        oid = c->nobjects++;
        c->objects[oid] = fresh;
    }
    if (c->state == ST_READY) {
        (void)enc_object(&c->ctrl, oid, &c->objects[oid]);
    }
    return oid;
}

int kst_object(kst_client *c, const char *key, int sid, unsigned interval_s, const char *const *attrs)
{
    if (!c) {
        return -1;
    }
    return kst_object_ex(c, key, sid, interval_s, c->default_stale_after, attrs);
}

int kst_push(kst_client *c, int oid, int64_t ts_ms, const kst_value *vals, int nvals)
{
    if (!c || oid < 0 || oid >= c->nobjects || !c->objects[oid].alive || (nvals > 0 && !vals)) {
        return -1;
    }
    const struct object_decl *o = &c->objects[oid];
    const struct schema_decl *s = &c->schemas[o->sid - 1];
    if (ts_ms == 0) {
        int64_t step = (int64_t)o->interval * 1000;
        ts_ms = (real_ms() + step / 2) / step * step;
    }
    uint64_t mask = 0;
    uint32_t present_cnt = 0;
    for (int i = 0; i < s->nfields && i < nvals; i++) {
        if (vals[i].present) {
            mask |= (uint64_t)1 << i;
            present_cnt++;
        }
    }
    uint32_t row_bytes = 20u + 8u * present_cnt;
    if (c->row_count >= c->batch_max_rows ||
        (c->row_count > 0 && 15u + c->row_buf.len + row_bytes > (KST_MAX_FRAME / 2u))) {
        if (seal_rows(c) < 0) {
            return -1;
        }
    }
    uint32_t prev_len = c->row_buf.len;
    int r = put_le(&c->row_buf, (uint64_t)oid, 4);
    r |= put_le(&c->row_buf, (uint64_t)ts_ms, 8);
    r |= put_le(&c->row_buf, mask, 8);
    for (int i = 0; i < s->nfields && i < nvals; i++) {
        if (!vals[i].present) {
            continue;
        }
        if (s->fields[i].kind == KST_GAUGE) {
            r |= put_f64(&c->row_buf, vals[i].f);
        } else {
            r |= put_le(&c->row_buf, vals[i].u, 8);
        }
    }
    if (r < 0) {
        c->row_buf.len = prev_len;
        return -1;
    }
    c->row_count++;
    if (c->row_count >= c->batch_max_rows) {
        return seal_rows(c);
    }
    return 0;
}

int kst_event(kst_client *c, int oid, int severity, const char *code, const char *text)
{
    if (!c || oid >= c->nobjects) {
        return -1;
    }
    if (seal_rows(c) < 0) {
        return -1;
    }
    buf_t *b = &c->tmp;
    b->len = 0;
    uint32_t st = frame_begin(b, T_EVENT);
    if (st == UINT32_MAX) {
        return -1;
    }
    uint64_t seq = c->next_seq;
    uint32_t woid = oid < 0 ? 0xFFFFFFFFu : (uint32_t)oid;
    int r = put_le(b, seq, 8);
    r |= put_le(b, woid, 4);
    r |= put_le(b, (uint64_t)real_ms(), 8);
    r |= put_le(b, (uint64_t)(severity & 0xFF), 1);
    r |= put_str(b, code);
    r |= put_str(b, text);
    if (r < 0) {
        return -1;
    }
    frame_end(b, st);
    c->next_seq++;
    return q_append_tmp(c);
}

int kst_gone(kst_client *c, int oid)
{
    if (!c || oid < 0 || oid >= c->nobjects || !c->objects[oid].alive) {
        return -1;
    }
    if (seal_rows(c) < 0) {
        return -1;
    }
    buf_t *b = &c->tmp;
    b->len = 0;
    uint32_t st = frame_begin(b, T_GONE);
    if (st == UINT32_MAX || put_le(b, (uint64_t)oid, 4) < 0) {
        return -1;
    }
    frame_end(b, st);
    c->objects[oid].alive = 0;
    c->objects[oid].gone_pending = 1;
    if (q_append_tmp(c) < 0) {
        c->objects[oid].gone_pending = 0;
        return -1;
    }
    return 0;
}

int kst_poll(kst_client *c)
{
    if (!c) {
        return 0;
    }
    int64_t now = mono_ms();
    if (c->state == ST_IDLE) {
        if (now < c->next_try_ms) {
            return 0;
        }
        if (start_connect(c, now) < 0) {
            conn_fail(c, now);
            return 0;
        }
    }
    if (c->state == ST_CONNECTING) {
        struct pollfd p = { c->fd, POLLOUT, 0 };
        int r = poll(&p, 1, 0);
        if (r == 0) {
            if (now - c->connect_started_ms > 5000) {
                conn_fail(c, now);
            }
            return 0;
        }
        int err = 0;
        socklen_t el = sizeof(err);
        if (r < 0 || getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err != 0) {
            conn_fail(c, now);
            return 0;
        }
        c->ctrl.len = 0;
        c->ctrl_sent = 0;
        c->rbuf.len = 0;
        c->q_sent = 0;
        c->q_cur_end = 0;
        if (queue_hello(c) < 0) {
            conn_fail(c, now);
            return 0;
        }
        c->state = ST_HELLO;
        c->last_tx_ms = now;
    }

    if (do_write(c, now) < 0 || do_read(c) < 0 || do_write(c, now) < 0) {
        conn_fail(c, now);
        return 0;
    }
    if (c->state == ST_HELLO && now - c->connect_started_ms > 15000) {
        conn_fail(c, now);
        return 0;
    }
    if (c->state == ST_READY && now - c->last_tx_ms > 15000 && c->ctrl.len == 0) {
        uint32_t st = frame_begin(&c->ctrl, T_PING);
        if (st != UINT32_MAX && put_le(&c->ctrl, (uint64_t)now, 8) == 0) {
            frame_end(&c->ctrl, st);
        } else if (st != UINT32_MAX) {
            c->ctrl.len = st;
        }
        c->last_tx_ms = now;
    }
    return c->state == ST_READY;
}

int kst_fd(const kst_client *c)
{
    return c ? c->fd : -1;
}

int kst_want_write(const kst_client *c)
{
    if (!c || c->fd < 0) {
        return 0;
    }
    if (c->state == ST_CONNECTING) {
        return 1;
    }
    return c->ctrl_sent < c->ctrl.len || (c->state == ST_READY && (c->q_sent < c->q.len || c->row_count > 0));
}

uint32_t kst_queued_bytes(const kst_client *c)
{
    if (!c) {
        return 0;
    }
    uint32_t pending = c->row_count > 0 ? (15u + c->row_buf.len) : 0;
    return c->q.len + pending;
}

uint32_t kst_pending_rows(const kst_client *c)
{
    return c ? c->row_count : 0;
}

uint64_t kst_dropped_frames(const kst_client *c)
{
    return c ? c->dropped : 0;
}

uint64_t kst_server_errors(const kst_client *c)
{
    return c ? c->server_errors : 0;
}
