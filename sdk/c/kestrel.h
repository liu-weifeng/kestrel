/*
 * kestrel C SDK（设计 §10）。
 *
 * 不开线程：所有网络收发都在 kst_poll() 里做，且都是非阻塞的（只有域名解析可能阻塞，
 * 建议直接给 IP）。调用方要定期调 kst_poll()，至少每秒一次；有自己事件循环的程序
 * （如 QEMU）可以用 kst_fd() 把描述符挂进去，可读或可写时调 kst_poll()。
 *
 * kst_push() / kst_event() 只往内存里放数据。连接断了会自动退避重连、重新声明、
 * 把没确认的数据重发（设计 §3.4）。同一个 kst_client 不能被多个线程同时使用。
 *
 *     kst_client *c = kst_open("10.0.0.9", 7410, "qemu", NULL);
 *     kst_field f[] = {
 *         { "cpu_pct", KST_GAUGE, "%", 10.0, 0 },
 *         { "wr_bytes", KST_COUNTER, "B", 0.0, 0 },
 *         { "power", KST_STATE, "", 0.0, 0 },
 *     };
 *     int sid = kst_schema(c, "vm.basic", f, 3);
 *     const char *attrs[] = { "host", "node1", NULL };
 *     int vm = kst_object(c, "vm/3f2a", sid, 10, attrs);
 *     ...
 *     kst_value v[] = { KST_F(12.5), KST_U(123456), KST_U(1) };
 *     kst_push(c, vm, 0, v, 3);       // 每 10 秒
 *     kst_poll(c);                    // 定期
 */
#ifndef KESTREL_H
#define KESTREL_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { KST_GAUGE = 0, KST_COUNTER = 1, KST_STATE = 2 };
enum { KST_INFO = 0, KST_WARN = 1, KST_ERROR = 2, KST_CRITICAL = 3 };

typedef struct kst_client kst_client;

typedef struct {
    const char *name;
    int kind;          /* KST_GAUGE / KST_COUNTER / KST_STATE */
    const char *unit;  /* 可以为 NULL */
    double floor;      /* 突发下限，0 = 不设（设计 §6.2） */
    int no_burst;      /* 非 0 = 不对这个字段做突发检测 */
} kst_field;

typedef struct {
    int present;       /* 0 = 这次没有这个字段 */
    double f;          /* 瞬时值字段用 */
    uint64_t u;        /* 累计量、状态字段用 */
} kst_value;

#define KST_F(x)  { 1, (x), 0 }
#define KST_U(x)  { 1, 0.0, (x) }
#define KST_NONE  { 0, 0.0, 0 }

/* 建立客户端。不立即连接，第一次 kst_poll() 时才连。token 可以为 NULL。失败返回 NULL。 */
kst_client *kst_open(const char *host, int port, const char *source, const char *token);

/* 未确认数据的缓冲上限（字节），默认 4 MiB。满了丢最旧的。
 * 要装得下服务端一个落盘周期（默认 120 秒）再加同步时间的数据，每行约 20 + 8 × 字段数 字节。 */
void kst_set_max_buffer(kst_client *c, uint32_t bytes);

/* 尽力把手头的数据发一次，然后关闭并释放。不等确认。 */
void kst_close(kst_client *c);

/* 声明指标集，返回编号（> 0）；出错返回 -1。字段数 1..64。 */
int kst_schema(kst_client *c, const char *name, const kst_field *fields, int nfields);

/* 注册对象，返回对象编号（>= 0）；出错返回 -1。
 * attrs 是 "k","v","k","v",...,NULL 这样的数组，可以为 NULL。 */
int kst_object(kst_client *c, const char *key, int sid, unsigned interval_s, const char *const *attrs);

/* 推一行。ts_ms 为 0 时取当前时间按间隔对齐。vals 按指标集的字段顺序。返回 0 / -1。 */
int kst_push(kst_client *c, int oid, int64_t ts_ms, const kst_value *vals, int nvals);

/* 推一条事件。oid 为 -1 表示不属于任何对象。返回 0 / -1。 */
int kst_event(kst_client *c, int oid, int severity, const char *code, const char *text);

/* 注销对象。之前推的数据会先发出去。返回 0 / -1。 */
int kst_gone(kst_client *c, int oid);

/* 驱动网络收发：连接 / 重连、发送、收确认。非阻塞。
 * 返回 1 = 已连接，0 = 未连接（正在连或在等重连）。 */
int kst_poll(kst_client *c);

/* 当前的套接字，没有则 -1。配合 kst_want_write() 挂进调用方的事件循环。 */
int kst_fd(const kst_client *c);
int kst_want_write(const kst_client *c);

/* 状态：未确认的字节数、因缓冲满丢掉的帧数、服务端回的错误数。 */
uint32_t kst_queued_bytes(const kst_client *c);
uint64_t kst_dropped_frames(const kst_client *c);
uint64_t kst_server_errors(const kst_client *c);

#ifdef __cplusplus
}
#endif

#endif /* KESTREL_H */
