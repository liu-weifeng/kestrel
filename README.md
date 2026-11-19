# kestrel

推送式轻量监控框架：底层服务自己取数、主动推给 `kestreld`；`kestreld` 把每个监控对象存成
一个定长的分层环形文件，写入时顺手完成精简，并把突发那一段按原始分辨率另存。
用来替代 Prometheus / VictoriaMetrics + 各种 exporter 的组合。

设计文档：[`../docs/kestrel-design.md`](../docs/kestrel-design.md)（代码注释里的 `§x.y` 指向它）。

**状态：框架代码已写完，未编译、未测试。** 只做过 Python SDK 的语法检查。

## 布局

| 目录 | 内容 |
|---|---|
| `crates/kestrel-proto` | 推送协议：帧编解码、指标集类型。无依赖 |
| `crates/kestrel-store` | 存储引擎：分层文件、聚合单元、突发检测与片段、事件日志、注册表、`Store`。只用标准库 |
| `crates/kestrel-client` | Rust SDK；`examples/hostpush.rs` 推本机 CPU / 内存 / 负载，可带模拟对象压规模 |
| `bins/kestreld` | 服务端：单线程 epoll + 一个 `syncfs` 线程。依赖只有 libc |
| `sdk/python/kestrel.py` | Python SDK，单文件，只用标准库 |
| `sdk/c/kestrel.{h,c}` | C SDK，无线程，调用方定期调 `kst_poll()` |
| `etc/` | 配置示例与 systemd 单元 |

## 首次验证（到测试机上做）

```sh
cargo build --release
cargo test                      # 首次编译预期有类型 / 借用错误要修
cc -Wall -Wextra -c sdk/c/kestrel.c -o /tmp/kestrel.o

./target/release/kestreld --data /tmp/kestrel-data flush_interval=5 &
cargo run --release --example hostpush -- 127.0.0.1:7410 --interval 1 --objects 100

curl -s 'http://127.0.0.1:7411/api/v1/stats'
curl -s 'http://127.0.0.1:7411/api/v1/objects?class=host'
curl -s "http://127.0.0.1:7411/api/v1/series?key=host/$(hostname)&from=-600&fields=cpu_pct,load1"
curl -s 'http://127.0.0.1:7411/api/v1/latest?class=sim&field=value&limit=5'
curl -s 'http://127.0.0.1:7411/api/v1/bursts?key=sim/0&data=0'
curl -s 'http://127.0.0.1:7411/api/v1/events?from=-600'
```

之后按设计文档 §12 的第 3–5 步：杀掉重启看重连与恢复、加负载看突发片段、1 万对象看资源。

## 接入一个服务

四步：连接 → 声明指标集 → 注册对象 → 周期推一行。Rust 见 `crates/kestrel-client/src/lib.rs`
开头的例子，Python 见 `sdk/python/kestrel.py` 开头，C 见 `sdk/c/kestrel.h` 开头。

几条约定：

- 对象键是 `类别/名字`，不能含 `#`、空格。会变的东西（所在主机、显示名）放属性，不要放进键。
- 累计量原样推累计值，不要自己算速率；服务端统一换算并处理重置。
- 给数值字段设突发下限（`floor`），否则长期为 0 的序列一有动静就会被记成突发。
- 推送间隔注册后不能改；要改就是一个新对象（旧的自动退役，历史保留）。

## 未实现

- 告警、跨对象聚合查询、直方图类型、传输加密、节点内中继（设计 §11）。
- 指标集演进：现在是变了就退役重建。
- 查询接口没有鉴权；接入只有可选的预共享口令。
- `kestreld` 不会自己监控自己（只有 `/api/v1/stats`）。
- SDK 没有按变化推送（值不变就不推）的模式，都是按间隔推。
