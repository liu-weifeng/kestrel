# kestrel

推送式轻量监控框架：底层服务自己取数、主动推给 `kestreld`；`kestreld` 把所有对象的数据顺序追加到
按时间窗口切分的共享文件里，写入时顺手完成精简，并把突发那一段按原始分辨率另存。
用来替代 Prometheus / VictoriaMetrics + 各种 exporter 的组合。

设计文档：[`../docs/kestrel-design.md`](../docs/kestrel-design.md)（代码注释里的 `§x.y` 指向它）。

**状态：2026-11-19 在 10.8.1.195（Rust 1.93）上编译通过，57 个单测 / 集成测试和端到端脚本 `tests/e2e.sh`（24 项）全过。**
1 万对象 × 16 字段 × 10 秒的规模测试（`tests/scale.sh`，机械盘，45 分钟）也跑过：RSS 126 MB、CPU 0.6% 单核、
落盘 0.38 MB/s（约为新数据的 2 倍，全部顺序写）、`syncfs` 一次 0.3–0.7 秒（有一次 2.0 秒）、
封存在后台线程里做（一次约 0.7 秒），主循环在维护上最长停顿 3 ms、`kill -9` 后 9 秒恢复，详见设计文档 §12.1。
长范围查询（`tests/longrange.sh`，机械盘，1000 对象，模拟时钟灌数据）：1 分钟层查 1 天、5 分钟层查 7 天、1 小时层查 90 天，
页缓存命中时 2–3 ms，完全没命中时平均 0.3–0.5 秒、最慢 0.9 秒，详见 §12.2。
读文件的查询在查询线程里做，不挡收数（`tests/coldquery.sh`，2000 对象边收数边发 200 个冷查询）：最慢的查询 455 ms，
主线程在单个查询请求上最多被占 30 ms，详见 §12.3。
没测过的：SSD / NVMe 上的规模表现；Python、C 两个 SDK 只过了语法 / 编译，没有对着服务端跑过（Python SDK 的端到端脚本 `tests/sdk_python_e2e.sh` 已写好，待在测试机上跑）。

## 布局

| 目录 | 内容 |
|---|---|
| `crates/kestrel-proto` | 推送协议：帧编解码、指标集类型。无依赖 |
| `crates/kestrel-store` | 存储引擎：分层文件、聚合单元、突发检测与片段、事件日志、注册表、`Store`。只用标准库 |
| `crates/kestrel-client` | Rust SDK；`examples/hostpush.rs` 推本机 CPU / 内存 / 负载，可带模拟对象压规模 |
| `bins/kestreld` | 服务端：epoll 主线程 + `syncfs` 线程 + 封存线程 + 查询线程（默认 2 个）。依赖只有 libc |
| `sdk/python/kestrel.py` | Python SDK，单文件，只用标准库 |
| `sdk/c/kestrel.{h,c}` | C SDK，无线程，调用方定期调 `kst_poll()` |
| `etc/` | 配置示例与 systemd 单元 |

## 验证

```sh
cargo build --release --bins --examples
cargo test
cc -std=c11 -Wall -Wextra -c sdk/c/kestrel.c -o /tmp/kestrel.o
tests/e2e.sh /data/kestrel-e2e  # 约 2.5 分钟：查询接口、kill -9 重启恢复、突发片段、失联、正常退出
tests/sdk_python_e2e.sh         # 约 1.5 分钟：Python SDK 口令校验、注册推送、kill -9 后重连重发、gone 注销
tests/scale.sh /data/kestrel-scale 10000 16 10 2700  # 约 50 分钟：规模；会持续写盘
tests/longrange.sh /data/kestrel-lr  # 长范围查询的冷 / 热耗时；会丢页缓存，跑完删自己的数据
tests/coldquery.sh /data/kestrel-cold  # 约 6 分钟：边收数边发冷查询，看主循环被占多久；会丢页缓存
```

手工试：

```sh

./target/release/kestreld --data /tmp/kestrel-data flush_interval=5 &
cargo run --release --example hostpush -- 127.0.0.1:7410 --interval 1 --objects 100

curl -s 'http://127.0.0.1:7411/api/v1/stats'
curl -s 'http://127.0.0.1:7411/api/v1/objects?class=host'
curl -s "http://127.0.0.1:7411/api/v1/series?key=host/$(hostname)&from=-600&fields=cpu_pct,load1"
curl -s 'http://127.0.0.1:7411/api/v1/latest?class=sim&field=value&limit=5'
curl -s 'http://127.0.0.1:7411/api/v1/bursts?key=sim/0&data=0'
curl -s 'http://127.0.0.1:7411/api/v1/events?from=-600'
```


## 保留设置

全局一套，可以按类别（对象键里 `/` 之前的部分）覆盖，详见设计文档 §5.6、§6.2：

```
raw_span = 7200                        # 这么久以内每个采样点原样保留，之后只剩聚合层
tiers = 60:1440,300:2016,3600:2160,86400:730
class.vmcpu.raw_span = 21600           # vmcpu/… 的对象原始层留 6 小时
class.vmcpu.burst_keep_days = 0        # 突发片段永久保留
class.vmcpu.burst_file_max = 0         # 且不设文件上限（两个都是 0 才是一个都不丢）
```

给已经有数据的类别新加或去掉 `raw_span` / `tiers` 覆盖会换数据目录，以前的数据查不到（自然过期），类别划分要先定好。
带类别配置的规模表现没测过；规模、长范围查询、冷查询三项实测都是加这个功能之前跑的。

## 接入一个服务

四步：连接 → 声明指标集 → 注册对象 → 周期推一行。Rust 见 `crates/kestrel-client/src/lib.rs`
开头的例子，Python 见 `sdk/python/kestrel.py` 开头，C 见 `sdk/c/kestrel.h` 开头。

几条约定：

- 对象键是 `类别/名字`，不能含 `#`、空格。会变的东西（所在主机、显示名）放属性，不要放进键。
- 累计量原样推累计值，不要自己算速率；服务端统一换算并处理重置。
- 给数值字段设突发下限（`floor`），否则长期为 0 的序列一有动静就会被记成突发。
- 推送间隔注册后不能改；要改就是一个新对象（旧的自动退役，历史保留）。
- 一个进程推上千个对象时把 SDK 的未确认缓冲调大：要装得下一个落盘周期（默认 120 秒）再加同步时间的数据。

## 未实现

- 告警、跨对象聚合查询、直方图类型、传输加密、节点内中继（设计 §11）。
- 指标集演进：现在是变了就退役重建。
- 没有从旧的每对象环形文件布局（v1.1 及以前）迁移数据的工具；给已有数据的类别改分层目录（§5.6）也没有迁移。
- 检测器参数、落盘周期、失联 / 退役时限不能按类别配置。
- 查询接口没有鉴权；接入只有可选的预共享口令。
- `kestreld` 不会自己监控自己（只有 `/api/v1/stats`）。
- SDK 没有按变化推送（值不变就不推）的模式，都是按间隔推。
