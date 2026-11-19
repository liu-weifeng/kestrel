# kestrel — 协作约定

- 设计文档是 `../docs/kestrel-design.md`（ferrostack 顶层仓）。改行为先改文档再改代码；代码注释用 `§x.y` 指向它。
- **开发机不编译、不测试**；编译 / 测试在测试机上做。写代码要尽量保证可编译，但不要为此在开发机跑 cargo / cc。
- 依赖：`kestrel-proto`、`kestrel-store`、`kestrel-client` 只用标准库；`kestreld` 只多一个 `libc`。
  加依赖前先想能不能不加，「资源占用低、部署简单」是这个项目存在的理由。
- 线上协议（`kestrel-proto`）改动必须同时改三处 SDK：`crates/kestrel-client`、`sdk/python/kestrel.py`、`sdk/c/kestrel.c`，
  以及设计文档 §3.2 的表。不兼容的改动要升 `PROTO_VERSION`。
- 盘上格式（`seg.rs` 的块与段、`rows.rs` 的行、`cell.rs` 的单元、`burst.rs`、`events.rs`、`registry.rs` 的记录）改动要升对应的版本号或魔数，
  并说明旧文件怎么办。
- `kestrel-store` 不开线程、不取系统时间：当前时间由调用方传入。新逻辑保持这一点，测试才能是确定的。
  封存也一样：store 只给出 `next_seal` → `SealJob::run` → `finish_seal` 三步，线程由 `kestreld` 开；同一时间只能有一个封存任务在外面。
- 主线程（epoll 循环）里不做可能等磁盘的读：读文件的查询一律走 `plan_*`（主线程，只动内存）→ `run`（查询线程）。
  新加查询接口时照这个拆；`run` 那一半不能碰 Store，只能用计划里带的句柄、路径和拷出来的数据。
- 落盘顺序「先原始层、后聚合层」是崩溃恢复（§5.5）的前提，不要改。
- 封存后被取代的旧日志必须等下一次 `syncfs` 成功后才删（`take_superseded` → 同步 → `remove_superseded`），不要提前删。
- `cargo build --release --examples` 不会重建 `kestreld`，要带 `--bins`。
- C SDK 里往缓冲区写多个字段时每个 `put_*` 单独成句，不要写成 `a | b | c`（操作数求值顺序没有保证）。
- 段存储里的层号不是固定的（全局一套在前，各类别自己的在后，快照层最后）：要读写某个对象的数据，层号从它的策略
  （`Store::policy_of` → `Policy`，或 `LiveObj` 里的 `raw_tier` / `tiers`）取，不要写死 0 或 `1 + i`。
- 不要在仓库里放 `target/` 产物。
