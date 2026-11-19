//! Store 的端到端测试：推入 → 查询、重启恢复、突发片段、对象生命周期。

use std::path::PathBuf;

use kestrel_proto::{pack_values, FieldDef, Schema};
use kestrel_store::{pick_tier, Layout, ObjState, PushError, Store, StoreCfg, TierCfg};

/// 60 的倍数，所以是 1 分钟桶的起点。
const T0: u32 = 1_700_000_040;

fn tmpdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kestrel-it-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn schema() -> Schema {
    Schema::new(
        "vm.basic",
        vec![FieldDef::gauge("cpu", "%"), FieldDef::counter("bytes", "B"), FieldDef::state("power")],
    )
}

fn reg(s: &mut Store, key: &str, now: u32) -> u64 {
    s.register(key, &schema(), 10, 0, &[("host".to_string(), "n1".to_string())], "test", "n1", now).unwrap()
}

/// 推一行：时间 `ts`（秒），当前时间也取 `ts`。
fn push(s: &mut Store, id: u64, ts: u32, cpu: f64, bytes: u64, power: u64) -> Result<(), PushError> {
    let (mask, vals) = pack_values(&[Some(cpu.to_bits()), Some(bytes), Some(power)]);
    s.push(id, ts as i64 * 1000, mask, &vals, ts)
}

#[test]
fn push_then_query_raw_and_aggregate() {
    let dir = tmpdir("basic");
    let mut s = Store::open(&dir, StoreCfg::default(), T0).unwrap();
    let id = reg(&mut s, "vm/a", T0);
    for i in 0..12u32 {
        let power = if i < 6 { 1 } else { 2 };
        push(&mut s, id, T0 + 10 * i, i as f64, 1000 * i as u64, power).unwrap();
    }
    let now = T0 + 110;

    // 最新值从内存出
    let (t, vals) = s.latest(id).unwrap();
    assert_eq!(t, T0 + 110);
    assert_eq!(vals[0], 11.0);

    // 原始层
    let raw = s.query_series(id, &[], T0, T0 + 119, 600, Some(0), now).unwrap();
    assert!(raw.raw);
    assert_eq!(raw.step, 10);
    assert_eq!(raw.t.len(), 12);
    assert_eq!(raw.cols[0].v[7], 7.0);
    // 累计量换成每秒速率；第一个点没有上一个值
    assert!(raw.cols[1].v[0].is_nan());
    assert_eq!(raw.cols[1].v[5], 100.0);
    assert_eq!(raw.cols[2].v[6], 2.0);

    // 1 分钟层：两个桶
    let agg = s.query_series(id, &[], T0, T0 + 119, 600, Some(1), now).unwrap();
    assert!(!agg.raw);
    assert_eq!(agg.t, vec![T0, T0 + 60]);
    let cpu = &agg.cols[0];
    assert_eq!(cpu.v[0], 2.5);
    assert_eq!(cpu.min[0], 0.0);
    assert_eq!(cpu.max[0], 5.0);
    assert_eq!(cpu.count[0], 6);
    assert_eq!(cpu.tmax[0], T0 + 50);
    assert_eq!(cpu.v[1], 8.5);
    let bytes = &agg.cols[1];
    assert_eq!(bytes.count[0], 5);
    assert_eq!(bytes.v[0], 100.0);
    let power = &agg.cols[2];
    assert_eq!(power.mask[0], 1 << 1);
    assert_eq!(power.mask[1], 1 << 2);
    assert_eq!(power.v[1], 2.0);
    assert_eq!(power.count[0], 0);
    assert_eq!(power.count[1], 1);

    // 只要一个字段
    let one = s.query_series(id, &["cpu".to_string()], T0, T0 + 119, 600, Some(0), now).unwrap();
    assert_eq!(one.cols.len(), 1);
    assert!(s.query_series(id, &["nope".to_string()], T0, T0 + 119, 600, None, now).is_err());

    // 状态变化记了一条事件
    let evs = s.query_events(T0 as i64 * 1000, (T0 + 200) as i64 * 1000, Some(id), 100).unwrap();
    let states: Vec<&str> = evs.iter().filter(|e| e.code == "state").map(|e| e.text.as_str()).collect();
    assert_eq!(states, vec!["power: 1 -> 2"]);
}

#[test]
fn rejects_duplicates_and_out_of_range() {
    let dir = tmpdir("reject");
    let mut s = Store::open(&dir, StoreCfg::default(), T0).unwrap();
    let id = reg(&mut s, "vm/a", T0);
    let (mask, vals) = pack_values(&[Some(1.0f64.to_bits()), Some(1), Some(1)]);
    // 比原始层的保留范围还老
    assert!(matches!(s.push(id, (T0 - 8000) as i64 * 1000, mask, &vals, T0), Err(PushError::OutOfRange)));
    // 超前太多
    assert!(matches!(s.push(id, (T0 + 1000) as i64 * 1000, mask, &vals, T0), Err(PushError::OutOfRange)));
    s.push(id, T0 as i64 * 1000, mask, &vals, T0).unwrap();
    // 同一个槽（四舍五入后）再来一次
    assert!(matches!(s.push(id, T0 as i64 * 1000 + 3000, mask, &vals, T0), Err(PushError::Duplicate)));
    // 位图与值的个数对不上
    assert!(matches!(s.push(id, (T0 + 10) as i64 * 1000, mask, &vals[..2], T0 + 10), Err(PushError::BadRow)));
    // 位图里有不存在的字段
    assert!(matches!(s.push(id, (T0 + 10) as i64 * 1000, 1 << 5, &vals[..1], T0 + 10), Err(PushError::BadRow)));
    assert!(matches!(s.push(999, T0 as i64 * 1000, mask, &vals, T0), Err(PushError::UnknownObject)));
    assert_eq!(s.stats().rows_ok, 1);
    assert_eq!(s.stats().rows_dup, 1);
}

#[test]
fn restart_recovers_open_buckets_without_double_counting() {
    let dir = tmpdir("recover");
    {
        let mut s = Store::open(&dir, StoreCfg::default(), T0).unwrap();
        let id = reg(&mut s, "vm/a", T0);
        for i in 0..9u32 {
            push(&mut s, id, T0 + 10 * i, i as f64, 0, 1).unwrap();
        }
        // 普通落盘：原始行和已关闭的第一个桶写了，正在累积的第二个桶没写。
        s.flush_all(false).unwrap();
        // 这两行只在内存里，随「崩溃」丢掉。
        push(&mut s, id, T0 + 90, 9.0, 0, 1).unwrap();
        push(&mut s, id, T0 + 100, 10.0, 0, 1).unwrap();
        // 不调 close，直接丢弃。
    }
    let now = T0 + 120;
    let mut s = Store::open(&dir, StoreCfg::default(), now).unwrap();
    let id = reg(&mut s, "vm/a", now);
    assert_eq!(s.object(id).unwrap().last_data, T0 + 80);
    // 底层重发：已经落盘的被去重，丢掉的被补上。
    assert!(matches!(push(&mut s, id, T0 + 80, 8.0, 0, 1), Err(PushError::Duplicate)));
    for i in 9..12u32 {
        push(&mut s, id, T0 + 10 * i, i as f64, 0, 1).unwrap();
    }
    let agg = s.query_series(id, &["cpu".to_string()], T0, T0 + 119, 600, Some(1), now).unwrap();
    assert_eq!(agg.t, vec![T0, T0 + 60]);
    assert_eq!(agg.cols[0].count, vec![6, 6]);
    assert_eq!(agg.cols[0].v[1], 8.5);
    assert_eq!(agg.cols[0].max[1], 11.0);
    let raw = s.query_series(id, &["cpu".to_string()], T0, T0 + 119, 600, Some(0), now).unwrap();
    assert_eq!(raw.t.len(), 12);

    // 正常关停再开：正在累积的桶从盘上接着用。
    s.close().unwrap();
    drop(s);
    let mut s = Store::open(&dir, StoreCfg::default(), now).unwrap();
    let id = reg(&mut s, "vm/a", now);
    push(&mut s, id, T0 + 120, 12.0, 0, 1).unwrap();
    let agg = s.query_series(id, &["cpu".to_string()], T0, T0 + 179, 600, Some(1), now + 10).unwrap();
    assert_eq!(agg.cols[0].count, vec![6, 6, 1]);
}

#[test]
fn burst_is_captured_at_raw_resolution() {
    let dir = tmpdir("burst");
    let mut s = Store::open(&dir, StoreCfg::default(), T0).unwrap();
    let id = reg(&mut s, "vm/a", T0);
    let mut ts = T0;
    let mut bytes = 0u64;
    // 平稳 40 个点
    for i in 0..40u32 {
        bytes += 1000;
        push(&mut s, id, ts, 50.0 + (i % 3) as f64, bytes, 1).unwrap();
        ts += 10;
    }
    // 3 个点的尖峰
    let spike_at = ts;
    for _ in 0..3 {
        bytes += 1000;
        push(&mut s, id, ts, 500.0, bytes, 1).unwrap();
        ts += 10;
    }
    assert!(s.query_bursts(id, T0, ts).unwrap().is_empty(), "突发还没结束，不应该有片段");
    // 回到平稳，6 个平静的点后突发结束
    for i in 0..10u32 {
        bytes += 1000;
        push(&mut s, id, ts, 50.0 + (i % 3) as f64, bytes, 1).unwrap();
        ts += 10;
    }
    let segs = s.query_bursts(id, T0, ts).unwrap();
    assert_eq!(segs.len(), 1);
    let seg = &segs[0];
    assert_eq!(seg.mask, 1, "只有 cpu 触发");
    assert_eq!(seg.peak_t, spike_at);
    assert_eq!(seg.step, 10);
    // 触发前 12 个点 + 3 个尖峰 + 6 个平静的点
    assert_eq!(seg.rows.len(), 21);
    assert_eq!(seg.rows[0].0, spike_at - 120);
    assert_eq!(seg.rows.iter().filter(|r| r.1[0] == 500.0).count(), 3);
    // 整行都在：别的字段也抄了
    assert_eq!(seg.rows[12].1[1], 100.0);
    assert_eq!(s.stats().bursts, 1);
    let evs = s.query_events(T0 as i64 * 1000, ts as i64 * 1000, Some(id), 100).unwrap();
    assert_eq!(evs.iter().filter(|e| e.code == "burst").count(), 1);
    // 不在范围里的查不到
    assert!(s.query_bursts(id, T0, T0 + 100).unwrap().is_empty());
}

#[test]
fn object_lifecycle() {
    let dir = tmpdir("lifecycle");
    let mut cfg = StoreCfg::default();
    cfg.startup_grace = 0;
    cfg.retire_after = 1000;
    cfg.purge_after = 100;
    let mut s = Store::open(&dir, cfg, T0).unwrap();
    let id = reg(&mut s, "vm/a", T0);
    push(&mut s, id, T0, 1.0, 0, 1).unwrap();

    // 失联时限默认 max(3 × 10, 30) = 30 秒
    s.tick(T0 + 20);
    assert_eq!(s.object(id).unwrap().state, ObjState::Live);
    s.tick(T0 + 40);
    assert_eq!(s.object(id).unwrap().state, ObjState::Stale);
    assert_eq!(s.loaded(), 0, "失联的对象不占内存");

    // 又来数据：自动加载回来
    push(&mut s, id, T0 + 50, 2.0, 0, 1).unwrap();
    assert_eq!(s.object(id).unwrap().state, ObjState::Live);
    assert_eq!(s.loaded(), 1);

    // 同键、同指标集再注册：还是它，属性更新
    let same = s
        .register("vm/a", &schema(), 10, 0, &[("host".to_string(), "n2".to_string())], "test", "n2", T0 + 55)
        .unwrap();
    assert_eq!(same, id);
    assert_eq!(s.object(id).unwrap().attr("host"), Some("n2"));

    // 指标集变了：旧的退役，新建一个
    let other = Schema::new("vm.basic", vec![FieldDef::gauge("cpu", "%")]);
    let id2 = s.register("vm/a", &other, 10, 0, &[], "test", "n2", T0 + 60).unwrap();
    assert_ne!(id2, id);
    assert_eq!(s.object(id).unwrap().state, ObjState::Retired);
    assert_eq!(s.id_of("vm/a"), Some(id2));
    assert_eq!(s.id_of(&format!("vm/a#{}", id)), Some(id));
    // 退役的对象还能查历史
    let old = s.query_series(id, &[], T0, T0 + 60, 600, Some(0), T0 + 60).unwrap();
    assert_eq!(old.t, vec![T0, T0 + 50]);

    // 显式注销
    s.gone(id2, T0 + 70).unwrap();
    assert_eq!(s.object(id2).unwrap().state, ObjState::Retired);
    assert_eq!(s.id_of("vm/a"), None);

    // 退役满 purge_after：文件和注册表项都删掉
    s.tick(T0 + 500);
    assert!(s.object(id).is_none());
    assert!(s.object(id2).is_none());
    assert!(matches!(s.query_series(id, &[], T0, T0 + 60, 600, None, T0 + 500), Err(_)));

    // 重开以后也没有
    s.close().unwrap();
    drop(s);
    let s = Store::open(&dir, StoreCfg::default(), T0 + 600).unwrap();
    assert_eq!(s.objects().count(), 0);
}

#[test]
fn rejects_bad_registrations() {
    let dir = tmpdir("badreg");
    let mut s = Store::open(&dir, StoreCfg::default(), T0).unwrap();
    assert!(s.register("noclass", &schema(), 10, 0, &[], "t", "h", T0).is_err());
    assert!(s.register("vm/a#1", &schema(), 10, 0, &[], "t", "h", T0).is_err());
    assert!(s.register("vm/a", &schema(), 0, 0, &[], "t", "h", T0).is_err());
    assert!(s.register("vm/a", &Schema::new("x", vec![]), 10, 0, &[], "t", "h", T0).is_err());
    assert_eq!(s.objects().count(), 0);
}

#[test]
fn tier_selection() {
    let layout = Layout::new(
        4,
        TierCfg { step: 10, slots: 720 },
        &[
            TierCfg { step: 60, slots: 1440 },
            TierCfg { step: 300, slots: 2016 },
            TierCfg { step: 3600, slots: 2160 },
            TierCfg { step: 86400, slots: 730 },
        ],
    );
    let now = T0;
    // 1 小时、600 点：原始层
    assert_eq!(pick_tier(&layout, now - 3600, now, 600, now), 0);
    // 1 小时、10 点：每点 6 分钟，用 5 分钟层
    assert_eq!(pick_tier(&layout, now - 3600, now, 10, now), 2);
    // 近 1 天、600 点：每点 143 秒，用 1 分钟层
    assert_eq!(pick_tier(&layout, now - 86000, now, 600, now), 1);
    // 7 天：5 分钟层
    assert_eq!(pick_tier(&layout, now - 7 * 86400, now, 600, now), 2);
    // 60 天：1 小时层
    assert_eq!(pick_tier(&layout, now - 60 * 86400, now, 600, now), 3);
    // 1 年：只有 1 天层覆盖得到
    assert_eq!(pick_tier(&layout, now - 365 * 86400, now, 600, now), 4);
    // 3 年：都覆盖不到，用最粗的
    assert_eq!(pick_tier(&layout, now - 3 * 365 * 86400, now, 600, now), 4);
}
