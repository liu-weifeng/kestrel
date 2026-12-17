//! Store 的端到端测试：推入 → 查询、重启恢复、突发片段、对象生命周期。

use std::path::PathBuf;

use kestrel_proto::{pack_values, FieldDef, Schema};
use kestrel_store::{pick_tier, ClassCfg, ObjState, PushError, Store, StoreCfg, StoreError, TierCfg};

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
        s.flush_all(false, T0 + 80).unwrap();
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
    s.close(now).unwrap();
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
    s.close(T0 + 500).unwrap();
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
    // 10 秒间隔的对象在默认配置下的各层：(步长, 保留时长)
    let tiers: Vec<(u32, u64)> =
        vec![(10, 7200), (60, 86400), (300, 7 * 86400), (3600, 90 * 86400), (86400, 730 * 86400)];
    let now = T0;
    // 1 小时、600 点：原始层
    assert_eq!(pick_tier(&tiers, now - 3600, now, 600, now), 0);
    // 1 小时、10 点：每点 6 分钟，用 5 分钟层
    assert_eq!(pick_tier(&tiers, now - 3600, now, 10, now), 2);
    // 近 1 天、600 点：每点 143 秒，用 1 分钟层
    assert_eq!(pick_tier(&tiers, now - 86000, now, 600, now), 1);
    // 7 天：5 分钟层
    assert_eq!(pick_tier(&tiers, now - 7 * 86400, now, 600, now), 2);
    // 60 天：1 小时层
    assert_eq!(pick_tier(&tiers, now - 60 * 86400, now, 600, now), 3);
    // 1 年：只有 1 天层覆盖得到
    assert_eq!(pick_tier(&tiers, now - 365 * 86400, now, 600, now), 4);
    // 3 年：都覆盖不到，用最粗的
    assert_eq!(pick_tier(&tiers, now - 3 * 365 * 86400, now, 600, now), 4);
}

/// 跑过几个窗口：封存、重启、快照恢复之后，各层的数据与一直不重启时一样。
#[test]
fn sealing_snapshots_and_restarts_keep_every_tier_consistent() {
    let dir = tmpdir("seal");
    let cfg = || {
        let mut c = StoreCfg::default();
        c.flush_interval = 30;
        c.startup_grace = 0;
        c
    };
    // 5000 秒 = 500 个点：原始层窗口 900 秒，1 分钟层窗口 1920 秒，都会封存几次。
    let total = 500u32;
    let mut s = Store::open(&dir, cfg(), T0).unwrap();
    let mut id = reg(&mut s, "vm/a", T0);
    for i in 0..total {
        let ts = T0 + 10 * i;
        push(&mut s, id, ts, (i % 60) as f64, 1000 * i as u64, 1).unwrap();
        if i % 3 == 2 {
            s.flush_all(false, ts).unwrap();
            s.tick(ts);
            s.seal_now(ts).unwrap();
            Store::remove_superseded(&s.take_superseded());
        }
        // 中途「崩溃」两次、正常重启一次。
        if i == 150 || i == 333 {
            drop(s);
            s = Store::open(&dir, cfg(), ts).unwrap();
            id = reg(&mut s, "vm/a", ts);
        }
        if i == 250 {
            s.close(ts).unwrap();
            drop(s);
            s = Store::open(&dir, cfg(), ts).unwrap();
            id = reg(&mut s, "vm/a", ts);
        }
    }
    let now = T0 + 10 * (total - 1);
    assert!(s.seg_windows().0 > s.seg_windows().1, "应该已经有封存过的窗口");

    // 崩溃时丢掉的只是最后一次落盘之后的点（底层会重发，这里没有重发），其余都在。
    let raw = s.query_series(id, &["cpu".to_string()], T0, now, 600, Some(0), now).unwrap();
    assert!(raw.t.len() >= 494 && raw.t.len() <= 500, "原始层 {} 个点", raw.t.len());
    assert!(raw.t.windows(2).all(|w| w[0] < w[1]));

    // 各聚合层的点数之和都等于原始层的点数：没有丢桶，也没有重复计数。
    for tier in 1..=4usize {
        let agg = s.query_series(id, &["cpu".to_string()], T0 - 86400, now, 600, Some(tier), now).unwrap();
        let sum: u32 = agg.cols[0].count.iter().sum();
        assert_eq!(sum as usize, raw.t.len(), "第 {} 层（步长 {}）的点数", tier, agg.step);
        assert!(agg.t.windows(2).all(|w| w[0] < w[1]));
    }
    // 1 分钟层逐桶核对：每桶的点数等于原始层落在这个桶里的点数。
    let agg = s.query_series(id, &["cpu".to_string()], T0, now, 600, Some(1), now).unwrap();
    for (i, b) in agg.t.iter().enumerate() {
        let n = raw.t.iter().filter(|t| **t >= *b && **t < *b + 60).count();
        assert_eq!(agg.cols[0].count[i] as usize, n, "桶 {}", b);
    }
}

#[test]
fn planned_queries_run_on_another_thread_with_plan_time_data() {
    let dir = tmpdir("plan");
    let mut s = Store::open(&dir, StoreCfg::default(), T0).unwrap();
    let id = reg(&mut s, "vm/a", T0);
    for i in 0..12u32 {
        push(&mut s, id, T0 + 10 * i, i as f64, 1000 * i as u64, 1).unwrap();
    }
    let now = T0 + 110;
    // 定计划只动内存；这时数据还一行都没落盘（都在写缓冲和正在累积的桶里）
    let raw = s.plan_series(id, &[], T0, T0 + 600, 600, Some(0), now).unwrap();
    let agg = s.plan_series(id, &["cpu".to_string()], T0, T0 + 600, 600, Some(1), now).unwrap();
    let evq = s.plan_events(0, i64::MAX, None, 100).unwrap();
    let bq = s.plan_bursts(id, 0, u32::MAX).unwrap();
    assert!(s.plan_series(id, &["nope".to_string()], T0, T0 + 600, 600, None, now).is_err());
    assert!(s.plan_bursts(id + 1000, 0, u32::MAX).is_err());
    // 之后来的数据、之后的落盘都不影响已经定好的计划
    for i in 12..18u32 {
        push(&mut s, id, T0 + 10 * i, i as f64, 1000 * i as u64, 1).unwrap();
    }
    s.flush_all(false, T0 + 180).unwrap();
    let (raw, agg, bursts) = std::thread::spawn(move || {
        let _ = evq.run().unwrap();
        (raw.run().unwrap(), agg.run().unwrap(), bq.run().unwrap())
    })
    .join()
    .unwrap();
    assert!(raw.raw);
    assert_eq!(raw.t.len(), 12);
    assert_eq!(raw.cols[0].v[11], 11.0);
    assert_eq!(agg.t, vec![T0, T0 + 60]);
    assert_eq!(agg.cols.len(), 1);
    assert_eq!(agg.cols[0].count, vec![6, 6]);
    assert_eq!(agg.cols[0].max, vec![5.0, 11.0]);
    assert!(bursts.is_empty());
    // 现在再查就看得到新数据
    assert_eq!(s.query_series(id, &[], T0, T0 + 600, 600, Some(0), T0 + 180).unwrap().t.len(), 18);
}

#[test]
fn classes_can_have_their_own_retention() {
    let dir = tmpdir("classes");
    let mut cfg = StoreCfg::default();
    cfg.startup_grace = 0;
    // fast 类：原始层留 6 小时，聚合层只有 1 分钟一层、留 1 小时。其余类别用默认的（原始层 2 小时）。
    cfg.classes = vec![ClassCfg {
        class: "fast".into(),
        raw_span: Some(21600),
        tiers: Some(vec![TierCfg { step: 60, slots: 60 }]),
        ..ClassCfg::default()
    }];
    let mut s = Store::open(&dir, cfg.clone(), T0).unwrap();
    let a = reg(&mut s, "vm/a", T0);
    let b = reg(&mut s, "fast/a", T0);
    // 3 小时的数据，每 120 秒落盘并维护一次
    let mut ts = T0;
    for i in 0..1080u32 {
        push(&mut s, a, ts, 50.0, 1000 * i as u64, 1).unwrap();
        push(&mut s, b, ts, 50.0, 1000 * i as u64, 1).unwrap();
        if i % 12 == 11 {
            s.flush_all(false, ts).unwrap();
            s.tick(ts);
        }
        ts += 10;
    }
    let now = ts;
    s.flush_all(false, now).unwrap();
    s.tick(now);
    assert!(dir.join("seg/class/fast/raw").is_dir());
    assert!(dir.join("seg/class/fast/a60").is_dir());
    assert!(!dir.join("seg/class/fast/a300").exists());

    // 原始层：默认类别超过 2 小时的窗口已经删了，fast 类 3 小时的都在
    let raw_a = s.query_series(a, &[], T0, now, 600, Some(0), now).unwrap();
    let raw_b = s.query_series(b, &[], T0, now, 600, Some(0), now).unwrap();
    assert!(raw_a.t[0] > T0 && raw_a.t[0] >= now - 7200 - 900, "first raw point of vm/a: {}", raw_a.t[0] - T0);
    assert_eq!(raw_b.t.len(), 1080);
    assert_eq!(raw_b.t[0], T0);
    // 1 分钟层：默认类别留 1 天，全在；fast 类只留 1 小时
    let agg_a = s.query_series(a, &[], T0, now, 600, Some(1), now).unwrap();
    let agg_b = s.query_series(b, &[], T0, now, 600, Some(1), now).unwrap();
    assert_eq!(agg_a.t[0], T0);
    assert_eq!(agg_a.t.len(), 180);
    assert!(agg_b.t[0] > T0 && agg_b.t[0] >= now - 3600 - 60 * 32, "first 1m bucket of fast/a: {}", agg_b.t[0] - T0);
    // fast 类没有 5 分钟层
    assert!(s.query_series(a, &[], T0, now, 600, Some(2), now).is_ok());
    assert!(s.query_series(b, &[], T0, now, 600, Some(2), now).is_err());
    // 自动选层：查 3 小时、要 600 个点，fast 类原始层覆盖得到，默认类别覆盖不到
    assert_eq!(s.query_series(b, &[], T0, now, 600, None, now).unwrap().tier, 0);
    assert_eq!(s.query_series(a, &[], T0, now, 600, None, now).unwrap().tier, 1);

    // 重启后各自从自己的目录恢复：接着推，1 分钟层不重复计数
    s.close(now).unwrap();
    drop(s);
    let mut s = Store::open(&dir, cfg, now).unwrap();
    let b2 = reg(&mut s, "fast/a", now);
    assert_eq!(b2, b);
    push(&mut s, b, now, 50.0, 1_080_000, 1).unwrap();
    let raw_b = s.query_series(b, &[], T0, now, 600, Some(0), now).unwrap();
    assert_eq!(raw_b.t.len(), 1081);
    let agg_b = s.query_series(b, &["cpu".to_string()], now - 600, now, 600, Some(1), now).unwrap();
    assert!(agg_b.cols[0].count.iter().all(|c| *c <= 6), "{:?}", agg_b.cols[0].count);
}

#[test]
fn bursts_kept_forever_survive_object_purge() {
    let dir = tmpdir("burst-forever");
    let mut cfg = StoreCfg::default();
    cfg.startup_grace = 0;
    cfg.retire_after = 1000;
    cfg.purge_after = 100;
    // keep 类：片段不设上限、永久保留。
    cfg.classes = vec![ClassCfg {
        class: "keep".into(),
        burst_keep: Some(0),
        burst_file_max: Some(0),
        ..ClassCfg::default()
    }];
    let mut s = Store::open(&dir, cfg.clone(), T0).unwrap();
    let k = reg(&mut s, "keep/a", T0);
    let q = reg(&mut s, "keep/quiet", T0);
    let v = reg(&mut s, "vm/a", T0);
    let mut ts = T0;
    for i in 0..53u32 {
        // 第 40–42 个点是尖峰；keep/quiet 一直平稳
        let cpu = if (40..43).contains(&i) { 500.0 } else { 50.0 + (i % 3) as f64 };
        push(&mut s, k, ts, cpu, 1000 * i as u64, 1).unwrap();
        push(&mut s, v, ts, cpu, 1000 * i as u64, 1).unwrap();
        push(&mut s, q, ts, 50.0 + (i % 3) as f64, 1000 * i as u64, 1).unwrap();
        ts += 10;
    }
    assert_eq!(s.query_bursts(k, 0, u32::MAX).unwrap().len(), 1);
    assert_eq!(s.query_bursts(v, 0, u32::MAX).unwrap().len(), 1);
    assert!(s.query_bursts(q, 0, u32::MAX).unwrap().is_empty());

    // 三个对象都注销，过了 purge_after
    for id in [k, q, v] {
        s.gone(id, ts).unwrap();
    }
    s.tick(ts + 500);
    // 默认类别：对象和片段一起删了。永久保留但没有片段的对象也删了。
    assert!(s.object(v).is_none());
    assert!(s.object(q).is_none());
    // 永久保留且有片段：对象留着（退役状态），片段还查得到
    assert_eq!(s.object(k).unwrap().state, ObjState::Retired);
    assert_eq!(s.query_bursts(k, 0, u32::MAX).unwrap().len(), 1);
    s.tick(ts + 600);
    assert!(s.object(k).is_some());

    // 重启后也一样
    s.close(ts + 600).unwrap();
    drop(s);
    let mut s = Store::open(&dir, cfg, ts + 700).unwrap();
    s.tick(ts + 800);
    assert_eq!(s.objects().count(), 1);
    assert_eq!(s.query_bursts(k, 0, u32::MAX).unwrap().len(), 1);
}

#[test]
fn enforces_max_objects_disk_budget_and_min_free_bytes() {
    // 1) max_objects cap + retired slot reclamation
    let dir = tmpdir("caps-obj");
    let mut cfg = StoreCfg::default();
    cfg.max_objects = 3;
    cfg.min_free_bytes = 0;
    let mut s = Store::open(&dir, cfg, T0).unwrap();
    let id1 = reg(&mut s, "vm/1", T0);
    let _id2 = reg(&mut s, "vm/2", T0);
    let _id3 = reg(&mut s, "vm/3", T0);
    // 第 4 个在活跃对象已满时被干净拒绝
    assert!(s.register("vm/4", &schema(), 10, 0, &[], "test", "n1", T0).is_err());
    // 同键同指标集幂等重注册仍允许
    assert_eq!(reg(&mut s, "vm/1", T0 + 5), id1);
    // vm/1 注销退役后，新对象可淘汰退役槽位而总对象数绝不超过 3
    s.gone(id1, T0 + 10).unwrap();
    let _id4 = reg(&mut s, "vm/4", T0 + 10);
    assert!(s.objects().count() <= 3);

    // 2) max_disk_bytes 触发最老段窗口主动淘汰并将目录占用压回预算内
    let dir2 = tmpdir("caps-disk");
    let mut cfg2 = StoreCfg::default();
    cfg2.min_free_bytes = 0;
    cfg2.max_disk_bytes = 2048; // 紧凑预算：每个 900s 窗口写 25 行（约 728 B），跨多窗口后主动淘汰最老窗口
    let mut s2 = Store::open(&dir2, cfg2, T0).unwrap();
    let id = reg(&mut s2, "vm/disk", T0);
    for w in 0..6u32 {
        let base = T0 + w * 1000;
        for j in 0..25u32 {
            let _ = push(&mut s2, id, base + j * 10, (w * 100 + j) as f64, 0, 1);
        }
        let _ = s2.flush_all(false, base + 250);
        s2.tick(base + 250);
    }
    assert!(s2.seg_stats().windows_expired > 0, "expected proactive window eviction under tight max_disk_bytes");

    // 3) min_free_bytes (statvfs) 超限时干净拒绝新注册与写入，不 panic
    let dir3 = tmpdir("caps-free");
    let mut cfg3 = StoreCfg::default();
    cfg3.min_free_bytes = u64::MAX;
    let mut s3 = Store::open(&dir3, cfg3, T0).unwrap();
    assert!(s3.register("vm/blocked", &schema(), 10, 0, &[], "test", "n1", T0).is_err());
    assert!(s3.stats().io_errors > 0);
}

#[test]
fn clock_jump_guard_protects_historical_data_until_sustained_samples() {
    let dir = tmpdir("clock-jump");
    let mut cfg = StoreCfg::default();
    cfg.startup_grace = 0;
    cfg.min_free_bytes = 0;
    let mut s = Store::open(&dir, cfg, T0).unwrap();
    let id = reg(&mut s, "vm/clock", T0);
    for i in 0..6u32 {
        push(&mut s, id, T0 + 10 * i, i as f64, 0, 1).unwrap();
    }
    s.flush_all(false, T0 + 50).unwrap();

    // 模拟未校准时钟突跳 +30 天且没有任何该时间戳的数据：不得误删窗口或判对象失联/退役！
    let bogus = T0 + 30 * 86400;
    s.tick(bogus);
    s.tick(bogus + 5);
    assert_eq!(s.object(id).unwrap().state, ObjState::Live);
    assert_eq!(s.seg_stats().windows_expired, 0);
    let raw = s.query_series(id, &["cpu".to_string()], T0, T0 + 60, 600, Some(0), T0 + 60).unwrap();
    assert_eq!(raw.t.len(), 6);

    // 时钟校准回正常时间后继续工作，历史毫发无损
    s.tick(T0 + 60);
    let raw2 = s.query_series(id, &["cpu".to_string()], T0, T0 + 60, 600, Some(0), T0 + 60).unwrap();
    assert_eq!(raw2.t.len(), 6);
}

#[test]
fn external_low_free_space_refuses_writes_without_evicting_history() {
    // OT-S01: When disk free space falls below `min_free_bytes` due to external processes
    // while Kestrel's own usage is well within `max_disk_bytes`, Kestrel MUST refuse writes
    // (`StoreFull` / `ENOSPC`) WITHOUT evicting any of Kestrel's historical segments or event logs!
    fn plenty_free(_p: &std::path::Path) -> Option<u64> {
        Some(10 << 30)
    }
    fn external_disk_full(_p: &std::path::Path) -> Option<u64> {
        Some(0)
    }

    let dir = tmpdir("ots01-external-full");
    let mut cfg = StoreCfg::default();
    cfg.max_disk_bytes = 64 << 20; // 64 MiB own quota (plenty)
    cfg.min_free_bytes = 1 << 30;  // 1 GiB free floor
    cfg.startup_grace = 0;

    let mut s = Store::open(&dir, cfg, T0).unwrap();
    s.set_free_space_fn(plenty_free, T0);
    let id = reg(&mut s, "vm/hist", T0);

    // Populate two raw windows + two event days and seal historical segments
    for w in 0..3u32 {
        let base = T0 + w * 1000;
        for j in 0..10u32 {
            push(&mut s, id, base + j * 10, (w * 10 + j) as f64, 0, 1).unwrap();
        }
        s.event(Some(id), base as i64 * 1000, 1, "test", "ev", "historical", base);
        s.flush_all(false, base + 90).unwrap();
        s.seal_now(base + 90).unwrap();
        let sup = s.take_superseded();
        s.delete_superseded(&sup);
    }
    let day_next = T0 + 86400;
    s.event(Some(id), day_next as i64 * 1000, 1, "test", "ev2", "today", day_next);
    s.flush_all(true, day_next).unwrap();

    let wins_before = s.seg_windows().0;
    let expired_before = s.seg_stats().windows_expired;
    let events_before = s.query_events(0, i64::MAX, None, 1000).unwrap().len();
    assert!(wins_before >= 3);
    assert!(events_before >= 4);
    assert!(s.disk_usage_bytes() > 0 && s.disk_usage_bytes() < (1 << 20));

    // External process fills the disk (`avail == 0 < min_free_bytes`, while `disk_usage_bytes << max_disk_bytes`)
    let now = T0 + 2500;
    s.set_free_space_fn(external_disk_full, now);

    assert!(matches!(
        s.register("vm/new-rejected", &schema(), 10, 0, &[], "test", "n1", now),
        Err(StoreError::StoreFull)
    ));
    let (mask, vals) = pack_values(&[Some(99.0f64.to_bits()), Some(0), Some(1)]);
    assert!(matches!(
        s.push(id, now as i64 * 1000, mask, &vals, now),
        Err(PushError::StoreFull)
    ));
    let flush_err = s.flush_all(false, now).unwrap_err();
    assert_eq!(flush_err.raw_os_error(), Some(28));
    s.tick(now + 10);

    // ZERO historical windows or event logs were evicted!
    assert_eq!(s.seg_stats().windows_expired, expired_before, "external ENOSPC must NOT evict Kestrel segments");
    assert_eq!(s.seg_windows().0, wins_before, "all windows must remain intact");
    assert_eq!(
        s.query_events(0, i64::MAX, None, 1000).unwrap().len(),
        events_before,
        "all event log days must remain intact"
    );
}

#[test]
fn cold_boot_forward_jump_and_backward_jump_maintenance() {
    // OT-S04:
    // (1) Cold-booting with wall-clock jumped +30 days ahead of persisted registry/seg timestamps
    //     MUST hold retention/stale/purge on the very first tick!
    // (2) Stepping wall-clock backward MUST skip ONLY retention expiration (`seg.expire`, `purge`, `events.gc`)
    //     while still running `stale` (offline + unload flush) and `retire` maintenance!
    let dir = tmpdir("ots04-coldboot-and-back");
    let mut cfg = StoreCfg::default();
    cfg.startup_grace = 0;
    cfg.min_free_bytes = 0;
    cfg.retire_after = 100;
    cfg.purge_after = 50;

    let id_live;
    let id_retired;
    {
        let mut s = Store::open(&dir, cfg.clone(), T0).unwrap();
        id_live = reg(&mut s, "vm/live", T0);
        id_retired = reg(&mut s, "vm/retired", T0);
        for i in 0..5u32 {
            push(&mut s, id_live, T0 + 10 * i, i as f64, 0, 1).unwrap();
        }
        s.gone(id_retired, T0 + 40).unwrap();
        s.close(T0 + 40).unwrap();
    }

    // (1) Cold-boot with uncalibrated RTC jumped +30 days into the future!
    let bogus_boot = T0 + 30 * 86400;
    let mut s = Store::open(&dir, cfg.clone(), bogus_boot).unwrap();
    s.tick(bogus_boot + 5);
    assert_eq!(s.seg_stats().windows_expired, 0, "cold-boot forward RTC jump must NOT expire historical windows");
    assert_eq!(s.object(id_live).unwrap().state, ObjState::Live, "cold-boot jump must hold stale transitions");
    assert!(s.object(id_retired).is_some(), "cold-boot jump must NOT purge retired objects");
    let raw = s.query_series(id_live, &["cpu".to_string()], T0, T0 + 50, 600, Some(0), T0 + 50).unwrap();
    assert_eq!(raw.t.len(), 5);
    drop(s);

    // (2) Normal reopen at T0 + 500, then wall-clock steps backward to T0 + 200:
    //     - `seg.expire` and `purge` MUST be skipped;
    //     - `stale` and `retire` MUST still execute on subsequent ticks!
    let mut s = Store::open(&dir, cfg, T0 + 500).unwrap();
    s.tick(T0 + 505); // establishes last_tick_now = T0 + 505 (note: purge ran at T0+505 for id_retired if due, so create a fresh retired obj!)
    let id_ret2 = reg(&mut s, "vm/ret2", T0 + 505);
    s.gone(id_ret2, T0 + 505).unwrap();
    let id_watch = reg(&mut s, "vm/watch", T0 + 505);
    push(&mut s, id_watch, T0 + 505, 7.0, 0, 1).unwrap();

    // Step wall-clock backward from T0 + 505 -> T0 + 200
    s.tick(T0 + 200);
    // Advance within the rolled-back epoch (still < last_tick_now = T0 + 505):
    // TTL is 30s -> at T0 + 240, `id_watch` MUST become Stale and unload its pending row to seg!
    s.tick(T0 + 240);
    assert_eq!(s.object(id_watch).unwrap().state, ObjState::Stale, "backward clock step must still run stale detection");
    assert_eq!(s.loaded(), 0, "stale transition during backward clock step must still unload/flush object");

    // `retire_after` is 100s -> at T0 + 350 (< T0 + 505), `id_watch` MUST transition Stale -> Retired!
    s.tick(T0 + 350);
    assert_eq!(s.object(id_watch).unwrap().state, ObjState::Retired, "backward clock step must still run retire");
    // Meanwhile `purge` MUST still be skipped while clock < high-water mark!
    s.tick(T0 + 450);
    assert!(s.object(id_watch).is_some(), "backward clock step must skip retention purge");
}

#[test]
fn transient_append_error_retains_pending_rows_for_retry() {
    // RV-36: When `seg.append` fails transiently during `flush_all` (e.g. log creation I/O error),
    // `flush_obj` MUST keep `pending` & `closed` rows in memory so the next `flush_all` persists them
    // without losing a single sample!
    let dir = tmpdir("rv36-retry");
    let mut cfg = StoreCfg::default();
    cfg.min_free_bytes = 0;
    let mut s = Store::open(&dir, cfg, T0).unwrap();
    let id = reg(&mut s, "vm/retry", T0);

    for i in 0..8u32 {
        push(&mut s, id, T0 + 10 * i, (i + 1) as f64, 0, 1).unwrap();
    }

    // Inject a real transient filesystem error on `seg/raw` (replace dir with regular file -> ENOTDIR even as root)
    let raw_dir = dir.join("seg/raw");
    let raw_bak = dir.join("seg/raw.bak");
    std::fs::rename(&raw_dir, &raw_bak).unwrap();
    std::fs::write(&raw_dir, b"blocker").unwrap();

    assert!(s.flush_all(false, T0 + 80).is_err(), "flush_all must fail while seg/raw is blocked");

    // Restore `seg/raw` directory and retry `flush_all`: all 8 pending rows + closed 1m bucket MUST be persisted!
    std::fs::remove_file(&raw_dir).unwrap();
    std::fs::rename(&raw_bak, &raw_dir).unwrap();

    s.flush_all(false, T0 + 85).unwrap();
    s.close(T0 + 85).unwrap();
    drop(s);

    let mut s2 = Store::open(&dir, StoreCfg { min_free_bytes: 0, ..StoreCfg::default() }, T0 + 90).unwrap();
    let raw = s2.query_series(id, &["cpu".to_string()], T0, T0 + 80, 600, Some(0), T0 + 90).unwrap();
    assert_eq!(raw.t.len(), 8, "all 8 pending rows must survive transient flush failure");
    assert_eq!(raw.cols[0].v, vec![1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0]);
    let agg = s2.query_series(id, &["cpu".to_string()], T0, T0 + 120, 600, Some(1), T0 + 90).unwrap();
    let total_cnt: u32 = agg.cols[0].count.iter().sum();
    assert_eq!(total_cnt, 8, "closed and open 1m buckets must also survive transient flush failure");
}

#[test]
fn clock_rollback_reanchors_future_last_ts_without_dropping_samples() {
    // OT-S05: When server clock was skewed into the future and then stepped back by NTP
    // (both small step-back via `tick` and large step-back > `max_skew` directly on `push`),
    // `LiveObj.last_ts` and future counter baselines must clamp back so new samples are NOT dropped as Duplicate!
    let dir = tmpdir("ots05-rollback");
    let mut cfg = StoreCfg::default();
    cfg.min_free_bytes = 0;
    cfg.startup_grace = 0;
    let t_future = T0 + 600;
    let mut s = Store::open(&dir, cfg, t_future).unwrap();
    let id_a = reg(&mut s, "vm/rollback-tick", t_future);
    let id_b = reg(&mut s, "vm/rollback-push", t_future);

    // Push samples while clock was skewed at t_future (T0 + 600) and run tick at T0 + 605
    push(&mut s, id_a, t_future, 10.0, 1_000, 1).unwrap();
    push(&mut s, id_b, t_future, 20.0, 5_000, 1).unwrap();
    s.tick(t_future + 5);

    // (1) Before `tick` runs in the new epoch, `push` arrives at `now = T0 + 200` (400s step-back > max_skew=120s):
    //     `push_inner` must clamp future `last_ts` (`T0 + 600 > T0 + 200 + 120`) and accept the sample!
    push(&mut s, id_b, T0 + 200, 21.0, 5_100, 1).unwrap();
    push(&mut s, id_b, T0 + 210, 22.0, 5_600, 1).unwrap();
    let raw_b = s.query_series(id_b, &[], T0 + 190, T0 + 220, 100, Some(0), T0 + 210).unwrap();
    assert_eq!(raw_b.t, vec![T0 + 200, T0 + 210]);
    assert!(raw_b.cols[1].v[0].is_nan(), "future counter baseline must reset on rollback");
    assert_eq!(raw_b.cols[1].v[1], 50.0, "subsequent counter rate must resume normally");

    // (2) Now `tick` runs with a smaller step-back (e.g. from T0 + 605 -> T0 + 550, 55s < max_skew):
    //     `id_a` had `last_ts = T0 + 600 > T0 + 550`; `tick(T0 + 550)` must clamp `id_a.last_ts` so T0 + 550 is accepted!
    s.tick(T0 + 550);
    push(&mut s, id_a, T0 + 550, 11.0, 2_000, 1).unwrap();
    push(&mut s, id_a, T0 + 560, 12.0, 2_300, 1).unwrap();
    let raw_a = s.query_series(id_a, &[], T0 + 540, T0 + 570, 100, Some(0), T0 + 560).unwrap();
    assert_eq!(raw_a.t, vec![T0 + 550, T0 + 560]);
    assert!(raw_a.cols[1].v[0].is_nan());
    assert_eq!(raw_a.cols[1].v[1], 30.0);
}

#[test]
fn live_migration_host_change_resets_counter_baseline_without_spike() {
    // OT-S23: When `vm/<uuid>` migrates from host n1 to host n2 and re-registers with new `host` / `attr("host")`,
    // `refresh_existing_object` must reset `o.ctr` so cross-host counter jumps do not produce a bogus rate spike!
    let dir = tmpdir("ots23-migrate-ctr");
    let mut cfg = StoreCfg::default();
    cfg.min_free_bytes = 0;
    let mut s = Store::open(&dir, cfg, T0).unwrap();
    let id = s
        .register("vm/mig-1", &schema(), 10, 0, &[("host".to_string(), "n1".to_string())], "lictor", "n1", T0)
        .unwrap();

    push(&mut s, id, T0, 15.0, 10_000, 1).unwrap();
    push(&mut s, id, T0 + 10, 16.0, 11_000, 1).unwrap(); // rate = 100 B/s on n1

    // Same host re-registration preserves continuous counter baseline
    s.register("vm/mig-1", &schema(), 10, 0, &[("host".to_string(), "n1".to_string())], "lictor", "n1", T0 + 15)
        .unwrap();
    push(&mut s, id, T0 + 20, 17.0, 12_000, 1).unwrap(); // rate = 100 B/s still intact!

    // Live migration cutover to host `n2` where destination QEMU counter starts at a completely different value
    let same_id = s
        .register("vm/mig-1", &schema(), 10, 0, &[("host".to_string(), "n2".to_string())], "lictor", "n2", T0 + 25)
        .unwrap();
    assert_eq!(same_id, id);
    push(&mut s, id, T0 + 30, 18.0, 9_000_000, 1).unwrap(); // cutover point -> must be NaN, NOT ~898,800 B/s spike!
    push(&mut s, id, T0 + 40, 19.0, 9_001_500, 1).unwrap(); // steady rate on n2 -> 150 B/s

    let raw = s.query_series(id, &["bytes".to_string()], T0, T0 + 45, 100, Some(0), T0 + 45).unwrap();
    assert_eq!(raw.t, vec![T0, T0 + 10, T0 + 20, T0 + 30, T0 + 40]);
    assert!(raw.cols[0].v[0].is_nan());
    assert_eq!(raw.cols[0].v[1], 100.0);
    assert_eq!(raw.cols[0].v[2], 100.0);
    assert!(raw.cols[0].v[3].is_nan(), "cutover point after host change must reset counter delta baseline");
    assert_eq!(raw.cols[0].v[4], 150.0);
    assert_eq!(s.stats().bursts, 0, "migration counter cutover must not trigger a false burst");
}

#[test]
fn seal_failure_records_internal_event_and_skips_head_of_line() {
    // OT-S16: Store::finish_seal must emit a `seal.error` internal event when a seal job fails.
    let dir = tmpdir("ots16-store-event");
    let mut cfg = StoreCfg::default();
    cfg.min_free_bytes = 0;
    cfg.flush_interval = 10;
    cfg.max_skew = 10;
    let mut s = Store::open(&dir, cfg, T0).unwrap();
    let id = reg(&mut s, "vm/seal-err", T0);
    push(&mut s, id, T0, 1.0, 100, 1).unwrap();
    s.flush_all(false, T0 + 10).unwrap();

    let due_now = T0 + 1200;
    let job = s.next_seal(due_now).expect("raw window should be due for sealing");
    let aborted = job.abort(std::io::Error::other("simulated disk read error"));
    assert!(s.finish_seal(aborted).is_err());
    assert!(s.next_seal(due_now + 5).is_none(), "failed window must be backed off on next 5s tick");

    let evs = s.query_events(0, i64::MAX, None, 100).unwrap();
    assert!(
        evs.iter().any(|e| e.code == "seal.error" && e.text.contains("simulated disk read error")),
        "expected seal.error internal event, got {:?}",
        evs.iter().map(|e| (&e.code, &e.text)).collect::<Vec<_>>()
    );
}

#[test]
fn owner_isolation_blocks_overwrite_and_gone_and_allows_inactive_handover() {
    // OT-S26: Owner tracking prevents cross-host overwrite (schema/interval mismatch) and cross-host GONE,
    // and enforces inactive-only handover for migratable VM / Petrel objects with counter baseline reset.
    let dir = tmpdir("ots26-owner");
    let mut cfg = StoreCfg::default();
    cfg.min_free_bytes = 0;
    cfg.startup_grace = 0;
    let mut s = Store::open(&dir, cfg, T0).unwrap();

    let id = s
        .register_as("vm/iso-1", &schema(), 10, 30, &[], "lictor", "n1", "host-a", true, T0)
        .unwrap();
    assert_eq!(s.object(id).unwrap().owner, "host-a");
    push(&mut s, id, T0, 10.0, 10_000, 1).unwrap();
    push(&mut s, id, T0 + 10, 11.0, 11_000, 1).unwrap();

    // Cross-host overwrite with different schema MUST fail with Forbidden and NOT retire host-a's object
    let other_schema = Schema::new("vm.evil", vec![FieldDef::gauge("cpu", "%")]);
    let err = s.register_as("vm/iso-1", &other_schema, 10, 30, &[], "lictor", "n2", "host-b", true, T0 + 12);
    assert!(matches!(err, Err(StoreError::Forbidden(_))));
    assert_eq!(s.id_of("vm/iso-1"), Some(id));
    assert_eq!(s.object(id).unwrap().state, ObjState::Live);
    assert_eq!(s.object(id).unwrap().owner, "host-a");

    // Cross-host overwrite with different interval MUST also fail with Forbidden
    let err = s.register_as("vm/iso-1", &schema(), 20, 60, &[], "lictor", "n2", "host-b", true, T0 + 12);
    assert!(matches!(err, Err(StoreError::Forbidden(_))));
    assert_eq!(s.object(id).unwrap().owner, "host-a");

    // Cross-host GONE MUST fail with Forbidden and NOT retire host-a's object
    assert!(matches!(s.gone_as(id, "host-b", T0 + 12), Err(StoreError::Forbidden(_))));
    assert_eq!(s.object(id).unwrap().state, ObjState::Live);
    assert_eq!(s.id_of("vm/iso-1"), Some(id));

    // Same schema/interval while host-a is actively pushing (T0+15 - last_data(T0+10) = 5 < 10): REJECTED
    let err = s.register_as("vm/iso-1", &schema(), 10, 30, &[], "lictor", "n2", "host-b", true, T0 + 15);
    assert!(matches!(err, Err(StoreError::Forbidden(_))));
    assert_eq!(s.object(id).unwrap().owner, "host-a");

    // Once host-a has been inactive for >= interval.max(10) (T0+20 - T0+10 = 10 >= 10): handover ALLOWED!
    let handed = s
        .register_as("vm/iso-1", &schema(), 10, 30, &[], "lictor", "n2", "host-b", true, T0 + 20)
        .unwrap();
    assert_eq!(handed, id);
    assert_eq!(s.object(id).unwrap().owner, "host-b");

    // Counter baseline must have been reset on handover (no false rate spike)
    push(&mut s, id, T0 + 20, 12.0, 9_000_000, 1).unwrap();
    push(&mut s, id, T0 + 30, 13.0, 9_002_000, 1).unwrap();
    let raw = s.query_series(id, &["bytes".to_string()], T0, T0 + 35, 100, Some(0), T0 + 35).unwrap();
    assert!(raw.cols[0].v[2].is_nan(), "handover point must reset counter baseline");
    assert_eq!(raw.cols[0].v[3], 200.0);

    // Now host-a can no longer GONE the migrated VM, while host-b CAN
    assert!(matches!(s.gone_as(id, "host-a", T0 + 32), Err(StoreError::Forbidden(_))));
    assert_eq!(s.object(id).unwrap().state, ObjState::Live);
    s.gone_as(id, "host-b", T0 + 35).unwrap();
    assert_eq!(s.object(id).unwrap().state, ObjState::Retired);
}





#[test]
fn stale_reconnect_and_backfill_do_not_publish_false_recovery() {
    let dir = tmpdir("dfx032-replay");
    let mut s = Store::open(&dir, StoreCfg { startup_grace: 0, ..Default::default() }, T0).unwrap();
    let id = reg(&mut s, "vm/replay", T0);
    push(&mut s, id, T0, 1.0, 0, 1).unwrap();
    reg(&mut s, "vm/replay", T0 + 29);
    s.tick(T0 + 31);
    assert_eq!(s.object(id).unwrap().state, ObjState::Stale, "registration cannot extend the sample TTL");
    assert_eq!(reg(&mut s, "vm/replay", T0 + 40), id);
    assert_eq!(s.object(id).unwrap().state, ObjState::Stale);
    assert_eq!(s.loaded(), 0);
    let (mask, vals) = pack_values(&[Some(7f64.to_bits()), Some(100), Some(1)]);
    let now = T0 + 60;
    s.push(id, (T0 + 10) as i64 * 1000, mask, &vals, now).unwrap();
    assert_eq!(s.object(id).unwrap().state, ObjState::Stale);
    assert_eq!(s.object(id).unwrap().last_data, T0 + 10);
    assert!(s.latest(id).is_none());
    assert!(matches!(s.push(id, T0 as i64 * 1000, mask, &vals, now), Err(PushError::Duplicate)));
    assert!(matches!(s.push(id, (T0 + 10) as i64 * 1000, mask, &vals, now), Err(PushError::Duplicate)));
    let evs = s.query_events(T0 as i64 * 1000, now as i64 * 1000, Some(id), 100).unwrap();
    assert_eq!(evs.iter().filter(|e| e.code == "object.live").count(), 0);
    push(&mut s, id, now, 5.0, 100, 2).unwrap();
    assert_eq!(s.object(id).unwrap().state, ObjState::Live);
    let (t, vals) = s.latest(id).unwrap();
    assert_eq!((t, vals[0]), (now, 5.0));
    assert!(vals[1].is_nan(), "a lost counter interval is unknown, not zero throughput");
    let raw = s.query_series(id, &[], T0, now, 100, Some(0), now).unwrap();
    assert_eq!(raw.t, vec![T0, T0 + 10, now], "history kept once, gap not filled with zeros");
    let evs = s.query_events(T0 as i64 * 1000, now as i64 * 1000, Some(id), 100).unwrap();
    assert_eq!(evs.iter().filter(|e| e.code == "object.live").count(), 1);

    s.tick(now + 40);
    s.push(id, (now + 40) as i64 * 1000, 0, &[], now + 40).unwrap();
    s.tick(now + 41);
    assert_eq!(s.object(id).unwrap().state_since, now + 40);
    assert_eq!(s.object(id).unwrap().state, ObjState::Stale, "empty sample cannot end an outage");
    assert_eq!(s.loaded(), 0, "idle stale objects must release memory again");
}

#[test]
fn rollback_never_relabels_a_future_value_as_a_current_sample() {
    let dir = tmpdir("dfx032-rollback");
    let mut s = Store::open(&dir, StoreCfg::default(), T0 + 60).unwrap();
    let id = reg(&mut s, "vm/future", T0 + 60);
    push(&mut s, id, T0 + 60, 91.0, 1, 2).unwrap();
    s.tick(T0);
    assert!(s.latest(id).is_none());
    assert_eq!(s.object(id).unwrap().last_data, 0);
    push(&mut s, id, T0, 15.0, 2, 1).unwrap();
    assert_eq!(s.latest(id).unwrap().1[0], 15.0);
}
