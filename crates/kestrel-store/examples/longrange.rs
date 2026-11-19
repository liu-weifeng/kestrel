//! 长范围查询测试（设计 §5.4）：用模拟时钟快速灌出若干天的数据，再计时各层的整段查询。
//!
//! ```text
//! longrange build <目录> <对象数> <字段数> <间隔秒> <天数>
//! longrange query <目录> <抽样对象数>
//! ```
//!
//! `build` 不经过网络，直接调 Store：每个模拟的 120 秒落盘一次、做维护、当场封存。
//! `query` 重新打开数据目录（计时），对抽样对象逐层查询该层保留期内的全部数据。
//! 冷读要在两次 `query` 之间由外面清页缓存，见 `tests/longrange.sh`。

use std::fs;
use std::path::Path;
use std::time::Instant;

use kestrel_proto::{FieldDef, Schema};
use kestrel_store::{Store, StoreCfg};

/// 模拟的起始时间：UTC 某天零点。
const START: u32 = 1_699_920_000;

fn usage() -> ! {
    eprintln!("用法：longrange build <目录> <对象数> <字段数> <间隔秒> <天数>\n      longrange query <目录> <抽样对象数>");
    std::process::exit(2);
}

fn num(args: &[String], i: usize) -> u32 {
    match args.get(i).and_then(|v| v.parse::<u32>().ok()) {
        Some(v) => v,
        None => usage(),
    }
}

fn build(dir: &Path, objects: u32, fields: u32, interval: u32, days: u32) {
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir).expect("create dir");
    let began = Instant::now();
    let mut s = Store::open(dir, StoreCfg::default(), START).expect("open store");
    let nf = fields.clamp(1, 64) as usize;
    let schema = Schema::new("sim.long", (0..nf).map(|k| FieldDef::gauge(&format!("f{}", k), "").no_burst()).collect());
    let ids: Vec<u64> = (0..objects)
        .map(|n| s.register(&format!("sim/{}", n), &schema, interval, 0, &[], "longrange", "sim", START).expect("register"))
        .collect();
    let mask: u64 = if nf == 64 { u64::MAX } else { (1u64 << nf) - 1 };
    let end = START + days * 86400;
    let mut vals = vec![0u64; nf];
    let mut t = START;
    let mut last_flush = START;
    let mut rows = 0u64;
    while t < end {
        let tick = (t / interval) as u64;
        for (n, id) in ids.iter().enumerate() {
            for (k, v) in vals.iter_mut().enumerate() {
                *v = (((tick + n as u64 * 7 + k as u64 * 13) % 100) as f64).to_bits();
            }
            s.push(*id, t as i64 * 1000, mask, &vals, t).expect("push");
            rows += 1;
        }
        if t - last_flush >= 120 {
            s.flush_all(false, t).expect("flush");
            s.tick(t);
            s.seal_now(t).expect("seal");
            Store::remove_superseded(&s.take_superseded());
            last_flush = t;
        }
        t += interval;
        if (t - START) % 86400 == 0 {
            eprintln!("  已模拟 {} 天，{} 行，用时 {:.0} 秒", (t - START) / 86400, rows, began.elapsed().as_secs_f64());
        }
    }
    s.close(end).expect("close");
    let st = s.seg_stats().clone();
    let (wins, open) = s.seg_windows();
    fs::write(dir.join("sim_end"), format!("{} {} {}", end, objects, interval)).expect("write sim_end");
    println!(
        "灌数：{} 个对象 × {} 字段，间隔 {}s，{} 天，共 {} 行，用时 {:.0} 秒（每秒 {:.0} 行）",
        objects,
        nf,
        interval,
        days,
        rows,
        began.elapsed().as_secs_f64(),
        rows as f64 / began.elapsed().as_secs_f64()
    );
    println!(
        "段存储：追加 {} MB，封存 {} 次共重写 {} MB，过期删除 {} 个窗口，现有窗口 {} 个（未封存 {} 个）",
        st.bytes_appended >> 20,
        st.seals,
        st.bytes_sealed >> 20,
        st.windows_expired,
        wins,
        open
    );
}

fn query(dir: &Path, samples: u32) {
    let meta = fs::read_to_string(dir.join("sim_end")).expect("read sim_end（先 build）");
    let parts: Vec<u32> = meta.split_whitespace().filter_map(|v| v.parse().ok()).collect();
    let (end, objects, interval) = (parts[0], parts[1], parts[2]);
    let cfg = StoreCfg::default();
    let began = Instant::now();
    let mut s = Store::open(dir, cfg.clone(), end).expect("open store");
    println!("打开数据目录（扫描未封存的日志）用时 {:.0} ms", began.elapsed().as_secs_f64() * 1000.0);

    // 这个间隔的对象的各层：(层号, 步长, 保留时长, 一个窗口的长度)
    let mut tiers: Vec<(usize, u32, u64, u32)> = vec![(0, interval, cfg.raw_span as u64, cfg.raw_window())];
    for (k, ci) in cfg.tiers_for(interval).iter().enumerate() {
        let t = cfg.tiers[*ci];
        tiers.push((k + 1, t.step, t.span(), t.step * cfg.seg_rows));
    }
    let field = vec!["f0".to_string()];
    for (tier, step, span, window) in tiers {
        let have = (end - START) as u64;
        let range = span.min(have) as u32;
        let from = end - range;
        let mut ms: Vec<f64> = Vec::new();
        let mut points = 0usize;
        for i in 0..samples {
            let n = (i as u64 * 7919 + 13) % objects as u64;
            let id = match s.id_of(&format!("sim/{}", n)) {
                Some(id) => id,
                None => continue,
            };
            let t0 = Instant::now();
            let sr = s.query_series(id, &field, from, end, 600, Some(tier), end).expect("query");
            ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            points = sr.t.len();
        }
        if ms.is_empty() {
            continue;
        }
        let first = ms[0];
        let rest = &ms[1..];
        let avg = if rest.is_empty() { first } else { rest.iter().sum::<f64>() / rest.len() as f64 };
        let max = rest.iter().cloned().fold(0.0f64, f64::max);
        println!(
            "第 {} 层 步长 {:>5}s 范围 {:>6.1} 小时（约 {:>3} 个窗口）{:>5} 点：第一个对象 {:>8.1} ms，其余 {} 个平均 {:>7.2} ms，最慢 {:>7.1} ms",
            tier,
            step,
            range as f64 / 3600.0,
            range / window + 1,
            points,
            first,
            rest.len(),
            avg,
            max
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        usage();
    }
    let dir = Path::new(&args[1]);
    match args[0].as_str() {
        "build" if args.len() == 6 => build(dir, num(&args, 2), num(&args, 3), num(&args, 4).max(1), num(&args, 5).max(1)),
        "query" if args.len() == 3 => query(dir, num(&args, 2).max(1)),
        _ => usage(),
    }
}
