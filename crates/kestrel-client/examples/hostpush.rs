//! 演示「服务自己取数、自己推」：把本机的 CPU、内存、负载推给 kestreld。
//!
//! ```text
//! cargo run --example hostpush -- 127.0.0.1:7410 [--interval 秒] [--objects N] [--fields F]
//! ```
//!
//! `--objects N` 另外注册 N 个模拟对象（`sim/0` … `sim/N-1`），每拍各推一行，用来压规模；
//! `--fields F` 是每个模拟对象的字段数（3..=64，默认 3）。

use std::fs;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kestrel_client::{Client, Options, Value};
use kestrel_proto::{severity, FieldDef, Schema};

/// `/proc/stat` 第一行：返回 `(非空闲的累计节拍, 全部累计节拍)`。
fn cpu_ticks() -> Option<(u64, u64)> {
    let text = fs::read_to_string("/proc/stat").ok()?;
    let line = text.lines().next()?;
    let nums: Vec<u64> = line.split_whitespace().skip(1).filter_map(|v| v.parse().ok()).collect();
    if nums.len() < 5 {
        return None;
    }
    let total: u64 = nums.iter().sum();
    // 第 4、5 列是 idle 和 iowait。
    let idle = nums[3] + nums[4];
    Some((total - idle, total))
}

/// `/proc/meminfo` 里某一项，单位换成字节。
fn meminfo(text: &str, key: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            if let Some(rest) = rest.strip_prefix(':') {
                let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
                return Some(kb * 1024);
            }
        }
    }
    None
}

fn load1() -> Option<f64> {
    fs::read_to_string("/proc/loadavg").ok()?.split_whitespace().next()?.parse().ok()
}

/// 模拟数据：一个慢正弦加一点锯齿，每 500 拍来一个尖峰。
fn sim_value(obj: u64, tick: u64) -> f64 {
    let phase = (tick as f64 + obj as f64 * 7.0) / 60.0;
    let base = 50.0 + 20.0 * phase.sin() + ((tick + obj) % 5) as f64;
    if (tick + obj * 13) % 500 == 499 {
        base + 400.0
    } else {
        base
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut addr = "127.0.0.1:7410".to_string();
    let mut interval: u32 = 10;
    let mut nsim: u64 = 0;
    let mut nfields: usize = 3;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--interval" => {
                i += 1;
                interval = args.get(i).and_then(|v| v.parse::<u32>().ok()).unwrap_or(10).max(1);
            }
            "--objects" => {
                i += 1;
                nsim = args.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            }
            "--fields" => {
                i += 1;
                nfields = args.get(i).and_then(|v| v.parse::<usize>().ok()).unwrap_or(3).clamp(3, 64);
            }
            "-h" | "--help" => {
                println!("用法：hostpush [地址:端口] [--interval 秒] [--objects N] [--fields F]");
                return;
            }
            other => addr = other.to_string(),
        }
        i += 1;
    }

    let mut opts = Options::new(&addr, "hostpush");
    // 未确认缓冲要装得下几个落盘周期的数据：每行约 20 + 8 × 字段数 字节。
    let per_tick = (nsim as usize + 1) * (20 + 8 * nfields);
    opts.max_buffer = (per_tick * (600 / interval.max(1) as usize).max(30)).max(4 << 20);
    let client = Client::start(opts);
    let host = fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "unknown".into());

    let host_schema = client.schema(Schema::new(
        "host.basic",
        vec![
            FieldDef::gauge("cpu_pct", "%").floor(10.0),
            FieldDef::gauge("load1", "").floor(1.0),
            FieldDef::gauge("mem_used", "B"),
            FieldDef::gauge("mem_avail", "B"),
            FieldDef::counter("cpu_busy_ticks", "tick").no_burst(),
            FieldDef::state("up"),
        ],
    ));
    let host_obj = client.object(&format!("host/{}", host), host_schema, interval, &[("host", host.as_str())]);
    host_obj.event(severity::INFO, "hostpush.start", &format!("interval={}s sim_objects={}", interval, nsim));

    let mut sim_fields =
        vec![FieldDef::gauge("value", "").floor(50.0), FieldDef::counter("ticks", ""), FieldDef::state("phase")];
    for k in 3..nfields {
        sim_fields.push(FieldDef::gauge(&format!("g{}", k), "").floor(50.0));
    }
    let sim_schema = client.schema(Schema::new("sim.basic", sim_fields));
    let sims: Vec<_> = (0..nsim)
        .map(|n| client.object(&format!("sim/{}", n), sim_schema, interval, &[("host", host.as_str()), ("group", "sim")]))
        .collect();

    let mut prev = cpu_ticks();
    let mut tick: u64 = 0;
    loop {
        // 睡到下一个间隔的整点，这样时间戳天然对齐。
        let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
        let step = interval as u64 * 1000;
        thread::sleep(Duration::from_millis(step - now_ms % step));
        tick += 1;

        let cur = cpu_ticks();
        let cpu = match (prev, cur) {
            (Some((b0, t0)), Some((b1, t1))) if t1 > t0 => Value::Gauge((b1 - b0) as f64 * 100.0 / (t1 - t0) as f64),
            _ => Value::None,
        };
        prev = cur;
        let mem = fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let total = meminfo(&mem, "MemTotal");
        let avail = meminfo(&mem, "MemAvailable");
        let used = match (total, avail) {
            (Some(t), Some(a)) => Value::Gauge(t.saturating_sub(a) as f64),
            _ => Value::None,
        };
        host_obj.push(&[
            cpu,
            load1().map(Value::Gauge).unwrap_or(Value::None),
            used,
            avail.map(|a| Value::Gauge(a as f64)).unwrap_or(Value::None),
            cur.map(|c| Value::Counter(c.0)).unwrap_or(Value::None),
            Value::State(1),
        ]);

        let mut row: Vec<Value> = Vec::with_capacity(nfields);
        for (n, obj) in sims.iter().enumerate() {
            row.clear();
            row.push(Value::Gauge(sim_value(n as u64, tick)));
            row.push(Value::Counter(tick * 100));
            row.push(Value::State(((tick / 30) % 3) as u32));
            for k in 3..nfields {
                // 各字段相位不同的慢变化，不带尖峰。
                row.push(Value::Gauge(50.0 + 20.0 * ((tick as f64 + (n * 7 + k * 11) as f64) / 60.0).sin()));
            }
            obj.push(&row);
        }

        if tick % 6 == 0 {
            let st = client.stats();
            eprintln!(
                "tick={} connected={} queued={} frames/{} bytes acked_seq={} dropped={} {}",
                tick, st.connected, st.queued_frames, st.queued_bytes, st.acked_seq, st.dropped_frames, st.last_error
            );
        }
    }
}
