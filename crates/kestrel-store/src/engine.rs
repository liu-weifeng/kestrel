//! Store：把注册表、段存储、聚合、突发检测、事件日志串起来（设计 §2、§5、§6）。
//!
//! 不开线程、不取系统时间：当前时间由调用方传入，所有操作同步完成。
//! 查询各有两步的形式（`plan_*` → `run`）：第一步在持有 Store 的线程里做，只动内存；
//! 第二步读文件，不碰 Store，调用方可以放到别的线程（§5.4、§8）。
//! `flush_all` 只写文件，不做 `syncfs`，同步与确认由服务端安排（§3.4）。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use kestrel_proto::{Kind, Schema, FLAG_NO_BURST};

use crate::burst::{self, Segment};
use crate::detect::{DetectCfg, Detector};
use crate::events::{Event, EventLog};
use crate::registry::{class_of, ObjMeta, ObjState, Registry};
use crate::rows::{self, AggRow};
use crate::seg::{SealDone, SealJob, SegStats, SegStore};
use crate::types::{default_fs_avail_bytes, dir_bytes, Acc, DiskUsage, Policy};

pub use crate::types::{
    pick_tier, BurstQuery, ClassCfg, Col, EventsQuery, PushError, Series, SeriesQuery, Stats, StoreCfg, StoreError,
    DEFAULT_MAX_DISK_BYTES, DEFAULT_MAX_OBJECTS, DEFAULT_MIN_FREE_BYTES, SELF_SOURCE,
};

const CLOCK_JUMP_THRESHOLD_SECS: u32 = 3600;
const CLOCK_JUMP_SUSTAINED_SAMPLES: u32 = 3;
const MAX_PENDING_CAP: usize = 4096;
const MAX_CLOSED_CAP: usize = 1024;

struct BurstOpen {
    t_start: u32,
    mask: u64,
    peak: f64,
    peak_t: u32,
    quiet: u32,
    len: u32,
}

/// 一个已加载对象的内存状态（§5.3）。
struct LiveObj {
    burst_path: PathBuf,
    interval: u32,
    raw_tier: usize,
    raw_span: u32,
    tiers: Vec<usize>,
    steps: Vec<u32>,
    kinds: Vec<Kind>,
    names: Vec<String>,
    floors: Vec<f64>,
    noburst: Vec<bool>,
    last_ts: u32,
    pending: Vec<(u32, Vec<f64>)>,
    accs: Vec<Acc>,
    closed: Vec<(usize, AggRow)>,
    det: Vec<Detector>,
    ctr: Vec<Option<(u64, u32)>>,
    prev_state: Vec<Option<u32>>,
    burst: Option<BurstOpen>,
    burst_file_max: u64,
    burst_keep: u32,
    burst_check: u64,
    latest: Vec<f64>,
    flushes: u32,
}

impl LiveObj {
    fn apply_schema(&mut self, schema: &Schema) {
        self.kinds = schema.fields.iter().map(|f| f.kind).collect();
        self.names = schema.fields.iter().map(|f| f.name.clone()).collect();
        self.floors = schema.fields.iter().map(|f| if f.floor > 0.0 { f.floor } else { 0.0 }).collect();
        self.noburst = schema.fields.iter().map(|f| f.flags & FLAG_NO_BURST != 0).collect();
    }

    fn has_unwritten(&self) -> bool {
        !self.pending.is_empty() || !self.closed.is_empty() || self.accs.iter().any(|a| a.dirty_snap)
    }

    /// 时钟回拨后钳制滞留在未来的 `last_ts` 与累计量差分基线（OT-S05，§3.3）。
    fn clamp_future_ts(&mut self, anchor: u32) {
        if self.last_ts > anchor {
            self.last_ts = anchor;
            // The anchor is a deduplication watermark, not a real observation.
            self.latest.clear();
            self.prev_state.fill(None);
        }
        for c in &mut self.ctr {
            if matches!(*c, Some((_, pt)) if pt > anchor) {
                *c = None;
            }
        }
    }
}

fn track_states(
    prev: &mut [Option<u32>],
    vals: &[f64],
    kinds: &[Kind],
    mut transitions: Option<&mut Vec<(usize, u32, u32)>>,
) -> u64 {
    let mut changed = 0u64;
    for i in 0..kinds.len().min(vals.len()) {
        if kinds[i] != Kind::State || vals[i].is_nan() {
            continue;
        }
        let v = vals[i] as u32;
        if let Some(old) = prev[i] {
            if old != v {
                changed |= 1u64 << i;
                if let Some(t) = transitions.as_mut() {
                    t.push((i, old, v));
                }
            }
        }
        prev[i] = Some(v);
    }
    changed
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlushMode {
    Normal,
    Snapshot,
    Final,
}

/// 把对象的待写数据追加进段存储（§5.3）。
/// RV-36：仅在 `seg.append` 成功后才清除 `pending` / `closed` / `dirty_*` 标志；
/// 若 `append` 遭遇瞬时错误或 wbuf 暂满，保留内存待写行（受每对象硬上限约束）留待下轮重试。
fn flush_obj(seg: &mut SegStore, id: u64, o: &mut LiveObj, mode: FlushMode, now: u32) -> io::Result<()> {
    let nf = o.kinds.len();
    if !o.pending.is_empty() {
        let mut buf = Vec::with_capacity(o.pending.len() * rows::raw_size(nf));
        for (ts, vals) in &o.pending {
            rows::encode_raw(*ts, vals, nf, &mut buf);
        }
        seg.append(o.raw_tier, id, rows::raw_size(nf), &buf, now)?;
        o.pending.clear();
    }
    if !o.closed.is_empty() {
        for k in 0..o.accs.len() {
            let mut buf = Vec::new();
            for (kk, row) in &o.closed {
                if *kk == k {
                    rows::encode_agg(row, nf, &mut buf);
                }
            }
            if !buf.is_empty() {
                seg.append(o.tiers[k], id, rows::agg_size(nf), &buf, now)?;
                o.closed.retain(|(kk, _)| *kk != k);
            }
        }
    }
    match mode {
        FlushMode::Normal => {}
        FlushMode::Snapshot => {
            if o.accs.iter().any(|a| a.dirty_snap) {
                let snap: Vec<(u32, AggRow)> = (0..o.accs.len())
                    .filter(|k| o.accs[*k].has_data())
                    .map(|k| (o.steps[k], o.accs[k].to_row()))
                    .collect();
                let mut buf = Vec::new();
                rows::encode_snapshot(now, &snap, nf, &mut buf);
                let open_tier = seg.tier_named("open").unwrap_or(0);
                seg.append(open_tier, id, buf.len(), &buf, now)?;
                for a in &mut o.accs {
                    a.dirty_snap = false;
                }
            }
        }
        FlushMode::Final => {
            let mut first_err: Option<io::Error> = None;
            for k in 0..o.accs.len() {
                if o.accs[k].has_data() && o.accs[k].dirty_tier {
                    let mut buf = Vec::new();
                    rows::encode_agg(&o.accs[k].to_row(), nf, &mut buf);
                    match seg.append(o.tiers[k], id, rows::agg_size(nf), &buf, now) {
                        Ok(()) => {
                            o.accs[k].dirty_snap = false;
                            o.accs[k].dirty_tier = false;
                        }
                        Err(e) => {
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                        }
                    }
                } else {
                    o.accs[k].dirty_snap = false;
                    o.accs[k].dirty_tier = false;
                }
            }
            if let Some(e) = first_err {
                return Err(e);
            }
        }
    }
    Ok(())
}

fn read_raw(seg: &SegStore, tier: usize, id: u64, nf: usize, from: u32, to: u32) -> io::Result<Vec<(u32, Vec<f64>)>> {
    let rs = rows::raw_size(nf);
    let (_, bytes) = seg.read(tier, id, Some(rs), from, to)?;
    Ok(bytes.chunks_exact(rs).map(|r| rows::decode_raw(r, nf)).collect())
}

fn read_agg(seg: &SegStore, id: u64, nf: usize, tier: usize, step: u32, from: u32, to: u32) -> io::Result<Vec<AggRow>> {
    let rs = rows::agg_size(nf);
    let (_, bytes) = seg.read(tier, id, Some(rs), from - from % step, to)?;
    Ok(bytes.chunks_exact(rs).map(|r| rows::decode_agg(r, nf)).collect())
}

fn load_bucket(
    seg: &SegStore,
    id: u64,
    nf: usize,
    tier: usize,
    step: u32,
    b: u32,
    snap: &[(u32, AggRow)],
) -> io::Result<Acc> {
    let tier_row = read_agg(seg, id, nf, tier, step, b, b)?.into_iter().find(|r| r.t == b);
    let snap_row = snap.iter().find(|(s, r)| *s == step && r.t == b).map(|(_, r)| r.clone());
    Ok(match (tier_row, snap_row) {
        (Some(t), Some(s)) => {
            if s.t_last > t.t_last {
                Acc::from_row(s, false)
            } else {
                Acc::from_row(t, true)
            }
        }
        (Some(t), None) => Acc::from_row(t, true),
        (None, Some(s)) => Acc::from_row(s, false),
        (None, None) => Acc::empty(b, nf),
    })
}

fn recover(seg: &SegStore, id: u64, o: &mut LiveObj, cfg: &StoreCfg, now: u32) -> io::Result<()> {
    let nf = o.kinds.len();
    let snap = match seg.tier_named("open") {
        Some(t) => match seg.last_row(t, id, u32::MAX)? {
            Some(row) => rows::decode_snapshot(&row, nf),
            None => Vec::new(),
        },
        None => Vec::new(),
    };
    let last = seg.last_row(o.raw_tier, id, now.saturating_add(cfg.max_skew))?;
    let l = match last {
        Some(row) if row.len() == rows::raw_size(nf) => rows::row_ts(&row),
        _ => {
            for k in 0..o.accs.len() {
                let step = o.steps[k];
                let b = now - now % step;
                let acc = load_bucket(seg, id, nf, o.tiers[k], step, b, &snap)?;
                if acc.t_last > o.last_ts {
                    o.last_ts = acc.t_last;
                }
                o.accs[k] = acc;
            }
            return Ok(());
        }
    };
    o.last_ts = l;
    let from = l.saturating_sub(cfg.recover_window());
    let raws = read_raw(seg, o.raw_tier, id, nf, from, l)?;
    for k in 0..o.accs.len() {
        let step = o.steps[k];
        let b_last = l - l % step;
        let mut b = from - from % step;
        let mut prev: Vec<Option<u32>> = vec![None; nf];
        loop {
            let mut acc = load_bucket(seg, id, nf, o.tiers[k], step, b, &snap)?;
            let before = acc.t_last;
            let end = b as u64 + step as u64;
            for (t, vals) in &raws {
                if *t < b || *t as u64 >= end {
                    continue;
                }
                let changed = track_states(&mut prev, vals, &o.kinds, None);
                if *t <= acc.t_last {
                    continue;
                }
                acc.add_row(*t, vals, &o.kinds, changed);
            }
            if b >= b_last {
                o.accs[k] = acc;
                break;
            }
            if acc.has_data() && (acc.t_last != before || acc.dirty_tier) {
                o.closed.push((k, acc.to_row()));
            }
            b += step;
        }
    }
    if let Some((_, vals)) = raws.last() {
        o.latest = vals.clone();
        let mut prev = vec![None; nf];
        track_states(&mut prev, vals, &o.kinds, None);
        o.prev_state = prev;
    }
    Ok(())
}

fn check_key(key: &str) -> Result<(), StoreError> {
    if key.is_empty() || key.len() > 255 {
        return Err(StoreError::Invalid("key must be 1..=255 bytes".into()));
    }
    if key.contains('#') || key.chars().any(|c| c.is_control() || c == ' ') {
        return Err(StoreError::Invalid("key must not contain '#', spaces or control characters".into()));
    }
    if key.starts_with('/') || !key.contains('/') {
        return Err(StoreError::Invalid("key must look like class/name".into()));
    }
    Ok(())
}

fn sync_file_delta(usage: &DiskUsage, before: u64, after: u64) {
    if after > before {
        usage.add(after - before);
    } else if before > after {
        usage.sub(before - after);
    }
}

fn remove_file_tracked(path: &Path, usage: &DiskUsage) {
    if let Ok(md) = fs::metadata(path) {
        if fs::remove_file(path).is_ok() {
            usage.sub(md.len());
        }
    }
}

fn decode_wire_row(o: &mut LiveObj, ts: u32, mask: u64, values: &[u64], ttl: u32) -> Vec<f64> {
    let nf = o.kinds.len();
    let mut row = vec![f64::NAN; nf];
    let mut vi = 0usize;
    for (i, out) in row.iter_mut().enumerate() {
        if mask & (1u64 << i) == 0 {
            continue;
        }
        let raw = values[vi];
        vi += 1;
        match o.kinds[i] {
            Kind::Gauge => {
                let v = f64::from_bits(raw);
                if v.is_finite() {
                    *out = v;
                }
            }
            Kind::Counter => {
                if let Some((pv, pt)) = o.ctr[i] {
                    // DFX-032: a missing interval beyond TTL has no observable rate.
                    if ts > pt && ts - pt <= ttl {
                        let delta = if raw >= pv { raw - pv } else { raw };
                        *out = delta as f64 / (ts - pt) as f64;
                    }
                }
                o.ctr[i] = Some((raw, ts));
            }
            Kind::State => {
                *out = raw.min(u32::MAX as u64) as f64;
            }
        }
    }
    row
}

fn update_burst_detector(o: &mut LiveObj, ts: u32, row: &[f64], detect: &DetectCfg) -> Option<(BurstOpen, bool)> {
    let nf = o.kinds.len();
    let in_burst = o.burst.is_some();
    let thr = if in_burst { detect.k / 2.0 } else { detect.k };
    let mut hot = 0u64;
    let mut top = 0.0f64;
    for i in 0..nf {
        if o.noburst[i] || o.kinds[i] == Kind::State || row[i].is_nan() {
            continue;
        }
        let s = o.det[i].score(row[i], o.floors[i], detect);
        if s >= thr {
            hot |= 1u64 << i;
            if s > top {
                top = s;
            }
        }
        o.det[i].update(row[i], detect, in_burst || s >= thr);
    }
    let mut done = false;
    let mut forced = false;
    if o.burst.is_none() {
        if hot != 0 {
            o.burst = Some(BurstOpen {
                t_start: ts.saturating_sub(detect.pre.saturating_mul(o.interval)),
                mask: hot,
                peak: top,
                peak_t: ts,
                quiet: 0,
                len: 1,
            });
        }
    } else if let Some(b) = o.burst.as_mut() {
        b.len += 1;
        if hot != 0 {
            b.mask |= hot;
            b.quiet = 0;
            if top > b.peak {
                b.peak = top;
                b.peak_t = ts;
            }
        } else {
            b.quiet += 1;
        }
        if b.quiet >= detect.quiet {
            done = true;
        } else if b.len >= detect.max_len {
            done = true;
            forced = true;
        }
    }
    if !done {
        return None;
    }
    let b = o.burst.take()?;
    if forced {
        for i in 0..nf {
            if b.mask & (1u64 << i) != 0 && !row[i].is_nan() {
                o.det[i].reset_to(row[i]);
            }
        }
    }
    Some((b, forced))
}

pub struct Store {
    cfg: StoreCfg,
    dir: PathBuf,
    reg: Registry,
    live: HashMap<u64, LiveObj>,
    seg: SegStore,
    events: EventLog,
    stats: Stats,
    last_gc: u32,
    opened: u32,
    policies: Vec<Policy>,
    by_class: HashMap<String, usize>,
    kept: HashSet<u64>,
    free_space_fn: fn(&Path) -> Option<u64>,
    disk_usage: DiskUsage,
    last_space_ts: u32,
    free_space_ok: bool,
    dropped_in_round: bool,
    last_tick_now: u32,
    prev_tick_now: u32,
    max_data_ts: u32,
    clock_jump_samples_needed: u32,
}

impl Store {
    pub fn open(dir: &Path, cfg: StoreCfg, now: u32) -> Result<Store, StoreError> {
        cfg.validate().map_err(StoreError::Invalid)?;
        fs::create_dir_all(dir.join("obj"))?;
        let mut reg = Registry::open(&dir.join("registry.log"), now)?;
        let seal_delay = cfg.max_skew.saturating_add(cfg.flush_interval.saturating_mul(2));
        let (specs, policies, by_class) = cfg.layout();
        let mut seg = SegStore::open(&dir.join("seg"), specs, seal_delay, now)?;
        let mut events = EventLog::open_with_cap(&dir.join("events"), cfg.events_max_day_bytes)?;

        // OT-S01：仅在打开时统计一次目录字节占用，运行期走原子增量记账，绝不在每次写入时遍历目录。
        let disk_usage = DiskUsage::new(dir_bytes(dir));
        reg.set_usage(disk_usage.clone());
        seg.set_usage(disk_usage.clone());
        events.set_usage(disk_usage.clone());

        let free_space_fn: fn(&Path) -> Option<u64> = default_fs_avail_bytes;
        let free_space_ok = if cfg.min_free_bytes > 0 {
            free_space_fn(dir).map(|a| a >= cfg.min_free_bytes).unwrap_or(true)
        } else {
            true
        };

        // OT-S04：利用注册表与段存储中的最大已持久化时间戳锚定 `last_tick_now`，
        // 若冷启动时 RTC 偏未来超过阈值，首拍维护周期即进入跳变冻结保护，绝不误删历史！
        let persisted_ts = reg.max_recorded_ts().max(seg.max_recorded_ts());
        let (last_tick_now, clock_jump_samples_needed) =
            if persisted_ts > 0 && now > persisted_ts.saturating_add(CLOCK_JUMP_THRESHOLD_SECS) {
                crate::diag::emit(crate::diag::Level::Warn, format_args!(
                    "cold-boot wall-clock +{}s ahead of persisted data ({} -> {}); holding retention expiry until {} sustained samples",
                    now.saturating_sub(persisted_ts),
                    persisted_ts,
                    now,
                    CLOCK_JUMP_SUSTAINED_SAMPLES
                ));
                (persisted_ts, CLOCK_JUMP_SUSTAINED_SAMPLES)
            } else {
                (persisted_ts.max(now), 0)
            };

        Ok(Store {
            cfg,
            dir: dir.to_path_buf(),
            reg,
            live: HashMap::new(),
            seg,
            events,
            stats: Stats::default(),
            last_gc: 0,
            opened: now,
            policies,
            by_class,
            kept: HashSet::new(),
            free_space_fn,
            disk_usage,
            last_space_ts: now,
            free_space_ok,
            dropped_in_round: false,
            last_tick_now,
            prev_tick_now: now,
            max_data_ts: persisted_ts,
            clock_jump_samples_needed,
        })
    }

    /// 注入由服务端提供的文件系统可用空间探测函数（如 `libc::statvfs`，OT-S01）。
    pub fn set_free_space_fn(&mut self, f: fn(&Path) -> Option<u64>, now: u32) {
        self.free_space_fn = f;
        self.last_space_ts = now;
        if self.cfg.min_free_bytes > 0 {
            self.free_space_ok = (self.free_space_fn)(&self.dir)
                .map(|a| a >= self.cfg.min_free_bytes)
                .unwrap_or(true);
        } else {
            self.free_space_ok = true;
        }
    }

    pub fn set_seg_wbuf_caps(&mut self, per_log: usize, total: usize) {
        self.seg.set_wbuf_caps(per_log, total);
    }

    pub fn disk_usage_bytes(&self) -> u64 {
        self.disk_usage.get()
    }

    fn check_free_space(&mut self, now: u32, force: bool) -> bool {
        if self.cfg.min_free_bytes == 0 {
            return true;
        }
        if force || now != self.last_space_ts || !self.free_space_ok {
            self.last_space_ts = now;
            self.free_space_ok = (self.free_space_fn)(&self.dir)
                .map(|a| a >= self.cfg.min_free_bytes)
                .unwrap_or(true);
        }
        self.free_space_ok
    }

    /// 检查 `max_disk_bytes` 与 `min_free_bytes`（OT-S01）：
    /// - **仅当 Kestrel 自身占用超过 `max_disk_bytes` 时**才按层优先级淘汰已关闭的历史窗口/事件日文件；
    /// - 当卷剩余空间低于 `min_free_bytes` 但自身未超配额（外部进程占满磁盘）时，**只拒绝写入、绝不删 Kestrel 自己的历史数据**！
    fn enforce_disk_budget(&mut self, now: u32, force_statvfs: bool) -> bool {
        let mut over_max = self.cfg.max_disk_bytes > 0
            && self.disk_usage.get().saturating_add(self.seg.total_wbuf_bytes() as u64) > self.cfg.max_disk_bytes;
        while over_max {
            let mut freed = self.seg.evict_oldest_window(now);
            if freed == 0 {
                freed = self.events.evict_oldest_day(now / 86400).unwrap_or(0);
            }
            if freed == 0 {
                break;
            }
            over_max = self.cfg.max_disk_bytes > 0
                && self.disk_usage.get().saturating_add(self.seg.total_wbuf_bytes() as u64) > self.cfg.max_disk_bytes;
        }
        let low_free = !self.check_free_space(now, force_statvfs);
        !over_max && !low_free
    }

    fn purge_oldest_retired_for_cap(&mut self) -> bool {
        let mut cand: Option<(u64, u32)> = None;
        for m in self.reg.iter() {
            if m.state == ObjState::Retired && !self.kept.contains(&m.id) {
                let forever = self.policies[self.policy_of(&m.key)].burst_keep == 0;
                if forever {
                    let bpath = self.obj_path(m.id, "burst");
                    if fs::metadata(&bpath).map(|md| md.len() > 0).unwrap_or(false) {
                        continue;
                    }
                }
                if cand.map(|c| m.state_since < c.1 || (m.state_since == c.1 && m.id < c.0)).unwrap_or(true) {
                    cand = Some((m.id, m.state_since));
                }
            }
        }
        if let Some((id, _)) = cand {
            remove_file_tracked(&self.obj_path(id, "burst"), &self.disk_usage);
            if self.reg.remove(id).is_ok() {
                return true;
            }
        }
        false
    }

    fn policy_of(&self, key: &str) -> usize {
        self.by_class.get(class_of(key)).copied().unwrap_or(0)
    }

    pub fn cfg(&self) -> &StoreCfg {
        &self.cfg
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    pub fn seg_stats(&self) -> &SegStats {
        self.seg.stats()
    }

    pub fn seg_windows(&self) -> (usize, usize) {
        self.seg.window_counts()
    }

    pub fn next_seal(&mut self, now: u32) -> Option<SealJob> {
        match self.seg.next_seal(now) {
            Ok(job) => job,
            Err(_) => {
                self.stats.io_errors += 1;
                None
            }
        }
    }

    pub fn finish_seal(&mut self, done: SealDone) -> io::Result<()> {
        let tier = done.tier_index();
        let win = done.window();
        let started_at = done.started_at();
        let corrupt_old = done.is_corrupt_old_seg();
        let r = self.seg.finish_seal(done);
        if let Err(ref e) = r {
            self.stats.io_errors += 1;
            let tname = self.seg.spec(tier).name.clone();
            let code = if corrupt_old { "seal.quarantined" } else { "seal.error" };
            self.emit(0, 2, code, format!("tier={} window={}-{} err={}", tname, win.0, win.1, e), started_at);
        }
        r
    }

    pub fn seal_now(&mut self, now: u32) -> io::Result<usize> {
        let mut n = 0;
        while let Some(job) = self.seg.next_seal(now)? {
            self.seg.finish_seal(job.run())?;
            n += 1;
        }
        Ok(n)
    }

    pub fn take_superseded(&mut self) -> Vec<PathBuf> {
        self.seg.take_superseded()
    }

    pub fn restore_superseded(&mut self, paths: Vec<PathBuf>) {
        self.seg.restore_superseded(paths)
    }

    pub fn remove_superseded(paths: &[PathBuf]) {
        SegStore::remove_superseded(paths)
    }

    pub fn delete_superseded(&mut self, paths: &[PathBuf]) {
        self.seg.delete_superseded(paths);
    }

    pub fn loaded(&self) -> usize {
        self.live.len()
    }

    pub fn objects(&self) -> impl Iterator<Item = &ObjMeta> {
        self.reg.iter()
    }

    pub fn object(&self, id: u64) -> Option<&ObjMeta> {
        self.reg.get(id)
    }

    pub fn id_of(&self, key: &str) -> Option<u64> {
        self.reg.id_of(key)
    }

    pub fn latest(&self, id: u64) -> Option<(u32, &[f64])> {
        if self.reg.get(id)?.state != ObjState::Live {
            return None;
        }
        let o = self.live.get(&id)?;
        if o.last_ts == 0 || o.latest.is_empty() {
            return None;
        }
        Some((o.last_ts, o.latest.as_slice()))
    }

    fn obj_path(&self, id: u64, ext: &str) -> PathBuf {
        self.dir.join("obj").join(format!("{:02x}", id & 0xff)).join(format!("{:016x}.{}", id, ext))
    }

    fn emit(&mut self, obj: u64, severity: u8, code: &str, text: String, now: u32) {
        if !self.enforce_disk_budget(now, false) {
            self.stats.io_errors += 1;
            return;
        }
        let ev = Event {
            ts_ms: now as i64 * 1000,
            obj,
            severity,
            source: SELF_SOURCE.to_string(),
            code: code.to_string(),
            text,
        };
        if self.events.append(&ev, now).is_err() {
            self.stats.io_errors += 1;
        }
        self.stats.events += 1;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register(
        &mut self,
        key: &str,
        schema: &Schema,
        interval: u32,
        ttl: u32,
        attrs: &[(String, String)],
        source: &str,
        host: &str,
        now: u32,
    ) -> Result<u64, StoreError> {
        check_key(key)?;
        schema.validate().map_err(|e| StoreError::Invalid(e.to_string()))?;
        if interval == 0 || interval > 86400 {
            return Err(StoreError::Invalid("interval must be 1..=86400 seconds".into()));
        }
        if attrs.len() > 64 {
            return Err(StoreError::Invalid("at most 64 attributes".into()));
        }
        let ttl = if ttl == 0 { self.cfg.default_ttl(interval) } else { ttl };

        if let Some(id) = self.reg.id_of(key) {
            let same = self
                .reg
                .get(id)
                .map(|m| m.schema.fingerprint() == schema.fingerprint() && m.interval == interval)
                .unwrap_or(false);
            if same {
                return self.refresh_existing_object(id, schema, ttl, attrs, source, host, now);
            }
            if !self.enforce_disk_budget(now, true) {
                self.stats.io_errors += 1;
                return Err(StoreError::StoreFull);
            }
            if self.cfg.max_objects > 0 && self.reg.len() >= self.cfg.max_objects && !self.purge_oldest_retired_for_cap() {
                return Err(StoreError::Invalid(format!("max_objects ({}) reached", self.cfg.max_objects)));
            }
            self.retire(id, now, "schema or interval changed")?;
        } else if !self.enforce_disk_budget(now, true) {
            self.stats.io_errors += 1;
            return Err(StoreError::StoreFull);
        }

        if self.cfg.max_objects > 0 {
            while self.reg.len() >= self.cfg.max_objects {
                if !self.purge_oldest_retired_for_cap() {
                    return Err(StoreError::Invalid(format!("max_objects ({}) reached", self.cfg.max_objects)));
                }
            }
        }

        let id = self.reg.alloc_id();
        let meta = ObjMeta {
            id,
            key: key.to_string(),
            schema: schema.clone(),
            interval,
            ttl,
            attrs: attrs.to_vec(),
            source: source.to_string(),
            host: host.to_string(),
            created: now,
            state: ObjState::Live,
            state_since: now,
            last_seen: now,
            last_data: 0,
        };
        self.reg.insert(meta)?;
        self.ensure_loaded(id, now)?;
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    fn refresh_existing_object(
        &mut self,
        id: u64,
        schema: &Schema,
        ttl: u32,
        attrs: &[(String, String)],
        source: &str,
        host: &str,
        now: u32,
    ) -> Result<u64, StoreError> {
        let mut stale = false;
        let mut changed = false;
        let mut host_changed = false;
        if let Some(m) = self.reg.get_mut(id) {
            let old_attr_host = m.attr("host");
            let new_attr_host = attrs.iter().find(|(k, _)| k == "host").map(|(_, v)| v.as_str());
            host_changed = m.host != host || old_attr_host != new_attr_host;
            // DFX-032: reconnecting SDKs register before replaying their backlog.
            // Only a fresh, accepted sample may renew the TTL or end an outage.
            stale = m.state == ObjState::Stale;
            changed = m.attrs.as_slice() != attrs
                || m.schema != *schema
                || m.ttl != ttl
                || m.source != source
                || m.host != host;
            if changed {
                m.attrs = attrs.to_vec();
                m.schema = schema.clone();
                m.ttl = ttl;
                m.source = source.to_string();
                m.host = host.to_string();
            }
        }
        if changed {
            self.reg.persist(id)?;
        }
        if let Some(o) = self.live.get_mut(&id) {
            o.apply_schema(schema);
            if host_changed {
                // OT-S23（§2.2）：对象上报主机切换（如 VM 热迁移交接）时重置累计量差分基线，防止跨进程假尖峰。
                o.ctr.fill(None);
            }
        } else if !stale {
            self.ensure_loaded(id, now)?;
        }
        Ok(id)
    }

    fn ensure_loaded(&mut self, id: u64, now: u32) -> Result<(), StoreError> {
        if self.live.contains_key(&id) {
            return Ok(());
        }
        let burst_path = self.obj_path(id, "burst");
        let meta = self.reg.get(id).ok_or(StoreError::NotFound)?;
        let nf = meta.schema.fields.len();
        let interval = meta.interval;
        let pol = &self.policies[self.policy_of(&meta.key)];
        let aggs = pol.aggs_for(interval);
        let tiers: Vec<usize> = aggs.iter().map(|a| a.0).collect();
        let steps: Vec<u32> = aggs.iter().map(|a| a.1).collect();
        let mut o = LiveObj {
            burst_path,
            interval,
            raw_tier: pol.raw_seg,
            raw_span: pol.raw_span,
            burst_file_max: pol.burst_file_max,
            burst_keep: pol.burst_keep,
            burst_check: 1 << 20,
            accs: tiers.iter().map(|_| Acc::empty(0, nf)).collect(),
            tiers,
            steps,
            kinds: Vec::new(),
            names: Vec::new(),
            floors: Vec::new(),
            noburst: Vec::new(),
            last_ts: 0,
            pending: Vec::new(),
            closed: Vec::new(),
            det: vec![Detector::default(); nf],
            ctr: vec![None; nf],
            prev_state: vec![None; nf],
            burst: None,
            latest: Vec::new(),
            flushes: 0,
        };
        o.apply_schema(&meta.schema);
        recover(&self.seg, id, &mut o, &self.cfg, now)?;
        let last_ts = o.last_ts;
        if last_ts > self.max_data_ts {
            self.max_data_ts = last_ts;
        }
        self.live.insert(id, o);
        if let Some(m) = self.reg.get_mut(id) {
            m.last_data = last_ts;
        }
        self.stats.loads += 1;
        Ok(())
    }

    pub fn push(&mut self, id: u64, ts_ms: i64, mask: u64, values: &[u64], now: u32) -> Result<(), PushError> {
        let r = self.push_inner(id, ts_ms, mask, values, now);
        match &r {
            Ok(()) => self.stats.rows_ok += 1,
            Err(PushError::Duplicate) => self.stats.rows_dup += 1,
            Err(PushError::OutOfRange) => {
                self.stats.rows_rejected += 1;
                self.stats.rows_out_of_range += 1;
            }
            Err(PushError::Io(_)) | Err(PushError::StoreFull) => self.stats.io_errors += 1,
            Err(_) => self.stats.rows_rejected += 1,
        }
        r
    }

    fn push_inner(&mut self, id: u64, ts_ms: i64, mask: u64, values: &[u64], now: u32) -> Result<(), PushError> {
        if !self.enforce_disk_budget(now, false) {
            return Err(PushError::StoreFull);
        }
        if !self.live.contains_key(&id) {
            match self.reg.get(id) {
                Some(m) if m.state != ObjState::Retired => {}
                _ => return Err(PushError::UnknownObject),
            }
            match self.ensure_loaded(id, now) {
                Ok(()) => {}
                Err(StoreError::Io(e)) => return Err(PushError::Io(e)),
                Err(StoreError::StoreFull) => return Err(PushError::StoreFull),
                Err(_) => return Err(PushError::UnknownObject),
            }
        }

        let ttl = self.reg.get(id).ok_or(PushError::UnknownObject)?.ttl;
        let mut transitions: Vec<(usize, u32, u32)> = Vec::new();
        let mut finished: Option<(BurstOpen, bool)> = None;
        let mut shed_in_mem = false;
        let ts;
        let fresh;
        {
            let cfg = &self.cfg;
            let o = match self.live.get_mut(&id) {
                Some(o) => o,
                None => return Err(PushError::UnknownObject),
            };
            let nf = o.kinds.len();
            let step = o.interval;
            if values.len() != mask.count_ones() as usize || (nf < 64 && mask >> nf != 0) {
                return Err(PushError::BadRow);
            }
            if ts_ms <= 0 {
                return Err(PushError::OutOfRange);
            }
            let step_ms = step as u64 * 1000;
            let ts64 = (ts_ms as u64 + step_ms / 2) / step_ms * step as u64;
            if ts64 == 0 || ts64 > u32::MAX as u64 {
                return Err(PushError::OutOfRange);
            }
            ts = ts64 as u32;
            if o.last_ts > now.saturating_add(cfg.max_skew)
                && ts <= now.saturating_add(cfg.max_skew)
                && ts64 + o.raw_span as u64 > now as u64
            {
                let anchor = now.saturating_sub(step).min(ts.saturating_sub(1));
                o.clamp_future_ts(anchor);
            }
            if ts <= o.last_ts {
                return Err(PushError::Duplicate);
            }
            if ts > now.saturating_add(cfg.max_skew) || ts64 + o.raw_span as u64 <= now as u64 {
                return Err(PushError::OutOfRange);
            }

            let row = decode_wire_row(o, ts, mask, values, ttl);
            let changed = track_states(&mut o.prev_state, &row, &o.kinds, Some(&mut transitions));

            for k in 0..o.accs.len() {
                let tstep = o.steps[k];
                let b = ts - ts % tstep;
                if o.accs[k].t != b {
                    if o.accs[k].has_data() && o.accs[k].dirty_tier {
                        o.closed.push((k, o.accs[k].to_row()));
                        if o.closed.len() > MAX_CLOSED_CAP {
                            let cut = o.closed.len() - MAX_CLOSED_CAP;
                            o.closed.drain(..cut);
                            shed_in_mem = true;
                        }
                    }
                    o.accs[k] = Acc::empty(b, nf);
                }
                o.accs[k].add_row(ts, &row, &o.kinds, changed);
            }

            if cfg.burst_enabled {
                finished = update_burst_detector(o, ts, &row, &cfg.detect);
            }

            fresh = mask != 0 && now.saturating_sub(ts) <= ttl;
            if fresh {
                o.latest.clone_from(&row);
            } else {
                o.latest.clear();
            }
            o.pending.push((ts, row));
            o.last_ts = ts;
            let cap = (o.raw_span / step.max(1)).max(16).min(MAX_PENDING_CAP as u32) as usize;
            if o.pending.len() > cap {
                let cut = o.pending.len() - cap;
                o.pending.drain(..cut);
                shed_in_mem = true;
            }
        }
        if shed_in_mem {
            self.dropped_in_round = true;
        }
        self.record_post_push(id, ts, now, fresh, transitions, finished);
        Ok(())
    }

    fn record_post_push(
        &mut self,
        id: u64,
        ts: u32,
        now: u32,
        fresh: bool,
        transitions: Vec<(usize, u32, u32)>,
        finished: Option<(BurstOpen, bool)>,
    ) {
        if ts > self.max_data_ts {
            self.max_data_ts = ts;
        }
        if self.clock_jump_samples_needed > 0 && ts > self.last_tick_now.saturating_add(CLOCK_JUMP_THRESHOLD_SECS) {
            self.clock_jump_samples_needed = self.clock_jump_samples_needed.saturating_sub(1);
            if self.clock_jump_samples_needed == 0 {
                self.last_tick_now = ts;
            }
        }
        let mut resumed = false;
        if let Some(m) = self.reg.get_mut(id) {
            m.last_data = ts;
            if fresh {
                m.last_seen = ts.min(now);
                resumed = m.state == ObjState::Stale;
            }
        }
        if resumed {
            self.set_state(id, ObjState::Live, now);
            self.emit(id, 0, "object.live", "data resumed".to_string(), now);
        }
        if !transitions.is_empty() {
            let names: Vec<String> = match self.live.get(&id) {
                Some(o) => transitions.iter().map(|(i, _, _)| o.names[*i].clone()).collect(),
                None => Vec::new(),
            };
            for (n, (_, old, new)) in names.iter().zip(transitions.iter()) {
                let ev = Event {
                    ts_ms: ts as i64 * 1000,
                    obj: id,
                    severity: 0,
                    source: SELF_SOURCE.to_string(),
                    code: "state".to_string(),
                    text: format!("{}: {} -> {}", n, old, new),
                };
                if self.events.append(&ev, now).is_err() {
                    self.stats.io_errors += 1;
                }
                self.stats.events += 1;
            }
        }
        if let Some((b, forced)) = finished {
            if self.finish_burst(id, b, forced, ts, now).is_err() {
                self.stats.io_errors += 1;
            }
        }
    }

    fn finish_burst(&mut self, id: u64, b: BurstOpen, forced: bool, t_end: u32, now: u32) -> io::Result<()> {
        let (seg, fields) = {
            let o = match self.live.get_mut(&id) {
                Some(o) => o,
                None => return Ok(()),
            };
            flush_obj(&mut self.seg, id, o, FlushMode::Normal, now)?;
            let rows = read_raw(&self.seg, o.raw_tier, id, o.kinds.len(), b.t_start, t_end)?;
            let seg = Segment {
                t_start: rows.first().map(|r| r.0).unwrap_or(b.t_start),
                t_end,
                step: o.interval,
                mask: b.mask,
                score: b.peak.min(f32::MAX as f64) as f32,
                peak_t: b.peak_t,
                nfields: o.kinds.len(),
                rows,
            };
            if let Some(parent) = o.burst_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let before = fs::metadata(&o.burst_path).map(|m| m.len()).unwrap_or(0);
            burst::append(&o.burst_path, &seg)?;
            let mut size = fs::metadata(&o.burst_path)?.len();
            let due = if o.burst_file_max > 0 { size > o.burst_file_max } else { o.burst_keep > 0 && size > o.burst_check };
            if due {
                burst::compact(&o.burst_path, o.burst_file_max, o.burst_keep, self.cfg.burst_half_life, now)?;
                size = fs::metadata(&o.burst_path).map(|m| m.len()).unwrap_or(0);
                if o.burst_file_max == 0 {
                    o.burst_check = size.saturating_mul(2).max(1 << 20);
                }
            }
            sync_file_delta(&self.disk_usage, before, size);
            let fields: Vec<String> = (0..o.names.len())
                .filter(|i| b.mask & (1u64 << *i) != 0)
                .map(|i| o.names[i].clone())
                .collect();
            (seg, fields)
        };
        self.stats.bursts += 1;
        let text = format!(
            "fields={} score={:.1} peak_t={} from={} to={}{}",
            fields.join(","),
            seg.score,
            seg.peak_t,
            seg.t_start,
            seg.t_end,
            if forced { " (level shift)" } else { "" }
        );
        self.emit(id, 1, "burst", text, now);
        Ok(())
    }

    pub fn event(&mut self, id: Option<u64>, ts_ms: i64, severity: u8, source: &str, code: &str, text: &str, now: u32) {
        self.try_event(id, ts_ms, severity, source, code, text, now).ok();
    }

    pub fn try_event(
        &mut self,
        id: Option<u64>,
        ts_ms: i64,
        severity: u8,
        source: &str,
        code: &str,
        text: &str,
        now: u32,
    ) -> Result<(), PushError> {
        if !self.enforce_disk_budget(now, false) {
            self.stats.io_errors += 1;
            return Err(PushError::StoreFull);
        }
        let ev = Event {
            ts_ms,
            obj: id.unwrap_or(0),
            severity,
            source: source.to_string(),
            code: code.to_string(),
            text: text.to_string(),
        };
        if let Err(e) = self.events.append(&ev, now) {
            self.stats.io_errors += 1;
            return Err(PushError::Io(e));
        }
        self.stats.events += 1;
        Ok(())
    }

    fn set_state(&mut self, id: u64, state: ObjState, now: u32) {
        if let Some(m) = self.reg.get_mut(id) {
            m.state = state;
            m.state_since = now;
        }
        if self.reg.persist(id).is_err() {
            self.stats.io_errors += 1;
        }
    }

    fn unload(&mut self, id: u64, now: u32) -> io::Result<()> {
        if let Some(o) = self.live.get_mut(&id) {
            flush_obj(&mut self.seg, id, o, FlushMode::Final, now)?;
        }
        self.live.remove(&id);
        Ok(())
    }

    fn retire(&mut self, id: u64, now: u32, why: &str) -> Result<(), StoreError> {
        match self.reg.get(id) {
            Some(m) if m.state != ObjState::Retired => {}
            _ => return Ok(()),
        }
        if self.unload(id, now).is_err() {
            self.stats.io_errors += 1;
            self.live.remove(&id);
        }
        self.reg.retire(id, now)?;
        self.emit(id, 0, "object.retired", why.to_string(), now);
        Ok(())
    }

    pub fn gone(&mut self, id: u64, now: u32) -> Result<(), StoreError> {
        self.retire(id, now, "gone")
    }

    fn clamp_future_live(&mut self, now: u32) {
        for (id, o) in self.live.iter_mut() {
            if o.last_ts > now {
                let anchor = now.saturating_sub(o.interval);
                o.clamp_future_ts(anchor);
                if let Some(m) = self.reg.get_mut(*id) {
                    if m.last_data > anchor {
                        m.last_data = 0;
                    }
                }
            }
        }
    }

    /// 周期性维护（OT-S04 / OT-S05）：
    /// - 墙钟前跳（含冷启动 RTC 超前）且无新纪元持续样本时，冻结整个过期/失联判罚；
    /// - 墙钟回拨时，钳制滞留在未来的 `last_seen` / `LiveObj.last_ts` / `ctr` 基线，
    ///   并**仅跳过过期删除（`purge`、`seg.expire`、`events.gc`）**，失联卸载刷写、退役与自身磁盘配额检查照常执行！
    pub fn tick(&mut self, now: u32) {
        let mut skip_expiry = false;
        if now < self.prev_tick_now {
            crate::diag::emit(crate::diag::Level::Warn, format_args!(
                "wall-clock stepped backward ({} -> {}); clamping future timestamps and skipping retention expiry",
                self.prev_tick_now, now
            ));
            if now < self.opened {
                self.opened = now;
            }
            self.reg.clamp_future_last_seen(now);
            self.clamp_future_live(now);
        }
        if now < self.last_tick_now {
            skip_expiry = true;
            self.prev_tick_now = now;
        } else if self.clock_jump_samples_needed > 0 {
            if now <= self.last_tick_now.saturating_add(CLOCK_JUMP_THRESHOLD_SECS) {
                self.clock_jump_samples_needed = 0;
                self.last_tick_now = now;
                self.prev_tick_now = now;
            } else if self.max_data_ts.saturating_add(CLOCK_JUMP_THRESHOLD_SECS) >= now {
                self.clock_jump_samples_needed = 0;
                self.last_tick_now = now;
                self.prev_tick_now = now;
            } else {
                let _ = self.enforce_disk_budget(now, true);
                return;
            }
        } else if now.saturating_sub(self.last_tick_now) > CLOCK_JUMP_THRESHOLD_SECS
            && self.max_data_ts.saturating_add(CLOCK_JUMP_THRESHOLD_SECS) < now
        {
            crate::diag::emit(crate::diag::Level::Warn, format_args!(
                "uncalibrated wall-clock jump +{}s ({} -> {}) without data; holding retention expiry until {} sustained samples",
                now.saturating_sub(self.last_tick_now),
                self.last_tick_now,
                now,
                CLOCK_JUMP_SUSTAINED_SAMPLES
            ));
            self.clock_jump_samples_needed = CLOCK_JUMP_SUSTAINED_SAMPLES;
            let _ = self.enforce_disk_budget(now, true);
            return;
        } else {
            self.last_tick_now = now;
            self.prev_tick_now = now;
        }

        let mut stale = Vec::new();
        let mut retire = Vec::new();
        let mut purge = Vec::new();
        let in_grace = now < self.opened.saturating_add(self.cfg.startup_grace);
        for m in self.reg.iter() {
            match m.state {
                ObjState::Live => {
                    if !in_grace && now.saturating_sub(m.last_seen) > m.ttl {
                        stale.push(m.id);
                    }
                }
                ObjState::Stale => {
                    if now.saturating_sub(m.state_since) > self.cfg.retire_after {
                        retire.push(m.id);
                    } else if self.live.contains_key(&m.id) {
                        // Backfill and rejected duplicate rows can reload a stale object.
                        stale.push(m.id);
                    }
                }
                ObjState::Retired => {
                    if !skip_expiry
                        && self.cfg.purge_after > 0
                        && now.saturating_sub(m.state_since) > self.cfg.purge_after
                        && !self.kept.contains(&m.id)
                    {
                        purge.push((m.id, self.policies[self.policy_of(&m.key)].burst_keep == 0));
                    }
                }
            }
        }
        for id in stale {
            if self.unload(id, now).is_err() {
                self.stats.io_errors += 1;
            }
            if matches!(self.reg.get(id), Some(m) if m.state == ObjState::Live) {
                self.set_state(id, ObjState::Stale, now);
                self.emit(id, 1, "object.stale", "no data within ttl".to_string(), now);
            }
        }
        for id in retire {
            if self.retire(id, now, "stale for too long").is_err() {
                self.stats.io_errors += 1;
            }
        }
        if !skip_expiry {
            for (id, forever) in purge {
                let path = self.obj_path(id, "burst");
                if forever && fs::metadata(&path).map(|m| m.len() > 0).unwrap_or(false) {
                    self.kept.insert(id);
                    continue;
                }
                remove_file_tracked(&path, &self.disk_usage);
                if self.reg.remove(id).is_err() {
                    self.stats.io_errors += 1;
                }
            }
            self.seg.expire(now);
            if now.saturating_sub(self.last_gc) >= 3600 {
                self.last_gc = now;
                if self.events.gc(now, self.cfg.events_keep_days).is_err() {
                    self.stats.io_errors += 1;
                }
            }
        }
        let _ = self.enforce_disk_budget(now, true);
    }

    pub fn flush_all(&mut self, final_rows: bool, now: u32) -> io::Result<()> {
        let mut first_err: Option<io::Error> = None;
        if std::mem::take(&mut self.dropped_in_round) {
            first_err = Some(io::Error::other("blocks dropped in current flush cycle"));
        }
        if !self.enforce_disk_budget(now, true) {
            self.stats.flush_errors += 1;
            self.stats.io_errors += 1;
            return Err(io::Error::from_raw_os_error(28));
        }
        let every = self.cfg.partial_every;
        for (id, o) in self.live.iter_mut() {
            if !final_rows && !o.has_unwritten() {
                continue;
            }
            o.flushes = o.flushes.wrapping_add(1);
            let mode = if final_rows {
                FlushMode::Final
            } else if o.flushes % every == 0 {
                FlushMode::Snapshot
            } else {
                FlushMode::Normal
            };
            if let Err(e) = flush_obj(&mut self.seg, *id, o, mode, now) {
                self.stats.flush_errors += 1;
                self.stats.io_errors += 1;
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        if let Err(e) = self.seg.flush_writes() {
            self.stats.flush_errors += 1;
            self.stats.io_errors += 1;
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
        if let Err(e) = self.events.flush() {
            self.stats.io_errors += 1;
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
        let _ = self.enforce_disk_budget(now, false);
        self.stats.flushes += 1;
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn close(&mut self, now: u32) -> io::Result<()> {
        self.flush_all(true, now)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn query_series(
        &mut self,
        id: u64,
        fields: &[String],
        from: u32,
        to: u32,
        points: u32,
        tier: Option<usize>,
        now: u32,
    ) -> Result<Series, StoreError> {
        self.plan_series(id, fields, from, to, points, tier, now)?.run()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn plan_series(
        &mut self,
        id: u64,
        fields: &[String],
        from: u32,
        to: u32,
        points: u32,
        tier: Option<usize>,
        now: u32,
    ) -> Result<SeriesQuery, StoreError> {
        let meta = self.reg.get(id).ok_or(StoreError::NotFound)?;
        let nf = meta.schema.fields.len();
        let interval = meta.interval;
        let mut idx: Vec<usize> = Vec::new();
        if fields.is_empty() {
            idx.extend(0..nf);
        } else {
            for f in fields {
                match meta.schema.field_index(f) {
                    Some(i) => idx.push(i),
                    None => return Err(StoreError::Invalid(format!("no such field: {}", f))),
                }
            }
        }
        let cols: Vec<Col> = idx
            .iter()
            .map(|i| {
                let f = &meta.schema.fields[*i];
                Col {
                    name: f.name.clone(),
                    kind: f.kind,
                    unit: f.unit.clone(),
                    v: Vec::new(),
                    min: Vec::new(),
                    max: Vec::new(),
                    count: Vec::new(),
                    tmax: Vec::new(),
                    mask: Vec::new(),
                }
            })
            .collect();

        let pol = &self.policies[self.policy_of(&meta.key)];
        let raw_seg = pol.raw_seg;
        let aggs = pol.aggs_for(interval);
        let obj_tiers: Vec<usize> = aggs.iter().map(|a| a.0).collect();
        let mut tier_list: Vec<(u32, u64)> = vec![(interval, pol.raw_span as u64)];
        for a in &aggs {
            tier_list.push((a.1, a.2));
        }
        let tier = match tier {
            Some(t) if t < tier_list.len() => t,
            Some(_) => return Err(StoreError::Invalid("no such tier".into())),
            None => pick_tier(&tier_list, from, to, points, now),
        };
        let step = tier_list[tier].0;

        if let Some(o) = self.live.get_mut(&id) {
            if let Err(e) = flush_obj(&mut self.seg, id, o, FlushMode::Normal, now) {
                self.stats.io_errors += 1;
                return Err(StoreError::Io(e));
            }
        }
        let (plan, open) = if tier == 0 {
            (self.seg.plan_read(raw_seg, id, Some(rows::raw_size(nf)), from, to)?, None)
        } else {
            let k = tier - 1;
            let lo = from - from % step;
            let plan = self.seg.plan_read(obj_tiers[k], id, Some(rows::agg_size(nf)), lo, to)?;
            let open = self
                .live
                .get(&id)
                .and_then(|o| o.accs.get(k))
                .filter(|acc| acc.has_data() && acc.t >= lo && acc.t <= to)
                .map(|acc| acc.to_row());
            (plan, open)
        };
        Ok(SeriesQuery { tier, step, nf, idx, cols, plan, open })
    }

    pub fn query_bursts(&self, id: u64, from: u32, to: u32) -> Result<Vec<Segment>, StoreError> {
        self.plan_bursts(id, from, to)?.run()
    }

    pub fn plan_bursts(&self, id: u64, from: u32, to: u32) -> Result<BurstQuery, StoreError> {
        if self.reg.get(id).is_none() {
            return Err(StoreError::NotFound);
        }
        Ok(BurstQuery { path: self.obj_path(id, "burst"), from, to })
    }

    pub fn query_events(&mut self, from_ms: i64, to_ms: i64, obj: Option<u64>, limit: usize) -> Result<Vec<Event>, StoreError> {
        self.plan_events(from_ms, to_ms, obj, limit)?.run()
    }

    pub fn plan_events(&mut self, from_ms: i64, to_ms: i64, obj: Option<u64>, limit: usize) -> Result<EventsQuery, StoreError> {
        Ok(EventsQuery(self.events.plan_query(from_ms, to_ms, obj, limit)?))
    }
}
