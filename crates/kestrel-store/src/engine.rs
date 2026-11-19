//! Store：把注册表、分层文件、聚合、突发检测、事件日志串起来（设计 §2、§5、§6）。
//!
//! 不开线程、不取系统时间：当前时间由调用方传入，所有操作同步完成。
//! `flush_all` 只写文件，不做 `syncfs`，同步与确认由服务端安排（§3.4）。

use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use kestrel_proto::{Kind, Schema, FLAG_NO_BURST};

use crate::burst::{self, Segment};
use crate::cell::Cell;
use crate::detect::{DetectCfg, Detector};
use crate::events::{Event, EventLog};
use crate::registry::{ObjMeta, ObjState, Registry};
use crate::tsfile::{self, AggRow, Layout, TierCfg};

/// 服务端自己产生的事件的来源名。
pub const SELF_SOURCE: &str = "kestreld";

#[derive(Clone, Debug)]
pub struct StoreCfg {
    /// 原始层覆盖的时长（秒）。
    pub raw_span: u32,
    /// 聚合层，从细到粗；每层步长是上一层的整数倍。步长不大于对象推送间隔的层对该对象不建。
    pub tiers: Vec<TierCfg>,
    /// 落盘周期（秒）。Store 自己不计时，只用它算恢复窗口。
    pub flush_interval: u32,
    /// 每这么多次落盘把各层正在累积的桶也写一次。
    pub partial_every: u32,
    /// 允许时间戳超前当前时间多少秒。
    pub max_skew: u32,
    /// 失联时限的下限；对象没给时限时取 `max(3 × 间隔, min_ttl)`。
    pub min_ttl: u32,
    /// 启动后这么多秒内不判失联，给底层留出重连的时间。
    pub startup_grace: u32,
    /// 失联多久后退役。
    pub retire_after: u32,
    /// 退役多久后删除文件。0 = 不删。
    pub purge_after: u32,
    pub events_keep_days: u32,
    pub burst_enabled: bool,
    pub detect: DetectCfg,
    /// 每对象片段文件的上限（字节）。
    pub burst_file_max: u64,
    /// 片段最长保留多久（秒）。
    pub burst_keep: u32,
    /// 片段重要度的半衰期（秒）。
    pub burst_half_life: u32,
}

impl Default for StoreCfg {
    fn default() -> StoreCfg {
        StoreCfg {
            raw_span: 7200,
            tiers: vec![
                TierCfg { step: 60, slots: 1440 },
                TierCfg { step: 300, slots: 2016 },
                TierCfg { step: 3600, slots: 2160 },
                TierCfg { step: 86400, slots: 730 },
            ],
            flush_interval: 120,
            partial_every: 10,
            max_skew: 120,
            min_ttl: 30,
            startup_grace: 120,
            retire_after: 86400,
            purge_after: 30 * 86400,
            events_keep_days: 90,
            burst_enabled: true,
            detect: DetectCfg::default(),
            burst_file_max: 256 * 1024,
            burst_keep: 365 * 86400,
            burst_half_life: 30 * 86400,
        }
    }
}

impl StoreCfg {
    pub fn validate(&self) -> Result<(), String> {
        if self.raw_span < 60 {
            return Err("raw_span must be at least 60 seconds".into());
        }
        if self.flush_interval == 0 || self.partial_every == 0 {
            return Err("flush_interval and partial_every must be positive".into());
        }
        if self.tiers.len() > 15 {
            return Err("at most 15 aggregate tiers".into());
        }
        let mut prev = 0u32;
        for t in &self.tiers {
            if t.step == 0 || t.slots == 0 {
                return Err("tier step and slots must be positive".into());
            }
            if prev != 0 && (t.step <= prev || t.step % prev != 0) {
                return Err("each tier step must be a multiple of the previous one".into());
            }
            prev = t.step;
        }
        if self.recover_window() >= self.raw_span {
            return Err("raw_span must exceed flush_interval * (partial_every + 2)".into());
        }
        if self.detect.window < 2 || self.detect.quiet == 0 || self.detect.max_len == 0 {
            return Err("bad burst detector settings".into());
        }
        Ok(())
    }

    /// 恢复时回看原始层的窗口（§5.5）。
    pub fn recover_window(&self) -> u32 {
        self.flush_interval.saturating_mul(self.partial_every.saturating_add(2))
    }

    fn default_ttl(&self, interval: u32) -> u32 {
        interval.saturating_mul(3).max(self.min_ttl)
    }
}

#[derive(Debug)]
pub enum StoreError {
    Invalid(String),
    NotFound,
    Io(io::Error),
}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> StoreError {
        StoreError::Io(e)
    }
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Invalid(s) => write!(f, "invalid: {}", s),
            StoreError::NotFound => write!(f, "not found"),
            StoreError::Io(e) => write!(f, "io: {}", e),
        }
    }
}

impl std::error::Error for StoreError {}

/// 一行没被收下的原因。
#[derive(Debug)]
pub enum PushError {
    UnknownObject,
    /// 时间不比已有的最新点新（重传或乱序），正常现象。
    Duplicate,
    /// 时间超前太多，或早于原始层的保留范围。
    OutOfRange,
    /// 值的个数与存在位图对不上，或位图里有不存在的字段。
    BadRow,
    Io(io::Error),
}

impl From<io::Error> for PushError {
    fn from(e: io::Error) -> PushError {
        PushError::Io(e)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub rows_ok: u64,
    pub rows_dup: u64,
    pub rows_rejected: u64,
    pub events: u64,
    pub bursts: u64,
    pub flushes: u64,
    pub flush_errors: u64,
    pub loads: u64,
    pub io_errors: u64,
}

/// 查询结果里的一列。各数组与 `Series::t` 等长。
#[derive(Clone, Debug)]
pub struct Col {
    pub name: String,
    pub kind: Kind,
    pub unit: String,
    /// 原始层：值。聚合层：数值字段是平均，状态字段是桶内最后状态。
    pub v: Vec<f64>,
    /// 以下只在聚合层有内容。
    pub min: Vec<f64>,
    pub max: Vec<f64>,
    /// 数值字段：点数。状态字段：变化次数。
    pub count: Vec<u32>,
    /// 最大值出现的时刻（绝对时间，秒）。状态字段为 0。
    pub tmax: Vec<u32>,
    /// 状态字段：桶内出现过的状态位图。数值字段为 0。
    pub mask: Vec<u64>,
}

#[derive(Clone, Debug)]
pub struct Series {
    pub tier: usize,
    pub step: u32,
    pub raw: bool,
    pub t: Vec<u32>,
    pub cols: Vec<Col>,
}

/// 聚合层里正在累积的桶。
#[derive(Clone, Debug)]
struct Acc {
    t: u32,
    t_last: u32,
    cells: Vec<Cell>,
    /// 有内容还没写到盘上。
    dirty: bool,
}

impl Acc {
    fn empty(t: u32, nfields: usize) -> Acc {
        Acc { t, t_last: 0, cells: vec![Cell::default(); nfields], dirty: false }
    }

    fn from_row(r: AggRow) -> Acc {
        Acc { t: r.t, t_last: r.t_last, cells: r.cells, dirty: false }
    }

    fn to_row(&self) -> AggRow {
        AggRow { t: self.t, t_last: self.t_last, cells: self.cells.clone() }
    }

    /// 并入一个原始行。`changed`：位 i 置位表示状态字段 i 相对上一点变了。
    fn add_row(&mut self, ts: u32, vals: &[f64], kinds: &[Kind], changed: u64) {
        let off = ts.saturating_sub(self.t);
        for i in 0..self.cells.len().min(vals.len()) {
            let v = vals[i];
            if v.is_nan() {
                continue;
            }
            match kinds[i] {
                Kind::State => self.cells[i].add_state(v as u32, changed & (1u64 << i) != 0),
                _ => self.cells[i].add_num(v, off),
            }
        }
        self.t_last = ts;
        self.dirty = true;
    }
}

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
    ts_path: PathBuf,
    burst_path: PathBuf,
    layout: Layout,
    interval: u32,
    kinds: Vec<Kind>,
    names: Vec<String>,
    floors: Vec<f64>,
    noburst: Vec<bool>,
    /// 已接受的最新点的时间；只收比它新的。
    last_ts: u32,
    /// 待写的原始行。
    pending: Vec<(u32, Vec<f64>)>,
    /// `accs[k]` 对应布局里的第 `k + 1` 层。
    accs: Vec<Acc>,
    /// 已关闭、待写的桶：`(层号, 行)`。
    closed: Vec<(usize, AggRow)>,
    det: Vec<Detector>,
    /// 各累计量字段上一次的 `(累计值, 时间)`。
    ctr: Vec<Option<(u64, u32)>>,
    prev_state: Vec<Option<u32>>,
    burst: Option<BurstOpen>,
    /// 最新一行的值。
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
        !self.pending.is_empty() || !self.closed.is_empty() || self.accs.iter().any(|a| a.dirty)
    }
}

/// 更新各状态字段的「上一个状态」，返回哪些字段变了的位图。
/// `transitions` 不为空时把 `(字段序号, 旧, 新)` 记进去。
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

/// 把对象的待写数据写进文件（§5.3）。`partial`：连正在累积的桶也写。
/// 顺序固定为先原始行后聚合行，恢复依赖这一点（§5.5）。
fn flush_obj(o: &mut LiveObj, partial: bool) -> io::Result<()> {
    if o.pending.is_empty() && o.closed.is_empty() && !(partial && o.accs.iter().any(|a| a.dirty)) {
        return Ok(());
    }
    let file = fs::OpenOptions::new().read(true).write(true).open(&o.ts_path)?;
    for (ts, vals) in &o.pending {
        tsfile::write_raw(&file, &o.layout, *ts, vals)?;
    }
    for (tier, row) in &o.closed {
        tsfile::write_agg(&file, &o.layout, *tier, row)?;
    }
    if partial {
        for k in 0..o.accs.len() {
            if o.accs[k].t != 0 && o.accs[k].dirty {
                let row = o.accs[k].to_row();
                tsfile::write_agg(&file, &o.layout, k + 1, &row)?;
                o.accs[k].dirty = false;
            }
        }
    }
    o.pending.clear();
    o.closed.clear();
    Ok(())
}

/// 崩溃恢复（§5.5）：找到最新的原始行，用窗口内的原始行把各聚合层补齐。
fn recover(file: &File, o: &mut LiveObj, cfg: &StoreCfg, now: u32) -> io::Result<()> {
    let nf = o.layout.nfields;
    let last = tsfile::find_last_raw(file, &o.layout, now.saturating_add(cfg.max_skew))?;
    let l = match last {
        Some(l) => l,
        None => {
            // 原始层里已经没有有效数据（停了超过 raw_span）。各层当前桶如果在盘上就接着用。
            for k in 0..o.accs.len() {
                let tstep = o.layout.tiers[k + 1].step;
                let b = now - now % tstep;
                if let Some(r) = tsfile::read_agg(file, &o.layout, k + 1, b, b)?.pop() {
                    if r.t_last > o.last_ts {
                        o.last_ts = r.t_last;
                    }
                    o.accs[k] = Acc::from_row(r);
                }
            }
            return Ok(());
        }
    };
    o.last_ts = l;
    let from = l.saturating_sub(cfg.recover_window());
    let raws = tsfile::read_raw(file, &o.layout, from, l)?;
    for k in 0..o.accs.len() {
        let tier = k + 1;
        let tstep = o.layout.tiers[tier].step;
        let b_last = l - l % tstep;
        let mut b = from - from % tstep;
        let mut prev: Vec<Option<u32>> = vec![None; nf];
        loop {
            let mut acc = match tsfile::read_agg(file, &o.layout, tier, b, b)?.pop() {
                Some(r) => Acc::from_row(r),
                None => Acc::empty(b, nf),
            };
            let end = b as u64 + tstep as u64;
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
            if acc.dirty && b != 0 {
                tsfile::write_agg(file, &o.layout, tier, &acc.to_row())?;
            }
            b += tstep;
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

/// 选层（§5.4）：覆盖得到 `from` 的层里，步长不大于 `(to - from) / points` 的最粗一层
/// （返回的点数不少于期望值）；没有这样的层就用覆盖得到的最细一层；都覆盖不到用最粗一层。
pub fn pick_tier(layout: &Layout, from: u32, to: u32, points: u32, now: u32) -> usize {
    let want = to.saturating_sub(from) / points.max(1);
    let mut finest_cover: Option<usize> = None;
    let mut pick: Option<usize> = None;
    for (i, t) in layout.tiers.iter().enumerate() {
        let oldest = (now as u64).saturating_sub(t.span());
        if oldest <= from as u64 {
            if finest_cover.is_none() {
                finest_cover = Some(i);
            }
            if t.step <= want {
                pick = Some(i);
            }
        }
    }
    pick.or(finest_cover).unwrap_or(layout.tiers.len() - 1)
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

pub struct Store {
    cfg: StoreCfg,
    dir: PathBuf,
    reg: Registry,
    live: HashMap<u64, LiveObj>,
    events: EventLog,
    stats: Stats,
    last_gc: u32,
    opened: u32,
}

impl Store {
    pub fn open(dir: &Path, cfg: StoreCfg, now: u32) -> Result<Store, StoreError> {
        cfg.validate().map_err(StoreError::Invalid)?;
        fs::create_dir_all(dir.join("obj"))?;
        let reg = Registry::open(&dir.join("registry.log"), now)?;
        let events = EventLog::open(&dir.join("events"))?;
        Ok(Store {
            cfg,
            dir: dir.to_path_buf(),
            reg,
            live: HashMap::new(),
            events,
            stats: Stats::default(),
            last_gc: 0,
            opened: now,
        })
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

    /// 已加载（占内存）的对象数。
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

    /// 对象最新一行：`(时间, 各字段的值)`。只对已加载的对象有。
    pub fn latest(&self, id: u64) -> Option<(u32, &[f64])> {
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

    /// 注册对象（§2.1）。同键、同指标集、同间隔视为同一个对象，只更新属性；
    /// 指标集或间隔变了则旧对象退役、新建一个。返回对象 id。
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
            let same = match self.reg.get(id) {
                Some(m) => m.schema.fingerprint() == schema.fingerprint() && m.interval == interval,
                None => false,
            };
            if same {
                let mut came_back = false;
                let mut changed = false;
                if let Some(m) = self.reg.get_mut(id) {
                    came_back = m.state != ObjState::Live;
                    changed = came_back
                        || m.attrs.as_slice() != attrs
                        || m.schema != *schema
                        || m.ttl != ttl
                        || m.source != source
                        || m.host != host;
                    m.last_seen = now;
                    if changed {
                        m.attrs = attrs.to_vec();
                        m.schema = schema.clone();
                        m.ttl = ttl;
                        m.source = source.to_string();
                        m.host = host.to_string();
                    }
                    if came_back {
                        m.state = ObjState::Live;
                        m.state_since = now;
                    }
                }
                if changed {
                    self.reg.persist(id)?;
                }
                if came_back {
                    self.emit(id, 0, "object.live", format!("{} is back", key), now);
                }
                if let Some(o) = self.live.get_mut(&id) {
                    o.apply_schema(schema);
                } else {
                    self.ensure_loaded(id, now)?;
                }
                return Ok(id);
            }
            self.retire(id, now, "schema or interval changed")?;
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

    /// 把对象加载进内存：文件不存在就新建，存在就做恢复（§5.5）。
    fn ensure_loaded(&mut self, id: u64, now: u32) -> Result<(), StoreError> {
        if self.live.contains_key(&id) {
            return Ok(());
        }
        let ts_path = self.obj_path(id, "ts");
        let burst_path = self.obj_path(id, "burst");
        let meta = self.reg.get(id).ok_or(StoreError::NotFound)?;
        let nf = meta.schema.fields.len();
        let fp = meta.schema.fingerprint();
        let interval = meta.interval;

        let (file, layout) = if ts_path.exists() {
            let (file, layout, file_fp) = tsfile::open(&ts_path, true)?;
            if file_fp != fp || layout.nfields != nf || layout.raw().step != interval {
                return Err(StoreError::Invalid(format!("{} does not match the registered schema", ts_path.display())));
            }
            (file, layout)
        } else {
            if let Some(parent) = ts_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let raw_slots = ((self.cfg.raw_span as u64 + interval as u64 - 1) / interval as u64).max(16) as u32;
            let aggs: Vec<TierCfg> = self.cfg.tiers.iter().copied().filter(|t| t.step > interval).collect();
            let layout = Layout::new(nf, TierCfg { step: interval, slots: raw_slots }, &aggs);
            let file = tsfile::create(&ts_path, &layout, fp)?;
            (file, layout)
        };

        let ntiers = layout.tiers.len();
        let mut o = LiveObj {
            ts_path,
            burst_path,
            layout,
            interval,
            kinds: Vec::new(),
            names: Vec::new(),
            floors: Vec::new(),
            noburst: Vec::new(),
            last_ts: 0,
            pending: Vec::new(),
            accs: (1..ntiers).map(|_| Acc::empty(0, nf)).collect(),
            closed: Vec::new(),
            det: vec![Detector::default(); nf],
            ctr: vec![None; nf],
            prev_state: vec![None; nf],
            burst: None,
            latest: Vec::new(),
            flushes: 0,
        };
        o.apply_schema(&meta.schema);
        recover(&file, &mut o, &self.cfg, now)?;
        let last_ts = o.last_ts;
        self.live.insert(id, o);
        if let Some(m) = self.reg.get_mut(id) {
            m.last_data = last_ts;
        }
        self.stats.loads += 1;
        Ok(())
    }

    /// 收一行（§5.3）。`values` 是存在位图里各置位字段的线上值（§3.2）。
    pub fn push(&mut self, id: u64, ts_ms: i64, mask: u64, values: &[u64], now: u32) -> Result<(), PushError> {
        let r = self.push_inner(id, ts_ms, mask, values, now);
        match &r {
            Ok(()) => self.stats.rows_ok += 1,
            Err(PushError::Duplicate) => self.stats.rows_dup += 1,
            Err(PushError::Io(_)) => self.stats.io_errors += 1,
            Err(_) => self.stats.rows_rejected += 1,
        }
        r
    }

    fn push_inner(&mut self, id: u64, ts_ms: i64, mask: u64, values: &[u64], now: u32) -> Result<(), PushError> {
        if !self.live.contains_key(&id) {
            match self.reg.get(id) {
                Some(m) if m.state != ObjState::Retired => {}
                _ => return Err(PushError::UnknownObject),
            }
            match self.ensure_loaded(id, now) {
                Ok(()) => {}
                Err(StoreError::Io(e)) => return Err(PushError::Io(e)),
                Err(_) => return Err(PushError::UnknownObject),
            }
        }
        let mut transitions: Vec<(usize, u32, u32)> = Vec::new();
        let mut finished: Option<(BurstOpen, bool)> = None;
        let ts;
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
            // 四舍五入到间隔的整数倍（§3.3）。
            let step_ms = step as u64 * 1000;
            let ts64 = (ts_ms as u64 + step_ms / 2) / step_ms * step as u64;
            if ts64 == 0 || ts64 > u32::MAX as u64 {
                return Err(PushError::OutOfRange);
            }
            ts = ts64 as u32;
            if ts <= o.last_ts {
                return Err(PushError::Duplicate);
            }
            if ts > now.saturating_add(cfg.max_skew) || ts64 + o.layout.raw().span() <= now as u64 {
                return Err(PushError::OutOfRange);
            }

            // 线上值 → 存储值。
            let mut row = vec![f64::NAN; nf];
            let mut vi = 0usize;
            for i in 0..nf {
                if mask & (1u64 << i) == 0 {
                    continue;
                }
                let raw = values[vi];
                vi += 1;
                match o.kinds[i] {
                    Kind::Gauge => {
                        let v = f64::from_bits(raw);
                        if v.is_finite() {
                            row[i] = v;
                        }
                    }
                    Kind::Counter => {
                        if let Some((pv, pt)) = o.ctr[i] {
                            if ts > pt {
                                // 新值小于旧值：按从 0 重新开始算（§2.2）。
                                let delta = if raw >= pv { raw - pv } else { raw };
                                row[i] = delta as f64 / (ts - pt) as f64;
                            }
                        }
                        o.ctr[i] = Some((raw, ts));
                    }
                    Kind::State => {
                        row[i] = raw.min(u32::MAX as u64) as f64;
                    }
                }
            }

            let changed = track_states(&mut o.prev_state, &row, &o.kinds, Some(&mut transitions));

            // 精简：并进每个聚合层正在累积的桶，跨桶时关闭旧桶。
            for k in 0..o.accs.len() {
                let tstep = o.layout.tiers[k + 1].step;
                let b = ts - ts % tstep;
                if o.accs[k].t != b {
                    if o.accs[k].t != 0 && o.accs[k].dirty {
                        let closed_row = o.accs[k].to_row();
                        o.closed.push((k + 1, closed_row));
                    }
                    o.accs[k] = Acc::empty(b, nf);
                }
                o.accs[k].add_row(ts, &row, &o.kinds, changed);
            }

            // 突发检测（§6.2）。
            if cfg.burst_enabled {
                let in_burst = o.burst.is_some();
                let thr = if in_burst { cfg.detect.k / 2.0 } else { cfg.detect.k };
                let mut hot = 0u64;
                let mut top = 0.0f64;
                for i in 0..nf {
                    if o.noburst[i] || o.kinds[i] == Kind::State || row[i].is_nan() {
                        continue;
                    }
                    let s = o.det[i].score(row[i], o.floors[i], &cfg.detect);
                    if s >= thr {
                        hot |= 1u64 << i;
                        if s > top {
                            top = s;
                        }
                    }
                    o.det[i].update(row[i], &cfg.detect, in_burst || s >= thr);
                }
                let mut done = false;
                let mut forced = false;
                if o.burst.is_none() {
                    if hot != 0 {
                        o.burst = Some(BurstOpen {
                            t_start: ts.saturating_sub(cfg.detect.pre.saturating_mul(step)),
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
                    if b.quiet >= cfg.detect.quiet {
                        done = true;
                    } else if b.len >= cfg.detect.max_len {
                        done = true;
                        forced = true;
                    }
                }
                if done {
                    if let Some(b) = o.burst.take() {
                        if forced {
                            // 持续太久：认定是水平变化，把基线挪到当前值。
                            for i in 0..nf {
                                if b.mask & (1u64 << i) != 0 && !row[i].is_nan() {
                                    o.det[i].reset_to(row[i]);
                                }
                            }
                        }
                        finished = Some((b, forced));
                    }
                }
            }

            o.latest = row.clone();
            o.pending.push((ts, row));
            o.last_ts = ts;
            // 落盘一直失败时不让待写队列无限长：只留原始层放得下的量。
            let cap = o.layout.raw().slots as usize;
            if o.pending.len() > cap {
                let cut = o.pending.len() - cap;
                o.pending.drain(..cut);
            }
        }

        if let Some(m) = self.reg.get_mut(id) {
            m.last_seen = now;
            m.last_data = ts;
        }
        let was_stale = matches!(self.reg.get(id), Some(m) if m.state == ObjState::Stale);
        if was_stale {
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
            // 片段没存成不影响这一行已经收下。
            if self.finish_burst(id, b, forced, ts, now).is_err() {
                self.stats.io_errors += 1;
            }
        }
        Ok(())
    }

    /// 突发结束：把这一段原始整行从原始层抄成片段，并记一条事件（§6.2）。
    fn finish_burst(&mut self, id: u64, b: BurstOpen, forced: bool, t_end: u32, now: u32) -> io::Result<()> {
        let (seg, fields) = {
            let o = match self.live.get_mut(&id) {
                Some(o) => o,
                None => return Ok(()),
            };
            flush_obj(o, false)?;
            let (file, _, _) = tsfile::open(&o.ts_path, false)?;
            let rows = tsfile::read_raw(&file, &o.layout, b.t_start, t_end)?;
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
            burst::append(&o.burst_path, &seg)?;
            if fs::metadata(&o.burst_path)?.len() > self.cfg.burst_file_max {
                burst::compact(
                    &o.burst_path,
                    self.cfg.burst_file_max,
                    self.cfg.burst_keep,
                    self.cfg.burst_half_life,
                    now,
                )?;
            }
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

    /// 记一条底层推来的事件。`id` 为 `None` 表示不属于任何对象。
    pub fn event(&mut self, id: Option<u64>, ts_ms: i64, severity: u8, source: &str, code: &str, text: &str, now: u32) {
        let ev = Event {
            ts_ms,
            obj: id.unwrap_or(0),
            severity,
            source: source.to_string(),
            code: code.to_string(),
            text: text.to_string(),
        };
        if self.events.append(&ev, now).is_err() {
            self.stats.io_errors += 1;
        }
        self.stats.events += 1;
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

    /// 写完并从内存里卸掉。
    fn unload(&mut self, id: u64) -> io::Result<()> {
        if let Some(mut o) = self.live.remove(&id) {
            flush_obj(&mut o, true)?;
        }
        Ok(())
    }

    fn retire(&mut self, id: u64, now: u32, why: &str) -> Result<(), StoreError> {
        match self.reg.get(id) {
            Some(m) if m.state != ObjState::Retired => {}
            _ => return Ok(()),
        }
        if self.unload(id).is_err() {
            self.stats.io_errors += 1;
        }
        self.reg.retire(id, now)?;
        self.emit(id, 0, "object.retired", why.to_string(), now);
        Ok(())
    }

    /// 显式注销（GONE 帧）：立即退役。
    pub fn gone(&mut self, id: u64, now: u32) -> Result<(), StoreError> {
        self.retire(id, now, "gone")
    }

    /// 周期性维护（建议每几秒一次）：判失联、退役、删除过期对象、清理过期事件文件。
    pub fn tick(&mut self, now: u32) {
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
                    }
                }
                ObjState::Retired => {
                    if self.cfg.purge_after > 0 && now.saturating_sub(m.state_since) > self.cfg.purge_after {
                        purge.push(m.id);
                    }
                }
            }
        }
        for id in stale {
            if self.unload(id).is_err() {
                self.stats.io_errors += 1;
            }
            self.set_state(id, ObjState::Stale, now);
            self.emit(id, 1, "object.stale", "no data within ttl".to_string(), now);
        }
        for id in retire {
            if self.retire(id, now, "stale for too long").is_err() {
                self.stats.io_errors += 1;
            }
        }
        for id in purge {
            let _ = fs::remove_file(self.obj_path(id, "ts"));
            let _ = fs::remove_file(self.obj_path(id, "burst"));
            if self.reg.remove(id).is_err() {
                self.stats.io_errors += 1;
            }
        }
        if now.saturating_sub(self.last_gc) >= 3600 {
            self.last_gc = now;
            if self.events.gc(now, self.cfg.events_keep_days).is_err() {
                self.stats.io_errors += 1;
            }
        }
    }

    /// 把所有已加载对象的待写数据写进文件，并刷事件日志。不做 `syncfs`。
    /// 有任何一个对象写失败就返回错误（它的数据留在内存里，下次再写）。
    pub fn flush_all(&mut self, force_partial: bool) -> io::Result<()> {
        let every = self.cfg.partial_every;
        let mut first_err: Option<io::Error> = None;
        for o in self.live.values_mut() {
            if !o.has_unwritten() {
                continue;
            }
            o.flushes = o.flushes.wrapping_add(1);
            let partial = force_partial || o.flushes % every == 0;
            if let Err(e) = flush_obj(o, partial) {
                self.stats.flush_errors += 1;
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        if let Err(e) = self.events.flush() {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
        self.stats.flushes += 1;
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// 关停前调用：连正在累积的桶一起写完。
    pub fn close(&mut self) -> io::Result<()> {
        self.flush_all(true)
    }

    /// 读一个对象的若干字段在 `[from, to]` 的数据（§5.4）。`fields` 为空表示全部。
    /// `tier` 为 `None` 时按 `points`（期望点数）自动选层。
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
        let meta = self.reg.get(id).ok_or(StoreError::NotFound)?;
        let mut idx: Vec<usize> = Vec::new();
        if fields.is_empty() {
            idx.extend(0..meta.schema.fields.len());
        } else {
            for f in fields {
                match meta.schema.field_index(f) {
                    Some(i) => idx.push(i),
                    None => return Err(StoreError::Invalid(format!("no such field: {}", f))),
                }
            }
        }
        let mut cols: Vec<Col> = idx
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

        // 在线对象先把内存里的写进文件，读路径就只有读文件一种。
        if let Some(o) = self.live.get_mut(&id) {
            flush_obj(o, true)?;
        }
        let path = self.obj_path(id, "ts");
        let (file, layout, _) = match tsfile::open(&path, false) {
            Ok(x) => x,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(StoreError::NotFound),
            Err(e) => return Err(StoreError::Io(e)),
        };
        let tier = match tier {
            Some(t) if t < layout.tiers.len() => t,
            Some(_) => return Err(StoreError::Invalid("no such tier".into())),
            None => pick_tier(&layout, from, to, points, now),
        };
        let step = layout.tiers[tier].step;
        let mut t = Vec::new();
        if tier == 0 {
            for (ts, vals) in tsfile::read_raw(&file, &layout, from, to)? {
                t.push(ts);
                for (c, i) in cols.iter_mut().zip(idx.iter()) {
                    c.v.push(vals[*i]);
                }
            }
        } else {
            for row in tsfile::read_agg(&file, &layout, tier, from, to)? {
                t.push(row.t);
                for (c, i) in cols.iter_mut().zip(idx.iter()) {
                    let cell = &row.cells[*i];
                    if c.kind == Kind::State {
                        c.v.push(if cell.is_empty() { f64::NAN } else { cell.last_state() as f64 });
                        c.min.push(f64::NAN);
                        c.max.push(f64::NAN);
                        c.count.push(cell.changes());
                        c.tmax.push(0);
                        c.mask.push(cell.mask());
                    } else if cell.is_empty() {
                        c.v.push(f64::NAN);
                        c.min.push(f64::NAN);
                        c.max.push(f64::NAN);
                        c.count.push(0);
                        c.tmax.push(0);
                        c.mask.push(0);
                    } else {
                        c.v.push(cell.avg());
                        c.min.push(cell.min());
                        c.max.push(cell.max());
                        c.count.push(cell.count);
                        c.tmax.push(row.t.saturating_add(cell.tmax()));
                        c.mask.push(0);
                    }
                }
            }
        }
        Ok(Series { tier, step, raw: tier == 0, t, cols })
    }

    /// 与 `[from, to]` 有交叠的突发片段，按开始时间升序。还没结束的突发不在其中。
    pub fn query_bursts(&self, id: u64, from: u32, to: u32) -> Result<Vec<Segment>, StoreError> {
        if self.reg.get(id).is_none() {
            return Err(StoreError::NotFound);
        }
        let mut segs = burst::read_all(&self.obj_path(id, "burst"))?;
        segs.retain(|s| s.t_end >= from && s.t_start <= to);
        segs.sort_by_key(|s| s.t_start);
        Ok(segs)
    }

    pub fn query_events(&mut self, from_ms: i64, to_ms: i64, obj: Option<u64>, limit: usize) -> Result<Vec<Event>, StoreError> {
        Ok(self.events.query(from_ms, to_ms, obj, limit)?)
    }
}
