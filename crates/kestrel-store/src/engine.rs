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
use crate::cell::Cell;
use crate::detect::{DetectCfg, Detector};
use crate::events::{Event, EventLog, EventQuery, DEFAULT_EVENTS_MAX_DAY_BYTES};
use crate::registry::{class_of, ObjMeta, ObjState, Registry};
use crate::rows::{self, AggRow, TierCfg};
use crate::seg::{ReadPlan, SealDone, SealJob, SegStats, SegStore, TierSpec};

/// 服务端自己产生的事件的来源名。
pub const SELF_SOURCE: &str = "kestreld";
pub const DEFAULT_MAX_OBJECTS: usize = 50_000;
pub const DEFAULT_MAX_DISK_BYTES: u64 = 8 << 30;
pub const DEFAULT_MIN_FREE_BYTES: u64 = 1 << 30;
const CLOCK_JUMP_THRESHOLD_SECS: u32 = 3600;
const CLOCK_JUMP_SUSTAINED_SAMPLES: u32 = 3;

#[derive(Clone, Debug)]
pub struct StoreCfg {
    /// 原始层保留的时长（秒）。
    pub raw_span: u32,
    /// 聚合层一个窗口（一个段文件）装多少个桶（§5.1）。
    pub seg_rows: u32,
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
    /// 单日事件日志文件最大字节数（默认 64 MiB，0 = 不限；OT-S01 / OT-S13）。
    pub events_max_day_bytes: u64,
    /// 注册表最大对象数上限（默认 50,000，0 = 不限；OT-S01）。
    pub max_objects: usize,
    /// 数据目录最大磁盘占用预算（默认 8 GiB，0 = 不限；OT-S01）。
    pub max_disk_bytes: u64,
    /// 数据所在文件系统至少保留的可用字节数（默认 1 GiB，0 = 不校验；OT-S01）。
    pub min_free_bytes: u64,
    pub burst_enabled: bool,
    pub detect: DetectCfg,
    /// 每对象片段文件的上限（字节）。0 = 不设上限。
    pub burst_file_max: u64,
    /// 片段最长保留多久（秒）。0 = 永久：不按年龄丢，而且有片段的对象退役后不删（§6.2）。
    pub burst_keep: u32,
    /// 片段重要度的半衰期（秒）。
    pub burst_half_life: u32,
    /// 按类别覆盖保留设置（§5.6）。没写的项沿用上面全局的。
    pub classes: Vec<ClassCfg>,
}

/// 一个类别（对象键里 `/` 之前的部分）的保留设置覆盖。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ClassCfg {
    pub class: String,
    pub raw_span: Option<u32>,
    pub tiers: Option<Vec<TierCfg>>,
    pub burst_file_max: Option<u64>,
    pub burst_keep: Option<u32>,
}

impl ClassCfg {
    /// 改了原始层保留期或分层的类别有自己的一套段存储目录。
    fn own_series(&self) -> bool {
        self.raw_span.is_some() || self.tiers.is_some()
    }
}

/// 一类对象实际用的保留设置：全局的，或某个类别覆盖之后的。
#[derive(Clone, Debug)]
struct Policy {
    raw_span: u32,
    tiers: Vec<TierCfg>,
    /// 原始层在段存储里的层号。
    raw_seg: usize,
    /// 第 i 个聚合层在段存储里是第 `agg_seg + i` 层。
    agg_seg: usize,
    burst_file_max: u64,
    burst_keep: u32,
}

impl Policy {
    /// 这个间隔的对象用的聚合层 `(段存储里的层号, 步长, 保留时长)`，从细到粗：步长大于间隔的那些。
    fn aggs_for(&self, interval: u32) -> Vec<(usize, u32, u64)> {
        self.tiers
            .iter()
            .enumerate()
            .filter(|(_, t)| t.step > interval)
            .map(|(i, t)| (self.agg_seg + i, t.step, t.span()))
            .collect()
    }
}

fn check_series(raw_span: u32, tiers: &[TierCfg], recover_window: u32) -> Result<(), String> {
    if raw_span < 60 {
        return Err("raw_span must be at least 60 seconds".into());
    }
    if tiers.len() > 15 {
        return Err("at most 15 aggregate tiers".into());
    }
    let mut prev = 0u32;
    for t in tiers {
        if t.step == 0 || t.slots == 0 {
            return Err("tier step and slots must be positive".into());
        }
        if prev != 0 && (t.step <= prev || t.step % prev != 0) {
            return Err("each tier step must be a multiple of the previous one".into());
        }
        prev = t.step;
    }
    if recover_window >= raw_span {
        return Err("raw_span must exceed flush_interval * (partial_every + 2)".into());
    }
    Ok(())
}

/// 往 `specs` 里加一套「原始层 + 各聚合层」，返回 `(原始层层号, 第一个聚合层层号)`。
fn add_series(specs: &mut Vec<TierSpec>, prefix: &str, raw_span: u32, tiers: &[TierCfg], seg_rows: u32) -> (usize, usize) {
    let raw_seg = specs.len();
    specs.push(TierSpec {
        name: format!("{}raw", prefix),
        window: (raw_span / 8).max(60),
        span: raw_span as u64,
        seal: true,
    });
    for t in tiers {
        specs.push(TierSpec {
            name: format!("{}a{}", prefix, t.step),
            window: t.step.saturating_mul(seg_rows),
            span: t.span(),
            seal: true,
        });
    }
    (raw_seg, raw_seg + 1)
}

impl Default for StoreCfg {
    fn default() -> StoreCfg {
        StoreCfg {
            raw_span: 7200,
            seg_rows: 32,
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
            events_max_day_bytes: DEFAULT_EVENTS_MAX_DAY_BYTES,
            max_objects: DEFAULT_MAX_OBJECTS,
            max_disk_bytes: DEFAULT_MAX_DISK_BYTES,
            min_free_bytes: DEFAULT_MIN_FREE_BYTES,
            burst_enabled: true,
            detect: DetectCfg::default(),
            burst_file_max: 256 * 1024,
            burst_keep: 365 * 86400,
            burst_half_life: 30 * 86400,
            classes: Vec::new(),
        }
    }
}

impl StoreCfg {
    pub fn validate(&self) -> Result<(), String> {
        if self.seg_rows == 0 {
            return Err("seg_rows must be positive".into());
        }
        if self.flush_interval == 0 || self.partial_every == 0 {
            return Err("flush_interval and partial_every must be positive".into());
        }
        check_series(self.raw_span, &self.tiers, self.recover_window())?;
        if self.detect.window < 2 || self.detect.quiet == 0 || self.detect.max_len == 0 {
            return Err("bad burst detector settings".into());
        }
        for (i, c) in self.classes.iter().enumerate() {
            let ok_name = !c.class.is_empty()
                && c.class.len() <= 64
                && c.class != "."
                && c.class != ".."
                && c.class.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.');
            if !ok_name {
                return Err(format!("class '{}': name must be 1..=64 of letters, digits, '_', '-', '.'", c.class));
            }
            if self.classes[..i].iter().any(|o| o.class == c.class) {
                return Err(format!("class '{}' configured twice", c.class));
            }
            check_series(
                c.raw_span.unwrap_or(self.raw_span),
                c.tiers.as_deref().unwrap_or(&self.tiers),
                self.recover_window(),
            )
            .map_err(|e| format!("class '{}': {}", c.class, e))?;
        }
        Ok(())
    }

    /// 恢复时回看原始层的窗口（§5.5）。
    pub fn recover_window(&self) -> u32 {
        self.flush_interval.saturating_mul(self.partial_every.saturating_add(2))
    }

    /// 原始层一个窗口的长度（秒）。
    pub fn raw_window(&self) -> u32 {
        (self.raw_span / 8).max(60)
    }

    /// 这个间隔的对象用哪些聚合层（`tiers` 的下标）：步长大于间隔的那些。
    pub fn tiers_for(&self, interval: u32) -> Vec<usize> {
        (0..self.tiers.len()).filter(|i| self.tiers[*i].step > interval).collect()
    }

    /// 段存储各层的规格，以及各类对象用哪几层。全局设置的那一套在最前面（目录 `raw`、`a<步长>`），
    /// 然后是每个改了原始层保留期或分层的类别自己的一套（目录 `class/<类别>/…`），最后是所有对象共用的快照层。
    /// 返回 `(规格, 策略, 类别 → 策略下标)`，策略 0 是全局的。
    fn layout(&self) -> (Vec<TierSpec>, Vec<Policy>, HashMap<String, usize>) {
        let mut specs = Vec::new();
        let (raw_seg, agg_seg) = add_series(&mut specs, "", self.raw_span, &self.tiers, self.seg_rows);
        let mut policies = vec![Policy {
            raw_span: self.raw_span,
            tiers: self.tiers.clone(),
            raw_seg,
            agg_seg,
            burst_file_max: self.burst_file_max,
            burst_keep: self.burst_keep,
        }];
        let mut by_class = HashMap::new();
        for c in &self.classes {
            let raw_span = c.raw_span.unwrap_or(self.raw_span);
            let tiers = c.tiers.clone().unwrap_or_else(|| self.tiers.clone());
            let (raw_seg, agg_seg) = if c.own_series() {
                add_series(&mut specs, &format!("class/{}/", c.class), raw_span, &tiers, self.seg_rows)
            } else {
                (raw_seg, agg_seg)
            };
            by_class.insert(c.class.clone(), policies.len());
            policies.push(Policy {
                raw_span,
                tiers,
                raw_seg,
                agg_seg,
                burst_file_max: c.burst_file_max.unwrap_or(self.burst_file_max),
                burst_keep: c.burst_keep.unwrap_or(self.burst_keep),
            });
        }
        let w = self.recover_window();
        specs.push(TierSpec { name: "open".into(), window: w, span: 2 * w as u64, seal: false });
        (specs, policies, by_class)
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

/// 一次序列查询里读文件的那一半：[`Store::plan_series`] 生成，[`SeriesQuery::run`] 可以在任何线程执行。
pub struct SeriesQuery {
    tier: usize,
    step: u32,
    nf: usize,
    /// 要的字段在指标集里的下标，与 `cols` 一一对应。
    idx: Vec<usize>,
    cols: Vec<Col>,
    plan: ReadPlan,
    /// 聚合层正在累积的那个桶（定计划时从内存里取的），盖在读到的行上。
    open: Option<AggRow>,
}

impl SeriesQuery {
    pub fn run(self) -> Result<Series, StoreError> {
        let SeriesQuery { tier, step, nf, idx, mut cols, plan, open } = self;
        let (_, bytes) = plan.run()?;
        let mut t = Vec::new();
        if tier == 0 {
            for r in bytes.chunks_exact(rows::raw_size(nf)) {
                let (ts, vals) = rows::decode_raw(r, nf);
                t.push(ts);
                for (c, i) in cols.iter_mut().zip(idx.iter()) {
                    c.v.push(vals[*i]);
                }
            }
        } else {
            let mut rows_out: Vec<AggRow> =
                bytes.chunks_exact(rows::agg_size(nf)).map(|r| rows::decode_agg(r, nf)).collect();
            if let Some(row) = open {
                match rows_out.binary_search_by_key(&row.t, |r| r.t) {
                    Ok(p) => rows_out[p] = row,
                    Err(p) => rows_out.insert(p, row),
                }
            }
            for row in rows_out {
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
}

/// 一次突发片段查询里读文件的那一半。片段文件的重写是「写临时文件再改名」，追加是一次写，
/// 所以和主线程并发时读到的要么是完整的旧文件，要么尾巴上少一个还没写完的片段。
pub struct BurstQuery {
    path: PathBuf,
    from: u32,
    to: u32,
}

impl BurstQuery {
    pub fn run(self) -> Result<Vec<Segment>, StoreError> {
        let mut segs = burst::read_range(&self.path, self.from, self.to)?;
        segs.sort_by_key(|s| s.t_start);
        Ok(segs)
    }
}

/// 一次事件查询里读文件的那一半。
pub struct EventsQuery(EventQuery);

impl EventsQuery {
    pub fn run(self) -> Result<Vec<Event>, StoreError> {
        Ok(self.0.run()?)
    }
}

/// 聚合层里正在累积的桶。
#[derive(Clone, Debug)]
struct Acc {
    t: u32,
    t_last: u32,
    cells: Vec<Cell>,
    /// 上次写快照之后又变了。
    dirty_snap: bool,
    /// 当前内容还没作为这一层的行写出去过。
    dirty_tier: bool,
}

impl Acc {
    fn empty(t: u32, nfields: usize) -> Acc {
        Acc { t, t_last: 0, cells: vec![Cell::default(); nfields], dirty_snap: false, dirty_tier: false }
    }

    /// `in_tier`：这一行是从本层读出来的（否则来自快照）。
    fn from_row(r: AggRow, in_tier: bool) -> Acc {
        Acc { t: r.t, t_last: r.t_last, cells: r.cells, dirty_snap: false, dirty_tier: !in_tier }
    }

    fn to_row(&self) -> AggRow {
        AggRow { t: self.t, t_last: self.t_last, cells: self.cells.clone() }
    }

    fn has_data(&self) -> bool {
        self.t != 0 && self.t_last != 0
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
        self.dirty_snap = true;
        self.dirty_tier = true;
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
    burst_path: PathBuf,
    interval: u32,
    /// 原始层在段存储里的层号、保留时长（随类别不同，§5.6）。
    raw_tier: usize,
    raw_span: u32,
    /// 这个对象用的聚合层在段存储里的层号，从细到粗。
    tiers: Vec<usize>,
    /// 各聚合层的步长，与 `tiers` 对应。
    steps: Vec<u32>,
    kinds: Vec<Kind>,
    names: Vec<String>,
    floors: Vec<f64>,
    noburst: Vec<bool>,
    /// 已接受的最新点的时间；只收比它新的。
    last_ts: u32,
    /// 待写的原始行。
    pending: Vec<(u32, Vec<f64>)>,
    /// `accs[k]` 对应 `tiers[k]`。
    accs: Vec<Acc>,
    /// 已关闭、待写的桶：`(k, 行)`。
    closed: Vec<(usize, AggRow)>,
    det: Vec<Detector>,
    /// 各累计量字段上一次的 `(累计值, 时间)`。
    ctr: Vec<Option<(u64, u32)>>,
    prev_state: Vec<Option<u32>>,
    burst: Option<BurstOpen>,
    /// 片段文件的上限与保留期（0 = 不限 / 永久）。
    burst_file_max: u64,
    burst_keep: u32,
    /// 不设上限但有保留期时，文件长到这么大才去清一次过期片段。
    burst_check: u64,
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
        !self.pending.is_empty() || !self.closed.is_empty() || self.accs.iter().any(|a| a.dirty_snap)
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

/// 一次落盘写到什么程度。
#[derive(Clone, Copy, PartialEq, Eq)]
enum FlushMode {
    /// 待写的原始行、已关闭的桶。
    Normal,
    /// 另外把各层正在累积的桶写成一行快照（§5.5）。
    Snapshot,
    /// 另外把各层正在累积的桶作为各层自己的行写出去（对象卸载、服务关停时）。
    Final,
}

/// 把对象的待写数据追加进段存储（§5.3）。原始行先于聚合行，恢复依赖这一点（§5.5）。
/// 若段存储写缓冲已达硬上限（磁盘满），丢弃当前待写块并返回错误（OT-S02：防止内存无限膨胀且阻止推进持久 ACK）。
fn flush_obj(seg: &mut SegStore, id: u64, o: &mut LiveObj, mode: FlushMode, now: u32) -> io::Result<()> {
    let nf = o.kinds.len();
    if !o.pending.is_empty() {
        let mut buf = Vec::with_capacity(o.pending.len() * rows::raw_size(nf));
        for (ts, vals) in &o.pending {
            rows::encode_raw(*ts, vals, nf, &mut buf);
        }
        o.pending.clear();
        seg.append(o.raw_tier, id, rows::raw_size(nf), &buf, now)?;
    }
    if !o.closed.is_empty() {
        let closed = std::mem::take(&mut o.closed);
        for k in 0..o.accs.len() {
            let mut buf = Vec::new();
            for (kk, row) in &closed {
                if *kk == k {
                    rows::encode_agg(row, nf, &mut buf);
                }
            }
            if !buf.is_empty() {
                seg.append(o.tiers[k], id, rows::agg_size(nf), &buf, now)?;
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
                for a in &mut o.accs {
                    a.dirty_snap = false;
                }
                seg.append(open_tier, id, buf.len(), &buf, now)?;
            }
        }
        FlushMode::Final => {
            let mut first_err: Option<io::Error> = None;
            for k in 0..o.accs.len() {
                if o.accs[k].has_data() && o.accs[k].dirty_tier {
                    let mut buf = Vec::new();
                    rows::encode_agg(&o.accs[k].to_row(), nf, &mut buf);
                    if let Err(e) = seg.append(o.tiers[k], id, rows::agg_size(nf), &buf, now) {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
                o.accs[k].dirty_snap = false;
                o.accs[k].dirty_tier = false;
            }
            if let Some(e) = first_err {
                return Err(e);
            }
        }
    }
    Ok(())
}

/// `tier` 是原始层在段存储里的层号。
fn read_raw(seg: &SegStore, tier: usize, id: u64, nf: usize, from: u32, to: u32) -> io::Result<Vec<(u32, Vec<f64>)>> {
    let rs = rows::raw_size(nf);
    let (_, bytes) = seg.read(tier, id, Some(rs), from, to)?;
    Ok(bytes.chunks_exact(rs).map(|r| rows::decode_raw(r, nf)).collect())
}

/// 聚合层里桶起点在 `[from 所在的桶, to]` 之间的行。`tier` 是这一层在段存储里的层号。
fn read_agg(seg: &SegStore, id: u64, nf: usize, tier: usize, step: u32, from: u32, to: u32) -> io::Result<Vec<AggRow>> {
    let rs = rows::agg_size(nf);
    let (_, bytes) = seg.read(tier, id, Some(rs), from - from % step, to)?;
    Ok(bytes.chunks_exact(rs).map(|r| rows::decode_agg(r, nf)).collect())
}

/// 恢复时取一个桶：本层里的行与快照里的行，哪个累积得更靠后用哪个；都没有就是空桶。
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

/// 崩溃恢复（§5.5）：找到最新的原始行，用窗口内的原始行把各聚合层补齐。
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
            // 原始层里已经没有它的数据（停了超过 raw_span）。各层当前桶如果在盘上就接着用。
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
            // 已经过去的桶：补进了东西，或者只在快照里有，就作为本层的行写出去。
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

/// 选层（§5.4）。`tiers` 是这个对象的各层 `(步长, 保留时长)`，从细到粗，第 0 个是原始层。
/// 覆盖得到 `from` 的层里，步长不大于 `(to - from) / points` 的最粗一层（返回的点数不少于期望值）；
/// 没有这样的层就用覆盖得到的最细一层；都覆盖不到用最粗一层。
pub fn pick_tier(tiers: &[(u32, u64)], from: u32, to: u32, points: u32, now: u32) -> usize {
    let want = to.saturating_sub(from) / points.max(1);
    let mut finest_cover: Option<usize> = None;
    let mut pick: Option<usize> = None;
    for (i, (step, span)) in tiers.iter().enumerate() {
        let oldest = (now as u64).saturating_sub(*span);
        if oldest <= from as u64 {
            if finest_cover.is_none() {
                finest_cover = Some(i);
            }
            if *step <= want {
                pick = Some(i);
            }
        }
    }
    pick.or(finest_cover).unwrap_or(tiers.len().saturating_sub(1))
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

fn dir_bytes(dir: &Path) -> u64 {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return 0,
    };
    let mut sum = 0u64;
    for ent in entries.flatten() {
        let p = ent.path();
        if let Ok(ft) = ent.file_type() {
            if ft.is_dir() {
                sum = sum.saturating_add(dir_bytes(&p));
            } else if ft.is_file() {
                if let Ok(m) = ent.metadata() {
                    sum = sum.saturating_add(m.len());
                }
            }
        }
    }
    sum
}

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
fn default_fs_avail_bytes(dir: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    #[repr(C)]
    struct Statvfs64 {
        f_bsize: u64,
        f_frsize: u64,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_favail: u64,
        f_fsid: u64,
        f_flag: u64,
        f_namemax: u64,
        _f_spare: [i32; 6],
    }

    extern "C" {
        fn statvfs(path: *const std::os::raw::c_char, buf: *mut Statvfs64) -> std::os::raw::c_int;
    }

    let cpath = CString::new(dir.as_os_str().as_bytes()).ok()?;
    unsafe {
        let mut st: Statvfs64 = std::mem::zeroed();
        if statvfs(cpath.as_ptr(), &mut st) != 0 {
            return None;
        }
        let frsize = if st.f_frsize > 0 { st.f_frsize } else { st.f_bsize };
        Some(st.f_bavail.saturating_mul(frsize))
    }
}

#[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
fn default_fs_avail_bytes(_dir: &Path) -> Option<u64> {
    None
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
    /// 各类对象的保留设置；0 是全局的。
    policies: Vec<Policy>,
    /// 类别 → `policies` 的下标；不在里面的用 0。
    by_class: HashMap<String, usize>,
    /// 片段永久保留、且确实有片段文件的退役对象：到了删除期限也留着（§6.2）。
    kept: HashSet<u64>,
    /// 近似磁盘占用字节与最近一次 statvfs 检查状态（OT-S01）。
    free_space_fn: fn(&Path) -> Option<u64>,
    disk_bytes: u64,
    last_space_ts: u32,
    free_space_ok: bool,
    /// 本轮落盘前是否有块因 wbuf 满被丢弃（OT-S02：本轮 flush_all 必须报错拒绝推进 ACK）。
    dropped_in_round: bool,
    /// 时钟跳变防护：上一次正常 tick 时间、已收到的最大样本时间、待确认样本计数（OT-S04）。
    last_tick_now: u32,
    max_data_ts: u32,
    clock_jump_samples_needed: u32,
}

impl Store {
    pub fn open(dir: &Path, cfg: StoreCfg, now: u32) -> Result<Store, StoreError> {
        cfg.validate().map_err(StoreError::Invalid)?;
        fs::create_dir_all(dir.join("obj"))?;
        let reg = Registry::open(&dir.join("registry.log"), now)?;
        let seal_delay = cfg.max_skew.saturating_add(cfg.flush_interval.saturating_mul(2));
        let (specs, policies, by_class) = cfg.layout();
        let seg = SegStore::open(&dir.join("seg"), specs, seal_delay, now)?;
        let events = EventLog::open_with_cap(&dir.join("events"), cfg.events_max_day_bytes)?;
        let disk_bytes = dir_bytes(dir);
        let free_space_fn: fn(&Path) -> Option<u64> = default_fs_avail_bytes;
        let free_space_ok = if cfg.min_free_bytes > 0 {
            free_space_fn(dir).map(|a| a >= cfg.min_free_bytes).unwrap_or(true)
        } else {
            true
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
            disk_bytes,
            last_space_ts: now,
            free_space_ok,
            dropped_in_round: false,
            last_tick_now: now,
            max_data_ts: 0,
            clock_jump_samples_needed: 0,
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

    /// 检查 `max_disk_bytes` 与 `min_free_bytes`；超限时先主动淘汰最老的段窗口与历史事件日文件（OT-S01）。
    /// 返回 `true` 表示当前空间充裕可写，`false` 表示淘汰后仍超限、应拒绝写入。
    fn enforce_disk_budget(&mut self, now: u32, force_statvfs: bool) -> bool {
        let mut over_max = self.cfg.max_disk_bytes > 0
            && self.disk_bytes.saturating_add(self.seg.total_wbuf_bytes() as u64) > self.cfg.max_disk_bytes;
        let mut low_free = !self.check_free_space(now, force_statvfs);
        if !over_max && !low_free {
            return true;
        }
        self.disk_bytes = dir_bytes(&self.dir);
        over_max = self.cfg.max_disk_bytes > 0
            && self.disk_bytes.saturating_add(self.seg.total_wbuf_bytes() as u64) > self.cfg.max_disk_bytes;
        while over_max || low_free {
            let mut freed = self.seg.evict_oldest_window();
            if freed == 0 {
                freed = self.events.evict_oldest_day(now / 86400).unwrap_or(0);
            }
            if freed == 0 {
                break;
            }
            self.disk_bytes = dir_bytes(&self.dir);
            over_max = self.cfg.max_disk_bytes > 0
                && self.disk_bytes.saturating_add(self.seg.total_wbuf_bytes() as u64) > self.cfg.max_disk_bytes;
            low_free = !self.check_free_space(now, true);
        }
        !over_max && !low_free
    }

    /// 达到 `max_objects` 时尝试清理最早的一个非永久保留退役对象腾槽位（OT-S01）。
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
            let _ = fs::remove_file(self.obj_path(id, "burst"));
            if self.reg.remove(id).is_ok() {
                return true;
            }
        }
        false
    }

    /// 这个键的对象用哪个策略。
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

    /// 段存储里现有的窗口数与其中还有日志（未封存）的窗口数。
    pub fn seg_windows(&self) -> (usize, usize) {
        self.seg.window_counts()
    }

    /// 取一个到期的封存任务（§5.1）。任务自带文件句柄，可以送到别的线程 `run()`，
    /// 结果交回 [`Store::finish_seal`]。同一时间可以有多个任务在外面，但没必要。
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
        let r = self.seg.finish_seal(done);
        if r.is_err() {
            self.stats.io_errors += 1;
        }
        r
    }

    /// 当场封存所有到期的窗口（测试和离线工具用）。返回封存了几个。
    pub fn seal_now(&mut self, now: u32) -> io::Result<usize> {
        let mut n = 0;
        while let Some(job) = self.seg.next_seal(now)? {
            self.seg.finish_seal(job.run())?;
            n += 1;
        }
        Ok(n)
    }

    /// 取出已被新段取代的旧日志清单。在发起 `syncfs` **之前**取，同步成功后调
    /// [`Store::remove_superseded`] 删掉；同步失败则 [`Store::restore_superseded`] 放回去。
    pub fn take_superseded(&mut self) -> Vec<PathBuf> {
        self.seg.take_superseded()
    }

    pub fn restore_superseded(&mut self, paths: Vec<PathBuf>) {
        self.seg.restore_superseded(paths)
    }

    pub fn remove_superseded(paths: &[PathBuf]) {
        SegStore::remove_superseded(paths)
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
            // 同键改指标集/间隔需新建对象并退役旧对象：先确认容量和磁盘预算再做状态变更（OT-S01）。
            if !self.enforce_disk_budget(now, true) {
                self.stats.io_errors += 1;
                return Err(StoreError::Io(io::Error::other("disk budget or min_free_bytes exceeded")));
            }
            if self.cfg.max_objects > 0 && self.reg.len() >= self.cfg.max_objects && !self.purge_oldest_retired_for_cap() {
                return Err(StoreError::Invalid(format!("max_objects ({}) reached", self.cfg.max_objects)));
            }
            self.retire(id, now, "schema or interval changed")?;
        } else {
            if !self.enforce_disk_budget(now, true) {
                self.stats.io_errors += 1;
                return Err(StoreError::Io(io::Error::other("disk budget or min_free_bytes exceeded")));
            }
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
        self.disk_bytes = self.disk_bytes.saturating_add(128);
        self.ensure_loaded(id, now)?;
        Ok(id)
    }

    /// 把对象加载进内存，并从段存储恢复它的状态（§5.5）。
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
        if !self.enforce_disk_budget(now, false) {
            return Err(PushError::Io(io::Error::other("disk budget or min_free_bytes exceeded")));
        }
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
            if ts > now.saturating_add(cfg.max_skew) || ts64 + o.raw_span as u64 <= now as u64 {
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
                let tstep = o.steps[k];
                let b = ts - ts % tstep;
                if o.accs[k].t != b {
                    if o.accs[k].has_data() && o.accs[k].dirty_tier {
                        let closed_row = o.accs[k].to_row();
                        o.closed.push((k, closed_row));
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
            // 落盘一直失败时不让待写队列无限长：只留原始层保留期内的量。
            let cap = (o.raw_span / step.max(1)).max(16) as usize;
            if o.pending.len() > cap {
                let cut = o.pending.len() - cap;
                o.pending.drain(..cut);
            }
        }

        if ts > self.max_data_ts {
            self.max_data_ts = ts;
        }
        if self.clock_jump_samples_needed > 0 && ts > self.last_tick_now.saturating_add(CLOCK_JUMP_THRESHOLD_SECS) {
            self.clock_jump_samples_needed = self.clock_jump_samples_needed.saturating_sub(1);
            if self.clock_jump_samples_needed == 0 {
                self.last_tick_now = ts;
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
            if let Err(e) = flush_obj(&mut self.seg, id, o, FlushMode::Normal, now) {
                self.dropped_in_round = true;
                return Err(e);
            }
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
            burst::append(&o.burst_path, &seg)?;
            // 设了上限：超了就重写。没设上限但有保留期：长到一定大小清一次过期的。两样都没设：永不重写。
            let size = fs::metadata(&o.burst_path)?.len();
            let due = if o.burst_file_max > 0 { size > o.burst_file_max } else { o.burst_keep > 0 && size > o.burst_check };
            if due {
                burst::compact(&o.burst_path, o.burst_file_max, o.burst_keep, self.cfg.burst_half_life, now)?;
                if o.burst_file_max == 0 {
                    let left = fs::metadata(&o.burst_path).map(|m| m.len()).unwrap_or(0);
                    o.burst_check = left.saturating_mul(2).max(1 << 20);
                }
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
        if !self.enforce_disk_budget(now, false) {
            self.stats.io_errors += 1;
            return;
        }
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
        } else {
            self.disk_bytes = self.disk_bytes.saturating_add(32 + text.len() as u64);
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
    fn unload(&mut self, id: u64, now: u32) -> io::Result<()> {
        if let Some(mut o) = self.live.remove(&id) {
            if let Err(e) = flush_obj(&mut self.seg, id, &mut o, FlushMode::Final, now) {
                self.dropped_in_round = true;
                return Err(e);
            }
        }
        Ok(())
    }

    fn retire(&mut self, id: u64, now: u32, why: &str) -> Result<(), StoreError> {
        match self.reg.get(id) {
            Some(m) if m.state != ObjState::Retired => {}
            _ => return Ok(()),
        }
        if self.unload(id, now).is_err() {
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
    /// 防护未校准时钟突变（OT-S04）：若单次 tick 墙上时钟前跳超过 1 小时且尚无新纪元的持续样本支撑，暂缓过期删除。
    pub fn tick(&mut self, now: u32) {
        if now < self.last_tick_now {
            eprintln!(
                "[{}] warning: wall-clock stepped backward ({} -> {}); skipping retention tick",
                now, self.last_tick_now, now
            );
            return;
        }
        if self.clock_jump_samples_needed > 0 {
            if now <= self.last_tick_now.saturating_add(CLOCK_JUMP_THRESHOLD_SECS) {
                self.clock_jump_samples_needed = 0;
            } else if self.max_data_ts.saturating_add(CLOCK_JUMP_THRESHOLD_SECS) >= now {
                self.clock_jump_samples_needed = 0;
                self.last_tick_now = now;
            } else {
                let _ = self.enforce_disk_budget(now, true);
                return;
            }
        } else if now.saturating_sub(self.last_tick_now) > CLOCK_JUMP_THRESHOLD_SECS
            && self.max_data_ts.saturating_add(CLOCK_JUMP_THRESHOLD_SECS) < now
        {
            eprintln!(
                "[{}] warning: uncalibrated wall-clock jump +{}s ({} -> {}) without data; holding retention expiry until {} sustained samples",
                now,
                now.saturating_sub(self.last_tick_now),
                self.last_tick_now,
                now,
                CLOCK_JUMP_SUSTAINED_SAMPLES
            );
            self.clock_jump_samples_needed = CLOCK_JUMP_SUSTAINED_SAMPLES;
            let _ = self.enforce_disk_budget(now, true);
            return;
        }
        self.last_tick_now = now;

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
                    if self.cfg.purge_after > 0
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
            self.set_state(id, ObjState::Stale, now);
            self.emit(id, 1, "object.stale", "no data within ttl".to_string(), now);
        }
        for id in retire {
            if self.retire(id, now, "stale for too long").is_err() {
                self.stats.io_errors += 1;
            }
        }
        for (id, forever) in purge {
            // 时序数据在共享的段文件里，随窗口过期；这里只有片段文件要删。
            let path = self.obj_path(id, "burst");
            if forever && fs::metadata(&path).map(|m| m.len() > 0).unwrap_or(false) {
                // 片段永久保留：对象留在注册表里（退役状态），片段才查得到。
                self.kept.insert(id);
                continue;
            }
            let _ = fs::remove_file(path);
            if self.reg.remove(id).is_err() {
                self.stats.io_errors += 1;
            }
        }
        // 段存储：删过期窗口，并执行磁盘预算/剩余空间检查（OT-S01）。
        self.seg.expire(now);
        if now.saturating_sub(self.last_gc) >= 3600 {
            self.last_gc = now;
            if self.events.gc(now, self.cfg.events_keep_days).is_err() {
                self.stats.io_errors += 1;
            }
        }
        self.disk_bytes = dir_bytes(&self.dir);
        let _ = self.enforce_disk_budget(now, true);
    }

    /// 把所有已加载对象的待写数据写进文件，并刷事件日志。不做 `syncfs`。
    /// 有写失败或超限丢块就返回错误（阻止服务端推进持久 ACK，OT-S01 / OT-S02）。`now` 是当前时间。
    pub fn flush_all(&mut self, final_rows: bool, now: u32) -> io::Result<()> {
        let mut first_err: Option<io::Error> = None;
        if std::mem::take(&mut self.dropped_in_round) {
            first_err = Some(io::Error::other("blocks dropped in current flush cycle"));
        }
        if !self.enforce_disk_budget(now, true) {
            self.stats.flush_errors += 1;
            self.stats.io_errors += 1;
            return Err(io::Error::other("disk budget or min_free_bytes exceeded"));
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
        self.disk_bytes = dir_bytes(&self.dir);
        let _ = self.enforce_disk_budget(now, false);
        self.stats.flushes += 1;
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// 关停前调用：连各层正在累积的桶一起写完。
    pub fn close(&mut self, now: u32) -> io::Result<()> {
        self.flush_all(true, now)
    }

    /// 读一个对象的若干字段在 `[from, to]` 的数据（§5.4）。`fields` 为空表示全部。
    /// `tier` 为 `None` 时按 `points`（期望点数）自动选层。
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

    /// [`Store::query_series`] 的前一半：校验参数、选层、把这个对象待写的行放进写缓冲、
    /// 取出内存里正在累积的桶、记下要读哪些文件。不读文件。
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

        // 这个对象的各层：原始层 + 步长大于间隔的聚合层。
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

        // 在线对象先把待写的行追加进段存储（只进写缓冲），读路径就只有段存储一种；
        // 聚合层正在累积的桶直接从内存里补上。
        if let Some(o) = self.live.get_mut(&id) {
            if let Err(e) = flush_obj(&mut self.seg, id, o, FlushMode::Normal, now) {
                self.stats.io_errors += 1;
                self.dropped_in_round = true;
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

    /// 与 `[from, to]` 有交叠的突发片段，按开始时间升序。还没结束的突发不在其中。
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

    /// 把事件日志的写缓冲写进文件，记下要查什么。
    pub fn plan_events(&mut self, from_ms: i64, to_ms: i64, obj: Option<u64>, limit: usize) -> Result<EventsQuery, StoreError> {
        Ok(EventsQuery(self.events.plan_query(from_ms, to_ms, obj, limit)?))
    }
}
