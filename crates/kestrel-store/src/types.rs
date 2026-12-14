//! Store 公共配置、查询结果与增量磁盘记账类型（从 engine.rs 拆分以保持单文件精炼）。

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use kestrel_proto::Kind;

use crate::burst::{self, Segment};
use crate::cell::Cell;
use crate::detect::DetectCfg;
use crate::events::{Event, EventQuery, DEFAULT_EVENTS_MAX_DAY_BYTES};
use crate::rows::{self, AggRow, TierCfg};
use crate::seg::{ReadPlan, TierSpec};

/// 服务端自己产生的事件的来源名。
pub const SELF_SOURCE: &str = "kestreld";
pub const DEFAULT_MAX_OBJECTS: usize = 50_000;
pub const DEFAULT_MAX_DISK_BYTES: u64 = 8 << 30;
pub const DEFAULT_MIN_FREE_BYTES: u64 = 1 << 30;

/// 数据目录字节占用的原子增量记账器（OT-S01：仅在 Store::open 扫描一次，运行期按写/封存/删除增量更新）。
#[derive(Clone, Debug, Default)]
pub(crate) struct DiskUsage(Arc<AtomicU64>);

impl DiskUsage {
    pub(crate) fn new(initial: u64) -> Self {
        DiskUsage(Arc::new(AtomicU64::new(initial)))
    }

    pub(crate) fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    pub(crate) fn add(&self, n: u64) {
        if n == 0 {
            return;
        }
        let _ = self.0.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            Some(cur.saturating_add(n))
        });
    }

    pub(crate) fn sub(&self, n: u64) {
        if n == 0 {
            return;
        }
        let _ = self.0.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            Some(cur.saturating_sub(n))
        });
    }
}

pub(crate) fn dir_bytes(dir: &Path) -> u64 {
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
pub(crate) fn default_fs_avail_bytes(dir: &Path) -> Option<u64> {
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
pub(crate) fn default_fs_avail_bytes(_dir: &Path) -> Option<u64> {
    None
}

#[derive(Clone, Debug)]
pub struct StoreCfg {
    pub raw_span: u32,
    pub seg_rows: u32,
    pub tiers: Vec<TierCfg>,
    pub flush_interval: u32,
    pub partial_every: u32,
    pub max_skew: u32,
    pub min_ttl: u32,
    pub startup_grace: u32,
    pub retire_after: u32,
    pub purge_after: u32,
    pub events_keep_days: u32,
    pub events_max_day_bytes: u64,
    pub max_objects: usize,
    pub max_disk_bytes: u64,
    pub min_free_bytes: u64,
    pub burst_enabled: bool,
    pub detect: DetectCfg,
    pub burst_file_max: u64,
    pub burst_keep: u32,
    pub burst_half_life: u32,
    pub classes: Vec<ClassCfg>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ClassCfg {
    pub class: String,
    pub raw_span: Option<u32>,
    pub tiers: Option<Vec<TierCfg>>,
    pub burst_file_max: Option<u64>,
    pub burst_keep: Option<u32>,
}

impl ClassCfg {
    fn own_series(&self) -> bool {
        self.raw_span.is_some() || self.tiers.is_some()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Policy {
    pub(crate) raw_span: u32,
    pub(crate) tiers: Vec<TierCfg>,
    pub(crate) raw_seg: usize,
    pub(crate) agg_seg: usize,
    pub(crate) burst_file_max: u64,
    pub(crate) burst_keep: u32,
}

impl Policy {
    pub(crate) fn aggs_for(&self, interval: u32) -> Vec<(usize, u32, u64)> {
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

    pub fn recover_window(&self) -> u32 {
        self.flush_interval.saturating_mul(self.partial_every.saturating_add(2))
    }

    pub fn raw_window(&self) -> u32 {
        (self.raw_span / 8).max(60)
    }

    pub fn tiers_for(&self, interval: u32) -> Vec<usize> {
        (0..self.tiers.len()).filter(|i| self.tiers[*i].step > interval).collect()
    }

    pub(crate) fn layout(&self) -> (Vec<TierSpec>, Vec<Policy>, HashMap<String, usize>) {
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

    pub(crate) fn default_ttl(&self, interval: u32) -> u32 {
        interval.saturating_mul(3).max(self.min_ttl)
    }
}

#[derive(Debug)]
pub enum StoreError {
    Invalid(String),
    Forbidden(String),
    NotFound,
    StoreFull,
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
            StoreError::Forbidden(s) => write!(f, "forbidden: {}", s),
            StoreError::NotFound => write!(f, "not found"),
            StoreError::StoreFull => write!(f, "store full: disk quota or free space floor reached"),
            StoreError::Io(e) => write!(f, "io: {}", e),
        }
    }
}

impl std::error::Error for StoreError {}

#[derive(Debug)]
pub enum PushError {
    UnknownObject,
    Duplicate,
    OutOfRange,
    BadRow,
    StoreFull,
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
    pub rows_out_of_range: u64,
    pub events: u64,
    pub bursts: u64,
    pub flushes: u64,
    pub flush_errors: u64,
    pub loads: u64,
    pub io_errors: u64,
}

#[derive(Clone, Debug)]
pub struct Col {
    pub name: String,
    pub kind: Kind,
    pub unit: String,
    pub v: Vec<f64>,
    pub min: Vec<f64>,
    pub max: Vec<f64>,
    pub count: Vec<u32>,
    pub tmax: Vec<u32>,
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

pub struct SeriesQuery {
    pub(crate) tier: usize,
    pub(crate) step: u32,
    pub(crate) nf: usize,
    pub(crate) idx: Vec<usize>,
    pub(crate) cols: Vec<Col>,
    pub(crate) plan: ReadPlan,
    pub(crate) open: Option<AggRow>,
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

pub struct BurstQuery {
    pub(crate) path: PathBuf,
    pub(crate) from: u32,
    pub(crate) to: u32,
}

impl BurstQuery {
    pub fn run(self) -> Result<Vec<Segment>, StoreError> {
        let mut segs = burst::read_range(&self.path, self.from, self.to)?;
        segs.sort_by_key(|s| s.t_start);
        Ok(segs)
    }
}

pub struct EventsQuery(pub(crate) EventQuery);

impl EventsQuery {
    pub fn run(self) -> Result<Vec<Event>, StoreError> {
        Ok(self.0.run()?)
    }
}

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

/// 聚合层里正在累积的桶。
#[derive(Clone, Debug)]
pub(crate) struct Acc {
    pub(crate) t: u32,
    pub(crate) t_last: u32,
    pub(crate) cells: Vec<Cell>,
    pub(crate) dirty_snap: bool,
    pub(crate) dirty_tier: bool,
}

impl Acc {
    pub(crate) fn empty(t: u32, nfields: usize) -> Acc {
        Acc { t, t_last: 0, cells: vec![Cell::default(); nfields], dirty_snap: false, dirty_tier: false }
    }

    pub(crate) fn from_row(r: AggRow, in_tier: bool) -> Acc {
        Acc { t: r.t, t_last: r.t_last, cells: r.cells, dirty_snap: false, dirty_tier: !in_tier }
    }

    pub(crate) fn to_row(&self) -> AggRow {
        AggRow { t: self.t, t_last: self.t_last, cells: self.cells.clone() }
    }

    pub(crate) fn has_data(&self) -> bool {
        self.t != 0 && self.t_last != 0
    }

    pub(crate) fn add_row(&mut self, ts: u32, vals: &[f64], kinds: &[Kind], changed: u64) {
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

