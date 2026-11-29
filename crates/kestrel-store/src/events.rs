//! 事件日志（设计 §7）：按天一个文件 `ev-<UTC 日序号>.log`，追加写，过期删整个文件。
//!
//! 记录：`u32 体长 | u32 体校验 | 体`。
//! 体：`i64 时间毫秒 | u64 对象 id（0 = 无）| u8 级别 | str 来源 | str 代码 | str 文本`。
//! 事件按**收到的那天**归档，查询时多扫后一天的文件再按事件自己的时间筛。

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use kestrel_proto::wire::{Rd, Wr};

use crate::crc;
use crate::types::DiskUsage;

/// 单条事件记录体上限（与线上帧上限一致，防止损坏的长度字段触发巨额内存分配）。
const MAX_EVENT_RECORD: usize = 1 << 20;
/// 单次事件查询最多返回条数上限（流式滑窗缓冲，OT-S13）。
const MAX_QUERY_LIMIT: usize = 100_000;
/// 默认单日事件文件字节上限（64 MiB，OT-S01 / OT-S13）。
pub const DEFAULT_EVENTS_MAX_DAY_BYTES: u64 = 64 << 20;

#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    pub ts_ms: i64,
    /// 对象 id，0 表示不属于任何对象。
    pub obj: u64,
    pub severity: u8,
    pub source: String,
    pub code: String,
    pub text: String,
}

pub struct EventLog {
    dir: PathBuf,
    day: u32,
    day_bytes: u64,
    max_day_bytes: u64,
    w: Option<BufWriter<File>>,
    usage: DiskUsage,
}

fn day_path(dir: &Path, day: u32) -> PathBuf {
    dir.join(format!("ev-{}.log", day))
}

fn decode_exact(body: &[u8]) -> Option<Event> {
    let mut r = Rd::new(body);
    let ev = Event {
        ts_ms: r.i64().ok()?,
        obj: r.u64().ok()?,
        severity: r.u8().ok()?,
        source: r.str().ok()?,
        code: r.str().ok()?,
        text: r.str().ok()?,
    };
    if r.remaining() != 0 || ev.ts_ms < 0 {
        return None;
    }
    Some(ev)
}

fn parse_record_at(data: &[u8], p: usize) -> Option<(usize, Event)> {
    if data.len().saturating_sub(p) < 8 {
        return None;
    }
    let len = u32::from_le_bytes([data[p], data[p + 1], data[p + 2], data[p + 3]]) as usize;
    let want = u32::from_le_bytes([data[p + 4], data[p + 5], data[p + 6], data[p + 7]]);
    if len == 0 || len > MAX_EVENT_RECORD || data.len().saturating_sub(p + 8) < len {
        return None;
    }
    let body = &data[p + 8..p + 8 + len];
    if crc::crc32(body) != want {
        return None;
    }
    decode_exact(body).map(|ev| (8 + len, ev))
}

fn next_valid_offset(data: &[u8], p: usize) -> Option<usize> {
    if data.len().saturating_sub(p) >= 8 {
        let raw_len = u32::from_le_bytes([data[p], data[p + 1], data[p + 2], data[p + 3]]) as usize;
        if raw_len > 0 && raw_len <= MAX_EVENT_RECORD {
            if let Some(cand) = p.checked_add(8).and_then(|x| x.checked_add(raw_len)) {
                if cand < data.len() && parse_record_at(data, cand).is_some() {
                    return Some(cand);
                }
            }
        }
    }
    let mut q = p.saturating_add(1);
    while q.saturating_add(23) <= data.len() {
        if parse_record_at(data, q).is_some() {
            return Some(q);
        }
        q += 1;
    }
    None
}

/// 扫描并修复单日事件文件（OT-S13 / RV-35）：
/// - 若仅有末尾残尾，直接 `set_len` 截掉末尾未写完的字节；
/// - 若文件中间存在损坏记录、其后仍有有效事件，越过坏记录保留当天后续全部有效事件并原子重写，绝不误截断整天后续记录。
fn repair_day_file(path: &Path, usage: &DiskUsage) -> io::Result<u64> {
    let data = match fs::read(path) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let orig_len = data.len() as u64;
    let mut p = 0usize;
    let mut prefix_end = 0usize;
    let mut saw_corruption = false;
    let mut saw_valid_after_corrupt = false;
    let mut compacted: Vec<u8> = Vec::new();

    while p < data.len() {
        if let Some((step, _)) = parse_record_at(&data, p) {
            if !saw_corruption {
                prefix_end = p + step;
            } else {
                saw_valid_after_corrupt = true;
                compacted.extend_from_slice(&data[p..p + step]);
            }
            p += step;
            continue;
        }
        if !saw_corruption {
            saw_corruption = true;
            compacted.extend_from_slice(&data[..prefix_end]);
        }
        match next_valid_offset(&data, p) {
            Some(q) => p = q,
            None => break,
        }
    }

    if !saw_corruption {
        return Ok(orig_len);
    }
    if !saw_valid_after_corrupt {
        // 仅有末尾残尾：截回完好前缀即可。
        let f = OpenOptions::new().write(true).open(path)?;
        f.set_len(prefix_end as u64)?;
        usage.sub(orig_len.saturating_sub(prefix_end as u64));
        return Ok(prefix_end as u64);
    }

    let tmp = path.with_extension("log.tmp");
    {
        let mut tf = File::create(&tmp)?;
        tf.write_all(&compacted)?;
        tf.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(df) = File::open(parent) {
                let _ = df.sync_all();
            }
        }
    }
    let new_len = compacted.len() as u64;
    if orig_len > new_len {
        usage.sub(orig_len - new_len);
    }
    Ok(new_len)
}

impl EventLog {
    pub fn open(dir: &Path) -> io::Result<EventLog> {
        Self::open_with_cap(dir, DEFAULT_EVENTS_MAX_DAY_BYTES)
    }

    pub fn open_with_cap(dir: &Path, max_day_bytes: u64) -> io::Result<EventLog> {
        Self::open_with_cap_and_usage(dir, max_day_bytes, DiskUsage::default())
    }

    pub(crate) fn open_with_cap_and_usage(dir: &Path, max_day_bytes: u64, usage: DiskUsage) -> io::Result<EventLog> {
        fs::create_dir_all(dir)?;
        let mut days = list_days(dir)?;
        days.sort_unstable();
        let tail_start = days.len().saturating_sub(2);
        for d in &days[tail_start..] {
            let _ = repair_day_file(&day_path(dir, *d), &usage)?;
        }
        Ok(EventLog { dir: dir.to_path_buf(), day: 0, day_bytes: 0, max_day_bytes, w: None, usage })
    }

    pub(crate) fn set_usage(&mut self, usage: DiskUsage) {
        self.usage = usage;
    }

    pub fn set_max_day_bytes(&mut self, max_day_bytes: u64) {
        self.max_day_bytes = max_day_bytes;
    }

    /// 追加一条。`now` 是收到的时间（秒），决定写进哪天的文件。
    pub fn append(&mut self, ev: &Event, now: u32) -> io::Result<()> {
        let day = now / 86400;
        if self.w.is_none() || self.day != day {
            if let Some(mut old) = self.w.take() {
                old.flush()?;
            }
            let p = day_path(&self.dir, day);
            let valid_len = repair_day_file(&p, &self.usage)?;
            let f = OpenOptions::new().create(true).append(true).open(&p)?;
            self.w = Some(BufWriter::new(f));
            self.day = day;
            self.day_bytes = valid_len;
        }
        let mut body = Vec::with_capacity(64 + ev.text.len());
        {
            let mut w = Wr::new(&mut body);
            w.i64(ev.ts_ms);
            w.u64(ev.obj);
            w.u8(ev.severity);
            w.str(&ev.source);
            w.str(&ev.code);
            w.str(&ev.text);
        }
        if body.len() > MAX_EVENT_RECORD {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "event record too large"));
        }
        let rec_len = (8 + body.len()) as u64;
        if self.max_day_bytes > 0 && self.day_bytes.saturating_add(rec_len) > self.max_day_bytes {
            return Err(io::Error::other("events_max_day_bytes exceeded"));
        }
        let mut rec = Vec::with_capacity(8 + body.len());
        rec.extend_from_slice(&(body.len() as u32).to_le_bytes());
        rec.extend_from_slice(&crc::crc32(&body).to_le_bytes());
        rec.extend_from_slice(&body);
        match self.w.as_mut() {
            Some(w) => {
                if let Err(e) = w.write_all(&rec) {
                    self.w = None;
                    return Err(e);
                }
                self.day_bytes = self.day_bytes.saturating_add(rec_len);
                self.usage.add(rec_len);
                Ok(())
            }
            None => Ok(()),
        }
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if let Some(w) = self.w.as_mut() {
            if let Err(e) = w.flush() {
                self.w = None;
                return Err(e);
            }
        }
        Ok(())
    }

    /// `from_ms <= 时间 <= to_ms` 的事件，按写入顺序；超过 `limit` 条时留最新的。
    pub fn query(&mut self, from_ms: i64, to_ms: i64, obj: Option<u64>, limit: usize) -> io::Result<Vec<Event>> {
        self.plan_query(from_ms, to_ms, obj, limit)?.run()
    }

    /// [`EventLog::query`] 的前一半：把写缓冲写进文件，记下要查什么。读文件在 [`EventQuery::run`]。
    pub fn plan_query(&mut self, from_ms: i64, to_ms: i64, obj: Option<u64>, limit: usize) -> io::Result<EventQuery> {
        self.flush()?;
        Ok(EventQuery { dir: self.dir.clone(), from_ms, to_ms, obj, limit })
    }

    /// 删掉 `keep_days` 天以前的文件，返回删了几个。
    pub fn gc(&mut self, now: u32, keep_days: u32) -> io::Result<usize> {
        let today = now / 86400;
        let mut removed = 0;
        for day in list_days(&self.dir)? {
            if day.saturating_add(keep_days) < today {
                let p = day_path(&self.dir, day);
                let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                fs::remove_file(&p)?;
                self.usage.sub(sz);
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// 自身磁盘预算超限时淘汰最早一天的历史事件文件（不淘汰 `today`），返回释放字节数（OT-S01）。
    pub fn evict_oldest_day(&mut self, today: u32) -> io::Result<u64> {
        let mut days = list_days(&self.dir)?;
        days.sort_unstable();
        for day in days {
            if day < today && (self.w.is_none() || self.day != day) {
                let p = day_path(&self.dir, day);
                let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                if fs::remove_file(&p).is_ok() {
                    self.usage.sub(sz);
                    return Ok(sz);
                }
            }
        }
        Ok(0)
    }
}

/// 目录里现有的各天的日序号。
fn list_days(dir: &Path) -> io::Result<Vec<u32>> {
    let mut days = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = match name.to_str() {
            Some(n) => n,
            None => continue,
        };
        if let Some(d) = name.strip_prefix("ev-").and_then(|s| s.strip_suffix(".log")) {
            if let Ok(v) = d.parse::<u32>() {
                days.push(v);
            }
        }
    }
    Ok(days)
}

/// 一次事件查询：[`EventLog::plan_query`] 生成，[`EventQuery::run`] 可以在任何线程执行。
pub struct EventQuery {
    dir: PathBuf,
    from_ms: i64,
    to_ms: i64,
    obj: Option<u64>,
    limit: usize,
}

impl EventQuery {
    pub fn run(self) -> io::Result<Vec<Event>> {
        let EventQuery { dir, from_ms, to_ms, obj, limit } = self;
        let cap = limit.min(MAX_QUERY_LIMIT);
        if cap == 0 || to_ms < from_ms || to_ms < 0 {
            return Ok(Vec::new());
        }
        let d0 = (from_ms.max(0) / 86_400_000).min(u32::MAX as i64) as u32;
        let d1 = (to_ms / 86_400_000).min(u32::MAX as i64) as u32;
        let last = d1.saturating_add(1);
        let mut days: Vec<u32> = list_days(&dir)?.into_iter().filter(|d| *d >= d0 && *d <= last).collect();
        days.sort_unstable();
        let mut out: VecDeque<Event> = VecDeque::with_capacity(cap.min(1024));
        for day in days {
            let data = match fs::read(day_path(&dir, day)) {
                Ok(d) => d,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            let mut p = 0usize;
            while p < data.len() {
                if let Some((step, ev)) = parse_record_at(&data, p) {
                    p += step;
                    if ev.ts_ms < from_ms || ev.ts_ms > to_ms {
                        continue;
                    }
                    if let Some(id) = obj {
                        if ev.obj != id {
                            continue;
                        }
                    }
                    if out.len() == cap {
                        out.pop_front();
                    }
                    out.push_back(ev);
                } else {
                    match next_valid_offset(&data, p) {
                        Some(q) => p = q,
                        None => break,
                    }
                }
            }
        }
        Ok(out.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::tmpdir;

    fn ev(ts_s: u32, obj: u64, code: &str) -> Event {
        Event {
            ts_ms: ts_s as i64 * 1000,
            obj,
            severity: 1,
            source: "test".into(),
            code: code.into(),
            text: "文本".into(),
        }
    }

    #[test]
    fn append_query_filter_limit() {
        let dir = tmpdir("events-q");
        let mut log = EventLog::open(&dir).unwrap();
        let t = 1_700_000_000u32;
        log.append(&ev(t, 1, "a"), t).unwrap();
        log.append(&ev(t + 10, 2, "b"), t + 10).unwrap();
        log.append(&ev(t + 20, 1, "c"), t + 20).unwrap();
        log.append(&ev(t + 86400, 1, "d"), t + 86400).unwrap();
        let ms = |s: u32| s as i64 * 1000;
        let all = log.query(ms(t), ms(t + 90000), None, 100).unwrap();
        assert_eq!(all.iter().map(|e| e.code.as_str()).collect::<Vec<_>>(), vec!["a", "b", "c", "d"]);
        let one = log.query(ms(t), ms(t + 90000), Some(1), 100).unwrap();
        assert_eq!(one.len(), 3);
        let range = log.query(ms(t + 5), ms(t + 20), None, 100).unwrap();
        assert_eq!(range.iter().map(|e| e.code.as_str()).collect::<Vec<_>>(), vec!["b", "c"]);
        let lim = log.query(ms(t), ms(t + 90000), None, 2).unwrap();
        assert_eq!(lim.iter().map(|e| e.code.as_str()).collect::<Vec<_>>(), vec!["c", "d"]);
    }

    #[test]
    fn gc_removes_old_days() {
        let dir = tmpdir("events-gc");
        let mut log = EventLog::open(&dir).unwrap();
        let t = 1_700_000_000u32;
        log.append(&ev(t, 1, "old"), t).unwrap();
        log.append(&ev(t + 10 * 86400, 1, "new"), t + 10 * 86400).unwrap();
        log.flush().unwrap();
        assert_eq!(log.gc(t + 10 * 86400, 5).unwrap(), 1);
        let got = log.query(0, i64::MAX, None, 100).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].code, "new");
    }

    #[test]
    fn torn_tail_is_truncated_so_same_day_appends_remain_readable_and_cap_enforced() {
        let dir = tmpdir("events-torn-cap");
        let t = 1_700_000_000u32;
        let day = t / 86400;
        {
            let mut log = EventLog::open_with_cap(&dir, 4096).unwrap();
            log.append(&ev(t, 1, "before_crash"), t).unwrap();
            log.flush().unwrap();
        }
        let p = day_path(&dir, day);
        {
            let mut f = OpenOptions::new().append(true).open(&p).unwrap();
            f.write_all(&[0x7f, 0, 0, 0, 0xaa, 0xbb]).unwrap();
        }
        let mut log = EventLog::open_with_cap(&dir, 240).unwrap();
        log.append(&ev(t + 5, 1, "after_crash"), t + 5).unwrap();
        let got = log.query(0, i64::MAX, None, 100).unwrap();
        assert_eq!(
            got.iter().map(|e| e.code.as_str()).collect::<Vec<_>>(),
            vec!["before_crash", "after_crash"]
        );
        let mut hit_cap = false;
        for i in 0..20 {
            if log.append(&ev(t + 10 + i, 1, "flood"), t + 10 + i).is_err() {
                hit_cap = true;
                break;
            }
        }
        assert!(hit_cap, "expected events_max_day_bytes cap to reject excess appends");
    }

    #[test]
    fn mid_file_corruption_preserves_subsequent_valid_events() {
        // RV-35: bit-rot in a middle event record MUST NOT set_len truncate later valid events of the day!
        let dir = tmpdir("events-mid-corrupt");
        let t = 1_700_000_000u32;
        let day = t / 86400;
        {
            let mut log = EventLog::open(&dir).unwrap();
            log.append(&ev(t, 1, "ev1"), t).unwrap();
            log.append(&ev(t + 1, 1, "ev2_corrupted"), t + 1).unwrap();
            log.append(&ev(t + 2, 1, "ev3_kept"), t + 2).unwrap();
            log.append(&ev(t + 3, 1, "ev4_kept"), t + 3).unwrap();
            log.flush().unwrap();
        }

        let p = day_path(&dir, day);
        let mut raw = fs::read(&p).unwrap();
        let (first_step, _) = parse_record_at(&raw, 0).unwrap();
        // Flip payload byte inside record #2 while keeping records #3 and #4 intact!
        raw[first_step + 10] ^= 0xFF;
        fs::write(&p, &raw).unwrap();

        // Even before reopen/repair, EventQuery skips the bad record and reads ev3 & ev4
        let direct = (EventQuery { dir: dir.clone(), from_ms: 0, to_ms: i64::MAX, obj: None, limit: 100 }).run().unwrap();
        assert_eq!(
            direct.iter().map(|e| e.code.as_str()).collect::<Vec<_>>(),
            vec!["ev1", "ev3_kept", "ev4_kept"]
        );

        // Reopening EventLog repairs mid-file corruption WITHOUT truncating ev3/ev4, and appends ev5 cleanly!
        let mut log = EventLog::open(&dir).unwrap();
        log.append(&ev(t + 4, 1, "ev5_after"), t + 4).unwrap();
        let after = log.query(0, i64::MAX, None, 100).unwrap();
        assert_eq!(
            after.iter().map(|e| e.code.as_str()).collect::<Vec<_>>(),
            vec!["ev1", "ev3_kept", "ev4_kept", "ev5_after"]
        );
    }
}
