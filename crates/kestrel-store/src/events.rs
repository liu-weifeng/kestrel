//! 事件日志（设计 §7）：按天一个文件 `ev-<UTC 日序号>.log`，追加写，过期删整个文件。
//!
//! 记录：`u32 体长 | u32 体校验 | 体`。
//! 体：`i64 时间毫秒 | u64 对象 id（0 = 无）| u8 级别 | str 来源 | str 代码 | str 文本`。
//! 事件按**收到的那天**归档，查询时多扫后一天的文件再按事件自己的时间筛。

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use kestrel_proto::wire::{Rd, Wr};

use crate::crc;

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
}

fn day_path(dir: &Path, day: u32) -> PathBuf {
    dir.join(format!("ev-{}.log", day))
}

fn decode(body: &[u8]) -> Option<Event> {
    let mut r = Rd::new(body);
    Some(Event {
        ts_ms: r.i64().ok()?,
        obj: r.u64().ok()?,
        severity: r.u8().ok()?,
        source: r.str().ok()?,
        code: r.str().ok()?,
        text: r.str().ok()?,
    })
}

/// 流式扫描单日事件文件，截掉末尾因崩溃/写满留下的残缺记录，返回完好部分的长度（OT-S13）。
fn scan_and_truncate_day(path: &Path) -> io::Result<u64> {
    let f = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let total = f.metadata()?.len();
    let mut r = BufReader::with_capacity(64 * 1024, &f);
    let mut pos = 0u64;
    let mut hdr = [0u8; 8];
    let mut body = Vec::new();
    while total - pos >= 8 {
        if r.read_exact(&mut hdr).is_err() {
            break;
        }
        let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let want = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        if len > MAX_EVENT_RECORD || total - pos - 8 < len as u64 {
            break;
        }
        body.resize(len, 0);
        if r.read_exact(&mut body).is_err() {
            break;
        }
        if crc::crc32(&body) != want || decode(&body).is_none() {
            break;
        }
        pos += 8 + len as u64;
    }
    drop(r);
    if pos < total {
        f.set_len(pos)?;
    }
    Ok(pos)
}

impl EventLog {
    pub fn open(dir: &Path) -> io::Result<EventLog> {
        Self::open_with_cap(dir, DEFAULT_EVENTS_MAX_DAY_BYTES)
    }

    pub fn open_with_cap(dir: &Path, max_day_bytes: u64) -> io::Result<EventLog> {
        fs::create_dir_all(dir)?;
        // 修复最近两天的文件尾部残缺记录，保证重启后未追加前查询以及同日后续追加均不受残尾影响。
        let mut days = list_days(dir)?;
        days.sort_unstable();
        let tail_start = days.len().saturating_sub(2);
        for d in &days[tail_start..] {
            let _ = scan_and_truncate_day(&day_path(dir, *d))?;
        }
        Ok(EventLog { dir: dir.to_path_buf(), day: 0, day_bytes: 0, max_day_bytes, w: None })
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
            let valid_len = scan_and_truncate_day(&p)?;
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
                fs::remove_file(day_path(&self.dir, day))?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// 磁盘配额告警时淘汰最早一天的历史事件文件（不淘汰 `today`），返回释放字节数（OT-S01）。
    pub fn evict_oldest_day(&mut self, today: u32) -> io::Result<u64> {
        let mut days = list_days(&self.dir)?;
        days.sort_unstable();
        for day in days {
            if day < today && (self.w.is_none() || self.day != day) {
                let p = day_path(&self.dir, day);
                let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                if fs::remove_file(&p).is_ok() {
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
/// 执行期间主线程照常追加：读到残缺的尾巴就停，期间被删掉的过期文件跳过。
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
        // 事件按收到的那天归档，时间戳可能略早于收到时间，所以多看后一天。
        let last = d1.saturating_add(1);
        let mut days: Vec<u32> = list_days(&dir)?.into_iter().filter(|d| *d >= d0 && *d <= last).collect();
        days.sort_unstable();
        let mut out: VecDeque<Event> = VecDeque::with_capacity(cap.min(1024));
        let mut hdr = [0u8; 8];
        let mut body = Vec::new();
        for day in days {
            let f = match File::open(day_path(&dir, day)) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            let total = match f.metadata() {
                Ok(m) => m.len(),
                Err(_) => continue,
            };
            let mut r = BufReader::with_capacity(64 * 1024, f);
            let mut pos = 0u64;
            while total - pos >= 8 {
                if r.read_exact(&mut hdr).is_err() {
                    break;
                }
                let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                let want = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                if len > MAX_EVENT_RECORD || total - pos - 8 < len as u64 {
                    break;
                }
                body.resize(len, 0);
                if r.read_exact(&mut body).is_err() {
                    break;
                }
                if crc::crc32(&body) != want {
                    break;
                }
                pos += 8 + len as u64;
                let ev = match decode(&body) {
                    Some(e) => e,
                    None => continue,
                };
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
        // 跨天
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
        // 范围很大也只看目录里实际有的那几天。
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
        // Append torn garbage to today's log file
        let p = day_path(&dir, day);
        {
            let mut f = OpenOptions::new().append(true).open(&p).unwrap();
            f.write_all(&[0x7f, 0, 0, 0, 0xaa, 0xbb]).unwrap();
        }
        // Reopen and append another event on the SAME day: torn tail must be truncated first!
        let mut log = EventLog::open_with_cap(&dir, 240).unwrap();
        log.append(&ev(t + 5, 1, "after_crash"), t + 5).unwrap();
        let got = log.query(0, i64::MAX, None, 100).unwrap();
        assert_eq!(
            got.iter().map(|e| e.code.as_str()).collect::<Vec<_>>(),
            vec!["before_crash", "after_crash"]
        );
        // Enforce events_max_day_bytes cap
        let mut hit_cap = false;
        for i in 0..20 {
            if log.append(&ev(t + 10 + i, 1, "flood"), t + 10 + i).is_err() {
                hit_cap = true;
                break;
            }
        }
        assert!(hit_cap, "expected events_max_day_bytes cap to reject excess appends");
    }
}
