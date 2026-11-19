//! 事件日志（设计 §7）：按天一个文件 `ev-<UTC 日序号>.log`，追加写，过期删整个文件。
//!
//! 记录：`u32 体长 | u32 体校验 | 体`。
//! 体：`i64 时间毫秒 | u64 对象 id（0 = 无）| u8 级别 | str 来源 | str 代码 | str 文本`。
//! 事件按**收到的那天**归档，查询时多扫后一天的文件再按事件自己的时间筛。

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use kestrel_proto::wire::{Rd, Wr};

use crate::crc;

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

impl EventLog {
    pub fn open(dir: &Path) -> io::Result<EventLog> {
        fs::create_dir_all(dir)?;
        Ok(EventLog { dir: dir.to_path_buf(), day: 0, w: None })
    }

    /// 追加一条。`now` 是收到的时间（秒），决定写进哪天的文件。
    pub fn append(&mut self, ev: &Event, now: u32) -> io::Result<()> {
        let day = now / 86400;
        if self.w.is_none() || self.day != day {
            if let Some(mut old) = self.w.take() {
                old.flush()?;
            }
            let f = OpenOptions::new().create(true).append(true).open(day_path(&self.dir, day))?;
            self.w = Some(BufWriter::new(f));
            self.day = day;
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
        let mut rec = Vec::with_capacity(8 + body.len());
        rec.extend_from_slice(&(body.len() as u32).to_le_bytes());
        rec.extend_from_slice(&crc::crc32(&body).to_le_bytes());
        rec.extend_from_slice(&body);
        match self.w.as_mut() {
            Some(w) => w.write_all(&rec),
            None => Ok(()),
        }
    }

    pub fn flush(&mut self) -> io::Result<()> {
        match self.w.as_mut() {
            Some(w) => w.flush(),
            None => Ok(()),
        }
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
        let mut out = Vec::new();
        if to_ms < from_ms || to_ms < 0 {
            return Ok(out);
        }
        let d0 = (from_ms.max(0) / 86_400_000).min(u32::MAX as i64) as u32;
        let d1 = (to_ms / 86_400_000).min(u32::MAX as i64) as u32;
        // 事件按收到的那天归档，时间戳可能略早于收到时间，所以多看后一天。
        let last = d1.saturating_add(1);
        let mut days: Vec<u32> = list_days(&dir)?.into_iter().filter(|d| *d >= d0 && *d <= last).collect();
        days.sort_unstable();
        for day in days {
            let data = match fs::read(day_path(&dir, day)) {
                Ok(d) => d,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            let mut p = 0usize;
            while data.len() - p >= 8 {
                let len = u32::from_le_bytes([data[p], data[p + 1], data[p + 2], data[p + 3]]) as usize;
                let want = u32::from_le_bytes([data[p + 4], data[p + 5], data[p + 6], data[p + 7]]);
                if data.len() - p - 8 < len {
                    break;
                }
                let body = &data[p + 8..p + 8 + len];
                if crc::crc32(body) != want {
                    break;
                }
                p += 8 + len;
                let ev = match decode(body) {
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
                out.push(ev);
            }
        }
        if out.len() > limit {
            let cut = out.len() - limit;
            out.drain(..cut);
        }
        Ok(out)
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
}
