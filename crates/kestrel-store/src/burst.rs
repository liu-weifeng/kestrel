//! 突发片段文件（设计 §6.2）：每对象一个 `<id>.burst`，追加写。
//!
//! 记录：`u32 魔数 | u32 体长 | u32 体校验 | 体`。
//! 体：`起 | 止 | 步长 | 行数 | 字段数`（各 u32）`| u64 触发字段位图 | f32 峰值分 | u32 峰值时刻 |`
//! 行数 ×（u32 时间 + 字段数 × f64）。
//!
//! 文件超限或有过期片段时整体重写一次，按重要度留下最值得留的。
//! 上限和保留期都可以设成 0（不限 / 永久）；两个都是 0 时文件只追加、从不重写。

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;

use crate::crc;

const SEG_MAGIC: u32 = 0x5453_5242; // "BRST"
const BODY_FIXED: usize = 36;

#[derive(Clone, Debug, PartialEq)]
pub struct Segment {
    pub t_start: u32,
    pub t_end: u32,
    pub step: u32,
    /// 哪些字段触发了（位 i = 第 i 个字段）。
    pub mask: u64,
    /// 峰值偏离分。
    pub score: f32,
    pub peak_t: u32,
    pub nfields: usize,
    /// 这一段的原始整行。
    pub rows: Vec<(u32, Vec<f64>)>,
}

impl Segment {
    pub fn encoded_len(&self) -> usize {
        12 + BODY_FIXED + self.rows.len() * (4 + 8 * self.nfields)
    }

    fn encode(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(self.encoded_len());
        body.extend_from_slice(&self.t_start.to_le_bytes());
        body.extend_from_slice(&self.t_end.to_le_bytes());
        body.extend_from_slice(&self.step.to_le_bytes());
        body.extend_from_slice(&(self.rows.len() as u32).to_le_bytes());
        body.extend_from_slice(&(self.nfields as u32).to_le_bytes());
        body.extend_from_slice(&self.mask.to_le_bytes());
        body.extend_from_slice(&self.score.to_le_bytes());
        body.extend_from_slice(&self.peak_t.to_le_bytes());
        for (t, vals) in &self.rows {
            body.extend_from_slice(&t.to_le_bytes());
            for i in 0..self.nfields {
                let v = vals.get(i).copied().unwrap_or(f64::NAN);
                body.extend_from_slice(&v.to_le_bytes());
            }
        }
        let mut out = Vec::with_capacity(12 + body.len());
        out.extend_from_slice(&SEG_MAGIC.to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&crc::crc32(&body).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    /// 重要度：峰值分随年龄按半衰期衰减。
    pub fn importance(&self, now: u32, half_life: u32) -> f64 {
        let age = now.saturating_sub(self.t_end) as f64;
        let hl = half_life.max(1) as f64;
        self.score as f64 * 0.5f64.powf(age / hl)
    }
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn decode_body(b: &[u8]) -> Option<Segment> {
    if b.len() < BODY_FIXED {
        return None;
    }
    let nrows = u32_at(b, 12) as usize;
    let nfields = u32_at(b, 16) as usize;
    if nfields == 0 || nfields > 64 {
        return None;
    }
    let row_len = 4 + 8 * nfields;
    if b.len() != BODY_FIXED + nrows.checked_mul(row_len)? {
        return None;
    }
    let mut m = [0u8; 8];
    m.copy_from_slice(&b[20..28]);
    let mut rows = Vec::with_capacity(nrows);
    let mut p = BODY_FIXED;
    for _ in 0..nrows {
        let t = u32_at(b, p);
        let mut vals = Vec::with_capacity(nfields);
        for i in 0..nfields {
            let mut a = [0u8; 8];
            a.copy_from_slice(&b[p + 4 + 8 * i..p + 12 + 8 * i]);
            vals.push(f64::from_le_bytes(a));
        }
        rows.push((t, vals));
        p += row_len;
    }
    Some(Segment {
        t_start: u32_at(b, 0),
        t_end: u32_at(b, 4),
        step: u32_at(b, 8),
        mask: u64::from_le_bytes(m),
        score: f32::from_bits(u32_at(b, 28)),
        peak_t: u32_at(b, 32),
        nfields,
        rows,
    })
}

pub fn append(path: &Path, seg: &Segment) -> io::Result<()> {
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    f.write_all(&seg.encode())
}

/// 读出文件里所有完好的片段。文件不存在返回空；遇到残缺的尾巴就停。
pub fn read_all(path: &Path) -> io::Result<Vec<Segment>> {
    let data = match fs::read(path) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    let mut p = 0usize;
    while data.len() - p >= 12 {
        if u32_at(&data, p) != SEG_MAGIC {
            break;
        }
        let len = u32_at(&data, p + 4) as usize;
        if data.len() - p - 12 < len {
            break;
        }
        let body = &data[p + 12..p + 12 + len];
        if crc::crc32(body) != u32_at(&data, p + 8) {
            break;
        }
        match decode_body(body) {
            Some(s) => out.push(s),
            None => break,
        }
        p += 12 + len;
    }
    Ok(out)
}

/// 与 `[from, to]` 有交叠的片段，按文件里的顺序。只读每个片段的头，不相交的整个跳过，
/// 所以文件很大（永久保留）时查一小段时间也不用把它读完。文件不存在返回空；遇到残缺的尾巴就停。
pub fn read_range(path: &Path, from: u32, to: u32) -> io::Result<Vec<Segment>> {
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let total = f.metadata()?.len();
    let mut out = Vec::new();
    let mut pos = 0u64;
    // 记录头 12 字节 + 体的前 8 字节（起、止）。
    let mut hdr = [0u8; 20];
    while total - pos >= 12 + BODY_FIXED as u64 {
        f.read_exact_at(&mut hdr, pos)?;
        if u32_at(&hdr, 0) != SEG_MAGIC {
            break;
        }
        let len = u32_at(&hdr, 4) as u64;
        if len < BODY_FIXED as u64 || total - pos - 12 < len {
            break;
        }
        let (t_start, t_end) = (u32_at(&hdr, 12), u32_at(&hdr, 16));
        if t_end >= from && t_start <= to {
            let mut body = vec![0u8; len as usize];
            f.read_exact_at(&mut body, pos + 12)?;
            if crc::crc32(&body) != u32_at(&hdr, 8) {
                break;
            }
            match decode_body(&body) {
                Some(s) => out.push(s),
                None => break,
            }
        }
        pos += 12 + len;
    }
    Ok(out)
}

/// 文件超过 `max_bytes` 或有片段过期（结束时间早于 `now - keep`）时重写：
/// 丢掉过期的；超限时剩下的按重要度从高到低留到 `max_bytes` 的 3/4。返回是否重写了。
/// `max_bytes` 为 0 表示不设上限，`keep` 为 0 表示不过期。
pub fn compact(path: &Path, max_bytes: u64, keep: u32, half_life: u32, now: u32) -> io::Result<bool> {
    let size = match fs::metadata(path) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let over = max_bytes > 0 && size > max_bytes;
    if !over && keep == 0 {
        return Ok(false);
    }
    let segs = read_all(path)?;
    let total = segs.len();
    let mut live: Vec<Segment> =
        segs.into_iter().filter(|s| keep == 0 || s.t_end.saturating_add(keep) >= now).collect();
    if !over && live.len() == total {
        return Ok(false);
    }
    let mut kept = Vec::new();
    if over {
        live.sort_by(|a, b| {
            b.importance(now, half_life)
                .partial_cmp(&a.importance(now, half_life))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let budget = max_bytes / 4 * 3;
        let mut used = 0u64;
        for s in live {
            let len = s.encoded_len() as u64;
            if used + len > budget {
                continue;
            }
            used += len;
            kept.push(s);
        }
    } else {
        kept = live;
    }
    kept.sort_by_key(|s| s.t_start);
    let tmp = path.with_extension("burst.tmp");
    let mut buf = Vec::new();
    for s in &kept {
        buf.extend_from_slice(&s.encode());
    }
    fs::write(&tmp, &buf)?;
    fs::rename(&tmp, path)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::tmpdir;

    fn seg(t: u32, score: f32, rows: usize) -> Segment {
        Segment {
            t_start: t,
            t_end: t + 10 * rows as u32,
            step: 10,
            mask: 0b10,
            score,
            peak_t: t + 10,
            nfields: 2,
            rows: (0..rows).map(|i| (t + 10 * i as u32, vec![i as f64, 2.0])).collect(),
        }
    }

    #[test]
    fn append_and_read_back() {
        let dir = tmpdir("burst-rw");
        let path = dir.join("1.burst");
        assert!(read_all(&path).unwrap().is_empty());
        let a = seg(1_700_000_000, 12.0, 5);
        let b = seg(1_700_001_000, 30.0, 3);
        append(&path, &a).unwrap();
        append(&path, &b).unwrap();
        assert_eq!(read_all(&path).unwrap(), vec![a.clone(), b]);
        assert_eq!(std::fs::metadata(&path).unwrap().len() as usize, a.encoded_len() + seg(0, 0.0, 3).encoded_len());
    }

    #[test]
    fn torn_tail_is_dropped() {
        let dir = tmpdir("burst-torn");
        let path = dir.join("1.burst");
        let a = seg(1_700_000_000, 12.0, 5);
        append(&path, &a).unwrap();
        append(&path, &seg(1_700_001_000, 30.0, 3)).unwrap();
        let len = std::fs::metadata(&path).unwrap().len();
        let f = OpenOptions::new().write(true).open(&path).unwrap();
        f.set_len(len - 5).unwrap();
        assert_eq!(read_all(&path).unwrap(), vec![a]);
    }

    #[test]
    fn compact_keeps_the_most_important() {
        let dir = tmpdir("burst-compact");
        let path = dir.join("1.burst");
        let now = 1_700_100_000;
        let one = seg(0, 0.0, 4).encoded_len() as u64;
        // 5 个一样大的片段，分数各不相同；上限定成放得下 4 个，重写后留 3 个（3/4）。
        for (i, score) in [10.0f32, 50.0, 20.0, 40.0, 30.0].iter().enumerate() {
            append(&path, &seg(1_700_000_000 + 1000 * i as u32, *score, 4)).unwrap();
        }
        assert!(compact(&path, one * 4, 86400 * 365, 86400 * 30, now).unwrap());
        let left = read_all(&path).unwrap();
        let scores: Vec<f32> = left.iter().map(|s| s.score).collect();
        assert_eq!(scores, vec![50.0, 40.0, 30.0]);
        // 没超限、没过期：不动。
        assert!(!compact(&path, one * 4, 86400 * 365, 86400 * 30, now).unwrap());
        // 全部过期：清空。
        assert!(compact(&path, one * 4, 10, 86400 * 30, now).unwrap());
        assert!(read_all(&path).unwrap().is_empty());
    }

    #[test]
    fn zero_means_no_cap_and_no_expiry() {
        let dir = tmpdir("burst-forever");
        let path = dir.join("1.burst");
        let now = 1_900_000_000; // 片段都是 6 年前的
        for i in 0..5u32 {
            append(&path, &seg(1_700_000_000 + 1000 * i, 10.0 + i as f32, 4)).unwrap();
        }
        // 不限大小、永久：从不重写
        assert!(!compact(&path, 0, 0, 86400 * 30, now).unwrap());
        assert_eq!(read_all(&path).unwrap().len(), 5);
        // 有上限、永久：只按大小淘汰，再老也不因为年龄丢
        let one = seg(0, 0.0, 4).encoded_len() as u64;
        assert!(compact(&path, one * 4, 0, 86400 * 30, now).unwrap());
        assert_eq!(read_all(&path).unwrap().len(), 3);
        // 不限大小、有保留期：过期的丢掉，不过期的全留
        append(&path, &seg(now - 100, 1.0, 4)).unwrap();
        assert!(compact(&path, 0, 86400, 86400 * 30, now).unwrap());
        let left = read_all(&path).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].t_start, now - 100);
    }

    #[test]
    fn read_range_skips_segments_outside_the_range() {
        let dir = tmpdir("burst-range");
        let path = dir.join("1.burst");
        assert!(read_range(&path, 0, u32::MAX).unwrap().is_empty());
        let segs: Vec<Segment> = (0..4u32).map(|i| seg(1_700_000_000 + 1000 * i, 10.0, 3 + i as usize)).collect();
        for s in &segs {
            append(&path, s).unwrap();
        }
        assert_eq!(read_range(&path, 0, u32::MAX).unwrap(), segs);
        // 第 1 个片段是 [+1000, +1040]
        assert_eq!(read_range(&path, 1_700_001_040, 1_700_001_999).unwrap(), vec![segs[1].clone()]);
        assert!(read_range(&path, 1_700_001_041, 1_700_001_999).unwrap().is_empty());
        assert_eq!(read_range(&path, 1_700_002_000, u32::MAX).unwrap(), segs[2..].to_vec());
        // 残缺的尾巴：前面完好的照常读出
        let len = std::fs::metadata(&path).unwrap().len();
        OpenOptions::new().write(true).open(&path).unwrap().set_len(len - 5).unwrap();
        assert_eq!(read_range(&path, 0, u32::MAX).unwrap(), segs[..3].to_vec());
    }
}
