//! 每对象一个的分层环形文件（设计 §5.1）。
//!
//! ```text
//! [0, 4096)   文件头
//! 第 0 层     槽数 × 原始行： u32 时间 | u32 校验 | 字段数 × f64
//! 第 1.. 层   槽数 × 聚合行： u32 桶起点 | u32 校验 | u32 桶内最后一点的时间 | u32 保留 | 字段数 × 单元
//! ```
//!
//! 时间 `t` 的行在本层第 `(t / 步长) mod 槽数` 槽。行里自带时间，读时核对；
//! 对不上或校验不对的行当作不存在。文件头建好后不再改。

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt;
use std::path::Path;

use crate::cell::{Cell, CELL_SIZE};
use crate::crc;

pub const HEADER_SIZE: u64 = 4096;
pub const RAW_HDR: usize = 8;
pub const AGG_HDR: usize = 16;
const FILE_MAGIC: &[u8; 8] = b"KSTLTS01";
const FILE_VERSION: u32 = 1;
const MAX_TIERS: usize = 16;

/// 配置里的一层：步长（秒）与槽数。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TierCfg {
    pub step: u32,
    pub slots: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TierLayout {
    pub step: u32,
    pub slots: u32,
    pub offset: u64,
    pub row_size: u32,
}

impl TierLayout {
    /// 这一层能覆盖的时长（秒）。
    pub fn span(&self) -> u64 {
        self.step as u64 * self.slots as u64
    }

    fn row_off(&self, slot_index: u64) -> u64 {
        self.offset + (slot_index % self.slots as u64) * self.row_size as u64
    }
}

/// 一个文件的布局。`tiers[0]` 是原始层，其余是聚合层，从细到粗。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    pub nfields: usize,
    pub tiers: Vec<TierLayout>,
}

fn page_up(v: u64) -> u64 {
    (v + 4095) & !4095
}

impl Layout {
    pub fn new(nfields: usize, raw: TierCfg, aggs: &[TierCfg]) -> Layout {
        let mut tiers = Vec::with_capacity(1 + aggs.len());
        let mut off = HEADER_SIZE;
        let raw_row = (RAW_HDR + 8 * nfields) as u32;
        tiers.push(TierLayout { step: raw.step, slots: raw.slots, offset: off, row_size: raw_row });
        off = page_up(off + raw_row as u64 * raw.slots as u64);
        let agg_row = (AGG_HDR + CELL_SIZE * nfields) as u32;
        for a in aggs {
            tiers.push(TierLayout { step: a.step, slots: a.slots, offset: off, row_size: agg_row });
            off = page_up(off + agg_row as u64 * a.slots as u64);
        }
        Layout { nfields, tiers }
    }

    pub fn file_size(&self) -> u64 {
        match self.tiers.last() {
            Some(t) => page_up(t.offset + t.row_size as u64 * t.slots as u64),
            None => HEADER_SIZE,
        }
    }

    pub fn raw(&self) -> &TierLayout {
        &self.tiers[0]
    }
}

/// 聚合层的一行。
#[derive(Clone, Debug, PartialEq)]
pub struct AggRow {
    /// 桶起点。
    pub t: u32,
    /// 并进这个桶的最后一个原始点的时间（恢复时据此续上，§5.5）。
    pub t_last: u32,
    pub cells: Vec<Cell>,
}

fn row_crc(row: &[u8]) -> u32 {
    !crc::update(crc::update(!0, &row[0..4]), &row[8..])
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn u64_at(b: &[u8], i: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[i..i + 8]);
    u64::from_le_bytes(a)
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

/// 新建文件：写文件头，把长度设到位（稀疏）。已存在则失败。
pub fn create(path: &Path, layout: &Layout, fingerprint: u64) -> io::Result<File> {
    if layout.tiers.is_empty() || layout.tiers.len() > MAX_TIERS {
        return Err(bad("bad tier count"));
    }
    let file = OpenOptions::new().read(true).write(true).create_new(true).open(path)?;
    let mut h = vec![0u8; HEADER_SIZE as usize];
    h[0..8].copy_from_slice(FILE_MAGIC);
    h[8..12].copy_from_slice(&FILE_VERSION.to_le_bytes());
    h[12..20].copy_from_slice(&fingerprint.to_le_bytes());
    h[20..24].copy_from_slice(&(layout.nfields as u32).to_le_bytes());
    h[24..28].copy_from_slice(&(layout.tiers.len() as u32).to_le_bytes());
    let mut p = 32;
    for t in &layout.tiers {
        h[p..p + 4].copy_from_slice(&t.step.to_le_bytes());
        h[p + 4..p + 8].copy_from_slice(&t.slots.to_le_bytes());
        h[p + 8..p + 16].copy_from_slice(&t.offset.to_le_bytes());
        h[p + 16..p + 20].copy_from_slice(&t.row_size.to_le_bytes());
        p += 24;
    }
    let c = crc::crc32(&h[0..4092]);
    h[4092..4096].copy_from_slice(&c.to_le_bytes());
    file.set_len(layout.file_size())?;
    file.write_all_at(&h, 0)?;
    Ok(file)
}

/// 打开已有文件，返回 `(文件, 布局, 指标集指纹)`。
pub fn open(path: &Path, write: bool) -> io::Result<(File, Layout, u64)> {
    let file = OpenOptions::new().read(true).write(write).open(path)?;
    let mut h = vec![0u8; HEADER_SIZE as usize];
    file.read_exact_at(&mut h, 0)?;
    if &h[0..8] != FILE_MAGIC {
        return Err(bad("not a kestrel ts file"));
    }
    if u32_at(&h, 4092) != crc::crc32(&h[0..4092]) {
        return Err(bad("ts file header checksum mismatch"));
    }
    if u32_at(&h, 8) != FILE_VERSION {
        return Err(bad("unsupported ts file version"));
    }
    let fingerprint = u64_at(&h, 12);
    let nfields = u32_at(&h, 20) as usize;
    let ntiers = u32_at(&h, 24) as usize;
    if nfields == 0 || nfields > 64 || ntiers == 0 || ntiers > MAX_TIERS {
        return Err(bad("ts file header out of range"));
    }
    let mut tiers = Vec::with_capacity(ntiers);
    let mut p = 32;
    for i in 0..ntiers {
        let t = TierLayout {
            step: u32_at(&h, p),
            slots: u32_at(&h, p + 4),
            offset: u64_at(&h, p + 8),
            row_size: u32_at(&h, p + 16),
        };
        let want = if i == 0 { RAW_HDR + 8 * nfields } else { AGG_HDR + CELL_SIZE * nfields };
        if t.step == 0 || t.slots == 0 || t.row_size as usize != want || t.offset < HEADER_SIZE {
            return Err(bad("ts file tier out of range"));
        }
        tiers.push(t);
        p += 24;
    }
    Ok((file, Layout { nfields, tiers }, fingerprint))
}

pub fn write_raw(file: &File, layout: &Layout, ts: u32, values: &[f64]) -> io::Result<()> {
    let tier = &layout.tiers[0];
    let mut row = vec![0u8; tier.row_size as usize];
    row[0..4].copy_from_slice(&ts.to_le_bytes());
    for (i, v) in values.iter().enumerate().take(layout.nfields) {
        let p = RAW_HDR + 8 * i;
        row[p..p + 8].copy_from_slice(&v.to_le_bytes());
    }
    let c = row_crc(&row);
    row[4..8].copy_from_slice(&c.to_le_bytes());
    file.write_all_at(&row, tier.row_off((ts / tier.step) as u64))
}

pub fn write_agg(file: &File, layout: &Layout, tier_idx: usize, r: &AggRow) -> io::Result<()> {
    let tier = &layout.tiers[tier_idx];
    let mut row = vec![0u8; tier.row_size as usize];
    row[0..4].copy_from_slice(&r.t.to_le_bytes());
    row[8..12].copy_from_slice(&r.t_last.to_le_bytes());
    for (i, c) in r.cells.iter().enumerate().take(layout.nfields) {
        let p = AGG_HDR + CELL_SIZE * i;
        c.encode(&mut row[p..p + CELL_SIZE]);
    }
    let c = row_crc(&row);
    row[4..8].copy_from_slice(&c.to_le_bytes());
    file.write_all_at(&row, tier.row_off((r.t / tier.step) as u64))
}

/// 读出覆盖 `[from, to]` 的那些槽，返回 `(字节, 第一个槽的序号, 槽数)`。
/// 范围比整个环还长时只取最新的一圈。
fn read_slots(file: &File, tier: &TierLayout, from: u32, to: u32) -> io::Result<(Vec<u8>, u64, usize)> {
    if to < from {
        return Ok((Vec::new(), 0, 0));
    }
    let s1 = (to / tier.step) as u64;
    let mut s0 = (from / tier.step) as u64;
    if s1 - s0 + 1 > tier.slots as u64 {
        s0 = s1 + 1 - tier.slots as u64;
    }
    let n = (s1 - s0 + 1) as usize;
    let rs = tier.row_size as usize;
    let mut buf = vec![0u8; n * rs];
    let first = s0 % tier.slots as u64;
    let run1 = n.min((tier.slots as u64 - first) as usize);
    file.read_exact_at(&mut buf[..run1 * rs], tier.offset + first * rs as u64)?;
    if n > run1 {
        file.read_exact_at(&mut buf[run1 * rs..], tier.offset)?;
    }
    Ok((buf, s0, n))
}

/// 原始层里 `from <= t <= to` 的有效行，按时间升序。
pub fn read_raw(file: &File, layout: &Layout, from: u32, to: u32) -> io::Result<Vec<(u32, Vec<f64>)>> {
    let tier = &layout.tiers[0];
    let (buf, s0, n) = read_slots(file, tier, from, to)?;
    let rs = tier.row_size as usize;
    let mut out = Vec::new();
    for i in 0..n {
        let row = &buf[i * rs..(i + 1) * rs];
        let ts = u32_at(row, 0);
        let expect = (s0 + i as u64) * tier.step as u64;
        if ts == 0 || ts as u64 != expect || ts < from || ts > to {
            continue;
        }
        if u32_at(row, 4) != row_crc(row) {
            continue;
        }
        let mut vals = Vec::with_capacity(layout.nfields);
        for f in 0..layout.nfields {
            vals.push(f64::from_bits(u64_at(row, RAW_HDR + 8 * f)));
        }
        out.push((ts, vals));
    }
    Ok(out)
}

/// 聚合层里桶起点在 `[from 所在的桶, to 所在的桶]` 之间的有效行，按时间升序。
pub fn read_agg(file: &File, layout: &Layout, tier_idx: usize, from: u32, to: u32) -> io::Result<Vec<AggRow>> {
    let tier = &layout.tiers[tier_idx];
    let (buf, s0, n) = read_slots(file, tier, from, to)?;
    let rs = tier.row_size as usize;
    let mut out = Vec::new();
    for i in 0..n {
        let row = &buf[i * rs..(i + 1) * rs];
        let t = u32_at(row, 0);
        let expect = (s0 + i as u64) * tier.step as u64;
        if t == 0 || t as u64 != expect {
            continue;
        }
        if u32_at(row, 4) != row_crc(row) {
            continue;
        }
        let mut cells = Vec::with_capacity(layout.nfields);
        for f in 0..layout.nfields {
            let p = AGG_HDR + CELL_SIZE * f;
            cells.push(Cell::decode(&row[p..p + CELL_SIZE]));
        }
        out.push(AggRow { t, t_last: u32_at(row, 8), cells });
    }
    Ok(out)
}

/// 从 `now` 往回找原始层里最新的一行，返回它的时间。整个环都没有有效行返回 `None`。
pub fn find_last_raw(file: &File, layout: &Layout, now: u32) -> io::Result<Option<u32>> {
    let tier = &layout.tiers[0];
    let mut t = now - now % tier.step;
    let mut remaining = tier.slots as u64;
    while remaining > 0 && t > 0 {
        let n = remaining.min(64) as u32;
        let from = t.saturating_sub((n - 1) * tier.step);
        let rows = read_raw(file, layout, from, t)?;
        if let Some((ts, _)) = rows.last() {
            return Ok(Some(*ts));
        }
        if from < tier.step {
            break;
        }
        t = from - tier.step;
        remaining -= n as u64;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::tmpdir;

    fn layout() -> Layout {
        Layout::new(
            2,
            TierCfg { step: 10, slots: 8 },
            &[TierCfg { step: 60, slots: 4 }, TierCfg { step: 300, slots: 4 }],
        )
    }

    /// 10 的倍数（原始层步长），不是 60 的倍数。
    const T0: u32 = 1_700_000_000;

    #[test]
    fn header_roundtrip() {
        let dir = tmpdir("tsfile-header");
        let path = dir.join("a.ts");
        let l = layout();
        create(&path, &l, 0xabcd).unwrap();
        let (_f, l2, fp) = open(&path, false).unwrap();
        assert_eq!(l2, l);
        assert_eq!(fp, 0xabcd);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), l.file_size());
        assert!(create(&path, &l, 1).is_err());
    }

    #[test]
    fn raw_write_read_and_wrap() {
        let dir = tmpdir("tsfile-raw");
        let path = dir.join("a.ts");
        let l = layout();
        let f = create(&path, &l, 1).unwrap();
        // 写 12 个点，环只有 8 槽，最老的 4 个被覆盖。
        for i in 0..12u32 {
            write_raw(&f, &l, T0 + i * 10, &[i as f64, f64::NAN]).unwrap();
        }
        let rows = read_raw(&f, &l, T0, T0 + 110).unwrap();
        assert_eq!(rows.len(), 8);
        assert_eq!(rows[0].0, T0 + 40);
        assert_eq!(rows[7].0, T0 + 110);
        assert_eq!(rows[7].1[0], 11.0);
        assert!(rows[7].1[1].is_nan());
        // 只要中间一段
        let rows = read_raw(&f, &l, T0 + 60, T0 + 80).unwrap();
        assert_eq!(rows.iter().map(|r| r.0).collect::<Vec<_>>(), vec![T0 + 60, T0 + 70, T0 + 80]);
        assert_eq!(find_last_raw(&f, &l, T0 + 150).unwrap(), Some(T0 + 110));
        // 最新的行已经比整个环的跨度还老：视为没有。
        assert_eq!(find_last_raw(&f, &l, T0 + 500).unwrap(), None);
    }

    #[test]
    fn stale_lap_is_ignored() {
        let dir = tmpdir("tsfile-stale");
        let path = dir.join("a.ts");
        let l = layout();
        let f = create(&path, &l, 1).unwrap();
        write_raw(&f, &l, T0, &[1.0, 2.0]).unwrap();
        // 同一个槽在下一圈的时间：行里的时间对不上，读不到。
        let rows = read_raw(&f, &l, T0 + 80, T0 + 80).unwrap();
        assert!(rows.is_empty());
        assert_eq!(find_last_raw(&f, &l, T0 + 10_000).unwrap(), None);
    }

    #[test]
    fn agg_write_read() {
        let dir = tmpdir("tsfile-agg");
        let path = dir.join("a.ts");
        let l = layout();
        let f = create(&path, &l, 1).unwrap();
        let b = T0 - T0 % 60;
        let mut c = Cell::default();
        c.add_num(3.0, 5);
        let row = AggRow { t: b, t_last: b + 50, cells: vec![c, Cell::default()] };
        write_agg(&f, &l, 1, &row).unwrap();
        let got = read_agg(&f, &l, 1, b + 7, b + 7).unwrap();
        assert_eq!(got, vec![row]);
        assert!(read_agg(&f, &l, 2, b, b).unwrap().is_empty());
    }

    #[test]
    fn corrupt_row_is_skipped() {
        let dir = tmpdir("tsfile-corrupt");
        let path = dir.join("a.ts");
        let l = layout();
        let f = create(&path, &l, 1).unwrap();
        write_raw(&f, &l, T0, &[1.0, 2.0]).unwrap();
        let off = l.tiers[0].offset + ((T0 / 10) as u64 % 8) * l.tiers[0].row_size as u64;
        f.write_all_at(&[0xff], off + 9).unwrap();
        assert!(read_raw(&f, &l, T0, T0).unwrap().is_empty());
    }
}
