//! 行的字节编码（设计 §5.1）。段存储（[`crate::seg`]）只认「前 4 字节是时间的定长行」，
//! 行里的内容由这里编解码。块和段各自带校验，行本身不带。
//!
//! ```text
//! 原始行： u32 时间 | u32 保留 | 字段数 × f64                    （空值用 NaN）
//! 聚合行： u32 桶起点 | u32 保留 | u32 桶内最后一点的时间 | u32 保留 | 字段数 × 24 字节单元
//! 快照行： u32 写入时间 | u32 层数 | 层数 ×（u32 步长 | u32 保留 | 聚合行）
//! ```

use crate::cell::{Cell, CELL_SIZE};

pub const RAW_HDR: usize = 8;
pub const AGG_HDR: usize = 16;

/// 配置里的一个聚合层：步长（秒）与保留的桶数。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TierCfg {
    pub step: u32,
    pub slots: u32,
}

impl TierCfg {
    /// 这一层保留的时长（秒）。
    pub fn span(&self) -> u64 {
        self.step as u64 * self.slots as u64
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

pub fn raw_size(nfields: usize) -> usize {
    RAW_HDR + 8 * nfields
}

pub fn agg_size(nfields: usize) -> usize {
    AGG_HDR + CELL_SIZE * nfields
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

/// 行的时间（前 4 字节）。
pub fn row_ts(row: &[u8]) -> u32 {
    u32_at(row, 0)
}

pub fn encode_raw(ts: u32, values: &[f64], nfields: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(&ts.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]);
    for i in 0..nfields {
        let v = values.get(i).copied().unwrap_or(f64::NAN);
        out.extend_from_slice(&v.to_le_bytes());
    }
}

/// `row` 的长度必须是 `raw_size(nfields)`。
pub fn decode_raw(row: &[u8], nfields: usize) -> (u32, Vec<f64>) {
    let mut vals = Vec::with_capacity(nfields);
    for f in 0..nfields {
        let p = RAW_HDR + 8 * f;
        let mut a = [0u8; 8];
        a.copy_from_slice(&row[p..p + 8]);
        vals.push(f64::from_le_bytes(a));
    }
    (u32_at(row, 0), vals)
}

pub fn encode_agg(r: &AggRow, nfields: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(&r.t.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&r.t_last.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]);
    let mut buf = [0u8; CELL_SIZE];
    for i in 0..nfields {
        let c = r.cells.get(i).copied().unwrap_or_default();
        c.encode(&mut buf);
        out.extend_from_slice(&buf);
    }
}

/// `row` 的长度必须是 `agg_size(nfields)`。
pub fn decode_agg(row: &[u8], nfields: usize) -> AggRow {
    let mut cells = Vec::with_capacity(nfields);
    for f in 0..nfields {
        let p = AGG_HDR + CELL_SIZE * f;
        cells.push(Cell::decode(&row[p..p + CELL_SIZE]));
    }
    AggRow { t: u32_at(row, 0), t_last: u32_at(row, 8), cells }
}

/// 快照：各聚合层正在累积的桶，一个对象一行（§5.5）。`tiers` 是 `(步长, 桶)`。
pub fn encode_snapshot(now: u32, tiers: &[(u32, AggRow)], nfields: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(&now.to_le_bytes());
    out.extend_from_slice(&(tiers.len() as u32).to_le_bytes());
    for (step, row) in tiers {
        out.extend_from_slice(&step.to_le_bytes());
        out.extend_from_slice(&[0u8; 4]);
        encode_agg(row, nfields, out);
    }
}

/// 解不开（长度对不上）返回空。
pub fn decode_snapshot(row: &[u8], nfields: usize) -> Vec<(u32, AggRow)> {
    let mut out = Vec::new();
    if row.len() < 8 {
        return out;
    }
    let n = u32_at(row, 4) as usize;
    let each = 8 + agg_size(nfields);
    if row.len() != 8 + n * each {
        return out;
    }
    for i in 0..n {
        let p = 8 + i * each;
        out.push((u32_at(row, p), decode_agg(&row[p + 8..p + each], nfields)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_roundtrip() {
        let mut b = Vec::new();
        encode_raw(1_700_000_000, &[1.5, f64::NAN], 3, &mut b);
        assert_eq!(b.len(), raw_size(3));
        assert_eq!(row_ts(&b), 1_700_000_000);
        let (ts, vals) = decode_raw(&b, 3);
        assert_eq!(ts, 1_700_000_000);
        assert_eq!(vals[0], 1.5);
        assert!(vals[1].is_nan() && vals[2].is_nan());
    }

    #[test]
    fn agg_and_snapshot_roundtrip() {
        let mut c = Cell::default();
        c.add_num(3.0, 5);
        let row = AggRow { t: 1_700_000_040, t_last: 1_700_000_090, cells: vec![c, Cell::default()] };
        let mut b = Vec::new();
        encode_agg(&row, 2, &mut b);
        assert_eq!(b.len(), agg_size(2));
        assert_eq!(decode_agg(&b, 2), row);

        let mut s = Vec::new();
        encode_snapshot(1_700_000_100, &[(60, row.clone()), (300, row.clone())], 2, &mut s);
        assert_eq!(s.len() % 8, 0);
        assert_eq!(row_ts(&s), 1_700_000_100);
        assert_eq!(decode_snapshot(&s, 2), vec![(60, row.clone()), (300, row)]);
        assert!(decode_snapshot(&s[..s.len() - 1], 2).is_empty());
    }
}
