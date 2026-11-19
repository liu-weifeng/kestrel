//! 聚合单元（设计 §5.1）：聚合层里一个字段在一个桶内的摘要，定长 24 字节。
//!
//! ```text
//! 数值字段：f64 和 | f32 最小 | f32 最大 | u32 个数 | u32 最大值相对桶起点的秒数
//! 状态字段：u64 出现过的状态位图 | u32 最后状态 | u32 变化次数 | u32 个数 | u32 保留
//! ```
//!
//! 两种解释共用同一块存储，由字段类型决定按哪种读。

pub const CELL_SIZE: usize = 24;

#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub struct Cell {
    a: u64,
    b: u32,
    c: u32,
    pub count: u32,
    d: u32,
}

fn to_f32(v: f64) -> f32 {
    if v > f32::MAX as f64 {
        f32::MAX
    } else if v < f32::MIN as f64 {
        f32::MIN
    } else {
        v as f32
    }
}

impl Cell {
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// 并入一个数值点。`off` 是这个点相对桶起点的秒数。
    pub fn add_num(&mut self, v: f64, off: u32) {
        let vf = to_f32(v);
        if self.count == 0 {
            self.a = v.to_bits();
            self.b = vf.to_bits();
            self.c = vf.to_bits();
            self.d = off;
        } else {
            self.a = (f64::from_bits(self.a) + v).to_bits();
            if vf < f32::from_bits(self.b) {
                self.b = vf.to_bits();
            }
            if vf > f32::from_bits(self.c) {
                self.c = vf.to_bits();
                self.d = off;
            }
        }
        self.count = self.count.saturating_add(1);
    }

    /// 并入一个状态点。`changed`：它和上一个点的状态不同。
    pub fn add_state(&mut self, v: u32, changed: bool) {
        if v < 64 {
            self.a |= 1u64 << v;
        }
        self.b = v;
        if changed {
            self.c = self.c.saturating_add(1);
        }
        self.count = self.count.saturating_add(1);
    }

    pub fn sum(&self) -> f64 {
        f64::from_bits(self.a)
    }

    pub fn avg(&self) -> f64 {
        if self.count == 0 {
            f64::NAN
        } else {
            self.sum() / self.count as f64
        }
    }

    pub fn min(&self) -> f64 {
        f32::from_bits(self.b) as f64
    }

    pub fn max(&self) -> f64 {
        f32::from_bits(self.c) as f64
    }

    /// 最大值出现的时刻，相对桶起点的秒数。
    pub fn tmax(&self) -> u32 {
        self.d
    }

    pub fn mask(&self) -> u64 {
        self.a
    }

    pub fn last_state(&self) -> u32 {
        self.b
    }

    pub fn changes(&self) -> u32 {
        self.c
    }

    pub fn encode(&self, out: &mut [u8]) {
        out[0..8].copy_from_slice(&self.a.to_le_bytes());
        out[8..12].copy_from_slice(&self.b.to_le_bytes());
        out[12..16].copy_from_slice(&self.c.to_le_bytes());
        out[16..20].copy_from_slice(&self.count.to_le_bytes());
        out[20..24].copy_from_slice(&self.d.to_le_bytes());
    }

    pub fn decode(b: &[u8]) -> Cell {
        let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let mut a = [0u8; 8];
        a.copy_from_slice(&b[0..8]);
        Cell { a: u64::from_le_bytes(a), b: u32_at(8), c: u32_at(12), count: u32_at(16), d: u32_at(20) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_aggregate() {
        let mut c = Cell::default();
        assert!(c.is_empty());
        c.add_num(2.0, 0);
        c.add_num(8.0, 10);
        c.add_num(5.0, 20);
        assert_eq!(c.count, 3);
        assert_eq!(c.sum(), 15.0);
        assert_eq!(c.avg(), 5.0);
        assert_eq!(c.min(), 2.0);
        assert_eq!(c.max(), 8.0);
        assert_eq!(c.tmax(), 10);
    }

    #[test]
    fn state_aggregate() {
        let mut c = Cell::default();
        c.add_state(1, false);
        c.add_state(1, false);
        c.add_state(3, true);
        assert_eq!(c.mask(), 0b1010);
        assert_eq!(c.last_state(), 3);
        assert_eq!(c.changes(), 1);
        assert_eq!(c.count, 3);
    }

    #[test]
    fn encode_roundtrip() {
        let mut c = Cell::default();
        c.add_num(-1.25, 3);
        c.add_num(1e300, 7);
        let mut buf = [0u8; CELL_SIZE];
        c.encode(&mut buf);
        assert_eq!(Cell::decode(&buf), c);
        assert_eq!(c.max(), f32::MAX as f64);
    }
}
