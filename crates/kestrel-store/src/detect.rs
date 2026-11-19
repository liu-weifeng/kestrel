//! 突发检测器（设计 §6.2）：每个数值字段一个，在线，每个点常数时间。
//!
//! 维护指数加权的均值 m 与平均绝对偏差 d。偏离分 `z = |x − m| / max(d, rel_floor × |m|)`；
//! `|x − m|` 小于字段的突发下限时记 0。成段（何时开始、何时结束）由 Store 按对象来做。

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DetectCfg {
    /// 基线窗口，单位是点数。
    pub window: u32,
    /// 触发阈值；突发期间用 k/2 判断是否还在继续。
    pub k: f64,
    /// 相对下限：偏差的标尺至少是 `rel_floor × |均值|`。
    pub rel_floor: f64,
    /// 连续这么多个平静的点后突发结束。
    pub quiet: u32,
    /// 片段里带上触发前的这么多个点。
    pub pre: u32,
    /// 突发最长这么多个点，超过强制结束并重置基线。
    pub max_len: u32,
}

impl Default for DetectCfg {
    fn default() -> DetectCfg {
        DetectCfg { window: 60, k: 8.0, rel_floor: 0.02, quiet: 6, pre: 12, max_len: 360 }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Detector {
    mean: f64,
    dev: f64,
    n: u32,
}

impl Detector {
    /// 这个点相对当前基线的偏离分。基线还没攒够半个窗口时恒为 0。
    pub fn score(&self, x: f64, floor: f64, cfg: &DetectCfg) -> f64 {
        if self.n == 0 || self.n < cfg.window / 2 {
            return 0.0;
        }
        let diff = (x - self.mean).abs();
        if diff < floor {
            return 0.0;
        }
        let scale = self.dev.max(cfg.rel_floor * self.mean.abs()).max(1e-12);
        diff / scale
    }

    /// 把这个点并进基线。`slow`：突发期间，按 1/8 的速度更新。
    pub fn update(&mut self, x: f64, cfg: &DetectCfg, slow: bool) {
        if self.n == 0 {
            self.mean = x;
            self.dev = 0.0;
            self.n = 1;
            return;
        }
        let mut alpha = 2.0 / (cfg.window as f64 + 1.0);
        // 刚开始时用算术平均，收敛更快。
        let warm = 1.0 / (self.n as f64 + 1.0);
        if warm > alpha {
            alpha = warm;
        }
        if slow {
            alpha /= 8.0;
        }
        let diff = (x - self.mean).abs();
        self.dev += alpha * (diff - self.dev);
        self.mean += alpha * (x - self.mean);
        self.n = self.n.saturating_add(1);
    }

    /// 把基线挪到当前值（突发被强制结束时用：认定是水平变化）。
    pub fn reset_to(&mut self, x: f64) {
        self.mean = x;
    }

    pub fn mean(&self) -> f64 {
        self.mean
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn warm(values: &[f64]) -> Detector {
        let cfg = DetectCfg::default();
        let mut d = Detector::default();
        // 至少 60 个点，超过半个窗口（30 个点）才开始打分。
        for _ in 0..60 {
            for v in values {
                d.update(*v, &cfg, false);
            }
        }
        d
    }

    #[test]
    fn no_score_before_warmup() {
        let cfg = DetectCfg::default();
        let mut d = Detector::default();
        for _ in 0..10 {
            d.update(1.0, &cfg, false);
        }
        assert_eq!(d.score(1000.0, 0.0, &cfg), 0.0);
    }

    #[test]
    fn spike_scores_high_noise_scores_low() {
        let cfg = DetectCfg::default();
        let d = warm(&[48.0, 52.0, 50.0, 49.0, 51.0]);
        assert!(d.score(53.0, 0.0, &cfg) < cfg.k);
        assert!(d.score(95.0, 0.0, &cfg) >= cfg.k);
    }

    #[test]
    fn floor_suppresses_small_absolute_changes() {
        let cfg = DetectCfg::default();
        let d = warm(&[0.0]);
        assert!(d.score(0.5, 0.0, &cfg) >= cfg.k);
        assert_eq!(d.score(0.5, 10.0, &cfg), 0.0);
        assert!(d.score(50.0, 10.0, &cfg) >= cfg.k);
    }

    #[test]
    fn slow_update_keeps_baseline_during_burst() {
        let cfg = DetectCfg::default();
        let mut fast = warm(&[10.0]);
        let mut slow = fast;
        for _ in 0..10 {
            fast.update(100.0, &cfg, false);
            slow.update(100.0, &cfg, true);
        }
        assert!(slow.mean() < fast.mean());
        assert!(slow.mean() < 20.0);
    }
}
