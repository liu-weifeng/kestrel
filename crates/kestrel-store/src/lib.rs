//! kestrel 存储引擎（设计 §4–§7）。
//!
//! - [`seg`]：段存储——多个对象共用的、按时间窗口切分的顺序追加文件。
//! - [`rows`]、[`cell`]：行与聚合单元的字节编码。
//! - [`detect`]、[`burst`]：突发检测与片段文件。
//! - [`events`]：事件日志。
//! - [`registry`]：对象注册表。
//! - [`engine`]：把以上串起来的 [`Store`]。
//!
//! 只用标准库，不开线程，不取系统时间（时间由调用方传入），便于单测。
//! 封存和查询里读写文件的那一半做成了可以交给别的线程执行的任务，线程由调用方开。

pub mod burst;
pub mod cell;
pub mod crc;
pub mod detect;
pub mod diag;
pub mod engine;
pub mod events;
pub mod registry;
pub mod rows;
pub mod seg;
pub mod types;

pub use burst::Segment;
pub use detect::DetectCfg;
pub use engine::{pick_tier, BurstQuery, ClassCfg, Col, EventsQuery, PushError, Series, SeriesQuery, Stats, Store, StoreCfg, StoreError};
pub use events::Event;
pub use registry::{class_of, ObjMeta, ObjState};
pub use rows::TierCfg;
pub use seg::{SealDone, SealJob, SegStats};

#[cfg(test)]
pub(crate) mod testutil {
    use std::path::PathBuf;

    /// 测试用的空目录：系统临时目录下，按进程号和名字区分，已存在则先清掉。
    pub fn tmpdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kestrel-test-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
