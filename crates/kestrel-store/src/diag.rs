//! 库内诊断日志出口（ferrostack docs/logging-standard.md §2.1）。
//!
//! 库不直接写 stderr：宿主进程启动时用 [`set_sink`] 接到自己的日志（级别、journald 前缀、限频由宿主负责）。
//! 未设置时（例如经 C 接口被其他进程加载）退化为整行一次写到 stderr，行首带库名和级别。

use std::io::Write;
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Error,
    Warn,
    Info,
}

/// 宿主提供的日志函数。
pub type Sink = fn(Level, std::fmt::Arguments<'_>);

static SINK: OnceLock<Sink> = OnceLock::new();

/// 设置日志出口；只能设置一次，重复设置返回 false。
pub fn set_sink(f: Sink) -> bool {
    SINK.set(f).is_ok()
}

pub(crate) fn emit(level: Level, args: std::fmt::Arguments<'_>) {
    if let Some(f) = SINK.get() {
        f(level, args);
        return;
    }
    let name = match level {
        Level::Error => "error",
        Level::Warn => "warning",
        Level::Info => "info",
    };
    let line = format!("kestrel-store: {name}: {args}\n");
    let _ = std::io::stderr().lock().write_all(line.as_bytes());
}
