//! 带级别的日志（ferrostack docs/logging-standard.md §2.1 / §2.2）。
//!
//! 级别由 `KESTREL_LOG`（error / warn / info / debug）控制，默认 info。
//! stderr 由 systemd 接到 journald 时行首加 `<N>` 优先级、不带时间戳；否则带秒级时间戳和级别名。

use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::sync::OnceLock;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error = 3,
    Warn = 4,
    Info = 6,
    Debug = 7,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Info => "INFO",
            Level::Debug => "DEBUG",
        }
    }
}

struct Conf {
    max: Level,
    journal: bool,
}

fn conf() -> &'static Conf {
    static CONF: OnceLock<Conf> = OnceLock::new();
    CONF.get_or_init(|| {
        let max = match std::env::var("KESTREL_LOG").as_deref().map(str::trim) {
            Ok("error") => Level::Error,
            Ok("warn") => Level::Warn,
            Ok("debug") | Ok("trace") => Level::Debug,
            _ => Level::Info,
        };
        Conf { max, journal: stderr_is_journal() }
    })
}

fn stderr_is_journal() -> bool {
    let Ok(v) = std::env::var("JOURNAL_STREAM") else { return false };
    let Some((dev, ino)) = v.split_once(':') else { return false };
    let Ok(md) = std::fs::metadata("/proc/self/fd/2") else { return false };
    dev.parse::<u64>().ok() == Some(md.dev()) && ino.parse::<u64>().ok() == Some(md.ino())
}

pub fn enabled(level: Level) -> bool {
    level <= conf().max
}

/// 整行拼好后一次写出。
pub fn emit(level: Level, args: std::fmt::Arguments<'_>) {
    let line = if conf().journal {
        format!("<{}>{}\n", level as u8, args)
    } else {
        format!("[{}] {} {}\n", crate::server::now_ms() / 1000, level.name(), args)
    };
    let _ = std::io::stderr().lock().write_all(line.as_bytes());
}

macro_rules! log_at {
    ($lvl:expr, $($arg:tt)*) => {
        if $crate::log::enabled($lvl) {
            $crate::log::emit($lvl, format_args!($($arg)*))
        }
    };
}
macro_rules! log_error { ($($arg:tt)*) => { log_at!($crate::log::Level::Error, $($arg)*) }; }
macro_rules! log_warn { ($($arg:tt)*) => { log_at!($crate::log::Level::Warn, $($arg)*) }; }
macro_rules! log_info { ($($arg:tt)*) => { log_at!($crate::log::Level::Info, $($arg)*) }; }
#[allow(unused_macros)]
macro_rules! log_debug { ($($arg:tt)*) => { log_at!($crate::log::Level::Debug, $($arg)*) }; }
