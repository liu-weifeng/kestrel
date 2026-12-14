//! kestreld：kestrel 监控服务端（设计 §8）。
//!
//! 接收底层服务推来的数据（默认端口 7410），落盘到数据目录，
//! 并在 HTTP 端口（默认 7411）上提供查询（§9）。单线程 epoll，另有一个只做 `syncfs` 的线程。

#[macro_use]
mod log;

mod auth;
mod config;
mod http;
mod ingest;
mod json;
mod server;
mod tls;

use std::sync::atomic::Ordering;

extern "C" fn on_signal(_sig: libc::c_int) {
    server::STOP.store(true, Ordering::SeqCst);
}

extern "C" fn on_sighup(_sig: libc::c_int) {
    server::RELOAD.store(true, Ordering::SeqCst);
}

fn main() {
    // 库内诊断日志接到本进程的日志（级别、journald 前缀）
    kestrel_store::diag::set_sink(|lv, args| {
        let lv = match lv {
            kestrel_store::diag::Level::Error => crate::log::Level::Error,
            kestrel_store::diag::Level::Warn => crate::log::Level::Warn,
            kestrel_store::diag::Level::Info => crate::log::Level::Info,
        };
        if crate::log::enabled(lv) {
            crate::log::emit(lv, args);
        }
    });
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg = match config::Config::from_args(&args) {
        Ok(Some(c)) => c,
        Ok(None) => {
            print!("{}", config::USAGE);
            return;
        }
        Err(e) => {
            log_error!("{}", e);
            eprint!("{}", config::USAGE);
            std::process::exit(2);
        }
    };
    if let Err(e) = std::fs::create_dir_all(&cfg.data) {
        log_error!("create {}: {}", cfg.data, e);
        std::process::exit(1);
    }
    unsafe {
        let handler = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGINT, handler);
        let hup = on_sighup as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::signal(libc::SIGHUP, hup);
    }
    let mut srv = match server::Server::new(cfg) {
        Ok(s) => s,
        Err(e) => {
            log_error!("{}", e);
            std::process::exit(1);
        }
    };
    if let Err(e) = srv.run() {
        log_error!("{}", e);
        std::process::exit(1);
    }
}
