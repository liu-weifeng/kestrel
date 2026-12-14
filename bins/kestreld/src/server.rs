//! 主循环（设计 §8）：一个线程用 epoll 处理接入连接、查询连接和定时任务。
//!
//! 落盘与确认（§3.4）：每 `flush_interval` 把 Store 写进文件，记下此刻每条接入连接
//! 已收到的序号，交给同步线程做 `syncfs`；同步线程做完用 eventfd 通知，主循环再按
//! 记下的序号回 ACK。`syncfs` 期间主循环照常收数。
//!
//! 封存（§5.1）：主循环只负责取任务和登记结果，读写文件在封存线程里做，同一时间只有一个任务。
//!
//! 查询（§8、§9）：要读文件的查询由主循环向 Store 取一个计划，交给查询线程读文件、拼结果；
//! 这条连接在此期间挂起（不再登记可读事件），结果回来后由主循环发出去。主循环自己不为查询读盘。

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::net::TcpListener;
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use kestrel_proto::{errcode, split_frame, Frame, MAX_FRAME};
use kestrel_store::{SealDone, SealJob, Store};

use crate::auth::AuthStore;
use crate::config::{Config, TlsMode};
use crate::http::{self, Reply, ServerInfo};
use crate::ingest::{self, IngestState, Session};
use crate::tls::{self, ConnStream, ReadOutcome};

/// 收到 SIGTERM / SIGINT 后置位，主循环看到就收尾退出。
pub static STOP: AtomicBool = AtomicBool::new(false);
/// 收到 SIGHUP 后置位，主循环立即热重载 `tokens_dir` 并断开被吊销的连接（OT-S26）。
pub static RELOAD: AtomicBool = AtomicBool::new(false);
/// 同步线程最近一次 `syncfs` 是否失败。
static SYNC_FAILED: AtomicBool = AtomicBool::new(false);

const TOKEN_INGEST: u64 = 0;
const TOKEN_HTTP: u64 = 1;
const TOKEN_SYNC: u64 = 2;
const TOKEN_SEAL: u64 = 3;
const TOKEN_QUERY: u64 = 4;
/// 连接的 token = (代号 << 32) | (槽位 + TOKEN_BASE)。
const TOKEN_BASE: u64 = 16;

const EV_IN: u32 = (libc::EPOLLIN | libc::EPOLLRDHUP) as u32;
const EV_OUT: u32 = libc::EPOLLOUT as u32;
const EV_ERR: u32 = (libc::EPOLLERR | libc::EPOLLHUP) as u32;

/// 查询连接多久没动静就断开（秒）。
const HTTP_IDLE: u32 = 30;
/// 尚未完成 HELLO 握手的接入连接的超时上限（秒，OT-S03）。
pub const HELLO_TIMEOUT: u32 = 10;
/// 尚未完成 HELLO 握手前允许的最大帧长（16 KiB，OT-S03）。
pub const MAX_HELLO_FRAME: usize = 16 * 1024;
/// 为 HTTP 查询独立预留的连接槽位数，避免 7410 接入洪泛饿死 7411 查询（OT-S03）。
pub const HTTP_RESERVED_CONNS: usize = 256;
/// 会话记忆保留多久（秒）。
const SESSION_KEEP: u32 = 3600;
/// 交给查询线程、还没答完的请求最多这么多，再来的直接回 503。
const MAX_QUERY_QUEUE: usize = 256;
/// 发不出去的输出积到这么多就断开这条连接。
const MAX_WBUF: usize = 64 << 20;

/// 判断是否允许接收一条新连接（OT-S03：HTTP 拥有独立槽位，接入连接受扣减预留后的上限约束）。
pub fn can_accept_conn(is_http: bool, n_ingest: usize, n_http: usize, max_conns: usize) -> bool {
    if is_http {
        n_http < HTTP_RESERVED_CONNS
    } else {
        let ingest_cap = if max_conns > HTTP_RESERVED_CONNS {
            max_conns - HTTP_RESERVED_CONNS
        } else {
            max_conns
        };
        n_ingest < ingest_cap
    }
}

/// 校验 HELLO 完成前的入站缓冲，超过 16 KiB 或帧头声明非法长度立即报错断开（OT-S03）。
pub fn check_pre_hello_buf(buf: &[u8]) -> Result<(), &'static str> {
    if buf.len() >= 4 {
        let flen = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if flen == 0 || flen > MAX_HELLO_FRAME {
            return Err("pre-HELLO frame exceeds 16 KiB");
        }
    }
    if buf.len() > MAX_HELLO_FRAME + 4 {
        return Err("pre-HELLO buffer exceeds 16 KiB");
    }
    Ok(())
}

pub fn now_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i64,
        Err(_) => 0,
    }
}

fn cvt(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

struct Epoll {
    fd: RawFd,
}

impl Epoll {
    fn new() -> io::Result<Epoll> {
        let fd = cvt(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })?;
        Ok(Epoll { fd })
    }

    fn ctl(&self, op: libc::c_int, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
        let mut ev = libc::epoll_event { events, u64: token };
        cvt(unsafe { libc::epoll_ctl(self.fd, op, fd, &mut ev) })?;
        Ok(())
    }

    fn add(&self, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
        self.ctl(libc::EPOLL_CTL_ADD, fd, events, token)
    }

    fn modify(&self, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
        self.ctl(libc::EPOLL_CTL_MOD, fd, events, token)
    }

    /// 等事件，最多 `timeout_ms` 毫秒。被信号打断返回 0。
    fn wait(&self, evs: &mut [libc::epoll_event], timeout_ms: i32) -> io::Result<usize> {
        let n = unsafe { libc::epoll_wait(self.fd, evs.as_mut_ptr(), evs.len() as libc::c_int, timeout_ms) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                return Ok(0);
            }
            return Err(e);
        }
        Ok(n as usize)
    }
}

fn token_of(gen: u32, idx: usize) -> u64 {
    ((gen as u64) << 32) | (idx as u64 + TOKEN_BASE)
}

enum ConnKind {
    Ingest(IngestState),
    Http,
}

struct Conn {
    gen: u32,
    stream: ConnStream,
    peer: String,
    rbuf: Vec<u8>,
    wbuf: Vec<u8>,
    wpos: usize,
    /// 当前是否向 epoll 登记了可写事件。
    want_out: bool,
    /// 输出发完后断开。
    close_after_write: bool,
    accepted_at: u32,
    last_io: u32,
    /// 查询连接：请求已经交给查询线程、还在等结果（记的是收到请求的时刻）。
    pending: Option<Instant>,
    kind: ConnKind,
}

/// 一次落盘时记下的：这条连接此刻已收到的序号。
struct AckMark {
    idx: usize,
    gen: u32,
    session_key: (String, u64),
    seq: u64,
}

pub struct Server {
    cfg: Config,
    auth: AuthStore,
    tls_cfg: Option<Arc<rustls::ServerConfig>>,
    store: Store,
    ep: Epoll,
    ingest_l: TcpListener,
    http_l: TcpListener,
    conns: Vec<Option<Conn>>,
    free: Vec<usize>,
    next_gen: u32,
    sessions: HashMap<(String, u64), Session>,
    sync_tx: Sender<()>,
    sync_efd: RawFd,
    /// 同步线程正在做的那一次落盘对应的确认标记；`None` = 空闲。
    in_sync: Option<Vec<AckMark>>,
    /// 这次同步完成后可以删掉的旧日志（已被封存的新段取代）。
    sync_superseded: Vec<std::path::PathBuf>,
    last_flush: u32,
    last_tick: u32,
    last_reap: u32,
    last_tick_mono: Instant,
    started: u32,
    frames: u64,
    acks: u64,
    sync_errors: u64,
    n_ingest: usize,
    n_http: usize,
    flush_ms_last: u64,
    flush_ms_max: u64,
    sync_started: Option<Instant>,
    sync_ms_last: u64,
    sync_ms_max: u64,
    tick_ms_max: u64,
    seal_tx: Sender<SealJob>,
    seal_rx: Receiver<SealDone>,
    seal_efd: RawFd,
    seal_busy: bool,
    seal_ms_last: u64,
    seal_ms_max: u64,
    query_tx: Sender<(u64, http::Job)>,
    query_rx: Receiver<(u64, http::Finish)>,
    query_efd: RawFd,
    queries_async: u64,
    queries_pending: usize,
    query_ms_last: u64,
    query_ms_max: u64,
    http_main_ms_max: u64,
}

fn spawn_syncer(dir: File, efd: RawFd) -> io::Result<Sender<()>> {
    let (tx, rx) = mpsc::channel::<()>();
    thread::Builder::new().name("kestrel-sync".to_string()).spawn(move || {
        while rx.recv().is_ok() {
            let rc = unsafe { libc::syncfs(dir.as_raw_fd()) };
            SYNC_FAILED.store(rc != 0, Ordering::SeqCst);
            let one: u64 = 1;
            unsafe {
                libc::write(efd, &one as *const u64 as *const libc::c_void, 8);
            }
        }
    })?;
    Ok(tx)
}

/// 封存线程：收任务、执行、把结果送回并用 eventfd 叫醒主循环。
fn spawn_sealer(efd: RawFd) -> io::Result<(Sender<SealJob>, Receiver<SealDone>)> {
    let (job_tx, job_rx) = mpsc::channel::<SealJob>();
    let (done_tx, done_rx) = mpsc::channel::<SealDone>();
    thread::Builder::new().name("kestrel-seal".to_string()).spawn(move || {
        while let Ok(job) = job_rx.recv() {
            if done_tx.send(job.run()).is_err() {
                break;
            }
            let one: u64 = 1;
            unsafe {
                libc::write(efd, &one as *const u64 as *const libc::c_void, 8);
            }
        }
    })?;
    Ok((job_tx, done_rx))
}

/// 查询线程：`n` 个线程从同一个队列取任务，结果连同连接的 token 送回并用 eventfd 叫醒主循环。
fn spawn_queriers(n: usize, efd: RawFd) -> io::Result<(Sender<(u64, http::Job)>, Receiver<(u64, http::Finish)>)> {
    let (job_tx, job_rx) = mpsc::channel::<(u64, http::Job)>();
    let job_rx = Arc::new(Mutex::new(job_rx));
    let (done_tx, done_rx) = mpsc::channel::<(u64, http::Finish)>();
    for i in 0..n.max(1) {
        let job_rx = job_rx.clone();
        let done_tx = done_tx.clone();
        thread::Builder::new().name(format!("kestrel-query-{}", i)).spawn(move || loop {
            // 锁只在等任务时拿着，执行任务时已经放开。
            let next = match job_rx.lock() {
                Ok(rx) => rx.recv(),
                Err(_) => break,
            };
            let (token, job) = match next {
                Ok(x) => x,
                Err(_) => break,
            };
            // 任务里出了意外也要给这条连接一个答复，线程不能少。
            let fin = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)) {
                Ok(f) => f,
                Err(_) => {
                    let f: http::Finish = Box::new(|_: &Store| http::fail(500, "query failed"));
                    f
                }
            };
            if done_tx.send((token, fin)).is_err() {
                break;
            }
            let one: u64 = 1;
            unsafe {
                libc::write(efd, &one as *const u64 as *const libc::c_void, 8);
            }
        })?;
    }
    Ok((job_tx, done_rx))
}

fn statvfs_free_bytes(dir: &std::path::Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let cpath = CString::new(dir.as_os_str().as_bytes()).ok()?;
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(cpath.as_ptr(), &mut st) != 0 {
            return None;
        }
        let frsize = if st.f_frsize > 0 { st.f_frsize as u64 } else { st.f_bsize as u64 };
        Some((st.f_bavail as u64).saturating_mul(frsize))
    }
}

impl Server {
    pub fn new(cfg: Config) -> Result<Server, String> {
        cfg.validate()?;
        let tls_cfg = if cfg.tls_mode != TlsMode::Off {
            let cert = cfg.tls_cert.as_deref().ok_or_else(|| "missing tls_cert".to_string())?;
            let key = cfg.tls_key.as_deref().ok_or_else(|| "missing tls_key".to_string())?;
            Some(tls::load_server_config(cert, key)?)
        } else {
            None
        };
        let auth = AuthStore::from_config(&cfg);
        let now = (now_ms() / 1000) as u32;
        let mut store = Store::open(std::path::Path::new(&cfg.data), cfg.store.clone(), now)
            .map_err(|e| format!("open store at {}: {}", cfg.data, e))?;
        store.set_free_space_fn(statvfs_free_bytes, now);
        let ingest_l = TcpListener::bind(&cfg.listen).map_err(|e| format!("listen {}: {}", cfg.listen, e))?;
        let http_l = TcpListener::bind(&cfg.http).map_err(|e| format!("listen {}: {}", cfg.http, e))?;
        let io_err = |e: io::Error| format!("setup: {}", e);
        ingest_l.set_nonblocking(true).map_err(io_err)?;
        http_l.set_nonblocking(true).map_err(io_err)?;
        let ep = Epoll::new().map_err(io_err)?;
        ep.add(ingest_l.as_raw_fd(), libc::EPOLLIN as u32, TOKEN_INGEST).map_err(io_err)?;
        ep.add(http_l.as_raw_fd(), libc::EPOLLIN as u32, TOKEN_HTTP).map_err(io_err)?;
        let sync_efd = cvt(unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) }).map_err(io_err)?;
        ep.add(sync_efd, libc::EPOLLIN as u32, TOKEN_SYNC).map_err(io_err)?;
        let dir = File::open(&cfg.data).map_err(io_err)?;
        let sync_tx = spawn_syncer(dir, sync_efd).map_err(io_err)?;
        let seal_efd = cvt(unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) }).map_err(io_err)?;
        ep.add(seal_efd, libc::EPOLLIN as u32, TOKEN_SEAL).map_err(io_err)?;
        let (seal_tx, seal_rx) = spawn_sealer(seal_efd).map_err(io_err)?;
        let query_efd = cvt(unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) }).map_err(io_err)?;
        ep.add(query_efd, libc::EPOLLIN as u32, TOKEN_QUERY).map_err(io_err)?;
        let (query_tx, query_rx) = spawn_queriers(cfg.query_threads, query_efd).map_err(io_err)?;
        Ok(Server {
            cfg,
            auth,
            tls_cfg,
            store,
            ep,
            ingest_l,
            http_l,
            conns: Vec::new(),
            free: Vec::new(),
            next_gen: 1,
            sessions: HashMap::new(),
            sync_tx,
            sync_efd,
            in_sync: None,
            sync_superseded: Vec::new(),
            last_flush: now,
            last_tick: now,
            last_reap: now,
            last_tick_mono: Instant::now(),
            started: now,
            frames: 0,
            acks: 0,
            sync_errors: 0,
            n_ingest: 0,
            n_http: 0,
            flush_ms_last: 0,
            flush_ms_max: 0,
            sync_started: None,
            sync_ms_last: 0,
            sync_ms_max: 0,
            tick_ms_max: 0,
            seal_tx,
            seal_rx,
            seal_efd,
            seal_busy: false,
            seal_ms_last: 0,
            seal_ms_max: 0,
            query_tx,
            query_rx,
            query_efd,
            queries_async: 0,
            queries_pending: 0,
            query_ms_last: 0,
            query_ms_max: 0,
            http_main_ms_max: 0,
        })
    }

    #[cfg(test)]
    pub fn local_addrs(&self) -> io::Result<(std::net::SocketAddr, std::net::SocketAddr)> {
        Ok((self.ingest_l.local_addr()?, self.http_l.local_addr()?))
    }

    pub fn run(&mut self) -> io::Result<()> {
        self.run_until(&STOP, &RELOAD)
    }

    pub fn run_until(&mut self, stop: &AtomicBool, reload: &AtomicBool) -> io::Result<()> {
        let mut evs = vec![libc::epoll_event { events: 0, u64: 0 }; 256];
        log_info!(
            "kestreld up: data={} ingest={} http={} tls={:?} objects={}",
            self.cfg.data,
            self.cfg.listen,
            self.cfg.http,
            self.cfg.tls_mode,
            self.store.objects().count()
        );
        while !stop.load(Ordering::SeqCst) {
            let n = self.ep.wait(&mut evs, 200)?;
            let now = (now_ms() / 1000) as u32;
            for ev in evs.iter().take(n) {
                let ev = *ev;
                let token = ev.u64;
                let flags = ev.events;
                match token {
                    TOKEN_INGEST => self.accept(false, now),
                    TOKEN_HTTP => self.accept(true, now),
                    TOKEN_SYNC => self.sync_done(),
                    TOKEN_SEAL => self.seal_done(),
                    TOKEN_QUERY => self.query_done(now),
                    t => self.conn_event(t, flags, now),
                }
            }
            self.timers(now, reload);
        }
        log_info!("stopping: flushing");
        let now = (now_ms() / 1000) as u32;
        if let Err(e) = self.store.close(now) {
            log_error!("final flush failed: {}", e);
        }
        // 收尾时直接在这里同步，不经同步线程。
        if let Ok(dir) = File::open(&self.cfg.data) {
            unsafe {
                libc::syncfs(dir.as_raw_fd());
            }
        }
        Ok(())
    }

    fn accept(&mut self, is_http: bool, now: u32) {
        loop {
            let res = if is_http { self.http_l.accept() } else { self.ingest_l.accept() };
            let (stream, addr) = match res {
                Ok(x) => x,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    log_rl!(crate::log::Level::Warn, "accept: {}", e);
                    return;
                }
            };
            if !can_accept_conn(is_http, self.n_ingest, self.n_http, self.cfg.max_conns) {
                log_rl!(crate::log::Level::Warn, "too many {} connections, dropping {}", if is_http { "http" } else { "ingest" }, addr);
                continue;
            }
            if stream.set_nonblocking(true).is_err() {
                continue;
            }
            stream.set_nodelay(true).ok();
            let conn_stream = if is_http {
                ConnStream::plain(stream)
            } else {
                match self.cfg.tls_mode {
                    TlsMode::Off => ConnStream::plain(stream),
                    TlsMode::Optional => ConnStream::pending_detect(stream),
                    TlsMode::Required => match self.tls_cfg.as_ref() {
                        Some(tls_cfg) => match ConnStream::tls(stream, tls_cfg) {
                            Ok(s) => s,
                            Err(e) => {
                                log_rl!(crate::log::Level::Warn, "tls accept {}: {}", addr, e);
                                continue;
                            }
                        },
                        None => {
                            log_rl!(crate::log::Level::Warn, "tls required but missing config, dropping {}", addr);
                            continue;
                        }
                    },
                }
            };
            let idx = match self.free.pop() {
                Some(i) => i,
                None => {
                    self.conns.push(None);
                    self.conns.len() - 1
                }
            };
            if is_http {
                self.n_http += 1;
            } else {
                self.n_ingest += 1;
            }
            let gen = self.next_gen;
            self.next_gen = self.next_gen.wrapping_add(1).max(1);
            let token = ((gen as u64) << 32) | (idx as u64 + TOKEN_BASE);
            if let Err(e) = self.ep.add(conn_stream.as_raw_fd(), EV_IN, token) {
                log_warn!("epoll add: {}", e);
                self.free.push(idx);
                if is_http {
                    self.n_http -= 1;
                } else {
                    self.n_ingest -= 1;
                }
                continue;
            }
            self.conns[idx] = Some(Conn {
                gen,
                stream: conn_stream,
                peer: addr.to_string(),
                rbuf: Vec::new(),
                wbuf: Vec::new(),
                wpos: 0,
                want_out: false,
                close_after_write: false,
                accepted_at: now,
                last_io: now,
                pending: None,
                kind: if is_http { ConnKind::Http } else { ConnKind::Ingest(IngestState::default()) },
            });
        }
    }

    fn conn_event(&mut self, token: u64, flags: u32, now: u32) {
        let slot = token & 0xffff_ffff;
        if slot < TOKEN_BASE {
            return;
        }
        let idx = (slot - TOKEN_BASE) as usize;
        let gen = (token >> 32) as u32;
        let current = matches!(self.conns.get(idx), Some(Some(c)) if c.gen == gen);
        if !current {
            return;
        }
        let mut close = false;
        if flags & (EV_IN | EV_ERR) != 0 {
            close = self.read_conn(idx, now);
        }
        // 对端已经关了写方向也先把答复发一次（查询客户端可能发完请求就半关）。
        if self.pump_out(idx) {
            close = true;
        }
        if close {
            self.close_conn(idx);
        }
    }

    fn server_info(&self) -> ServerInfo {
        ServerInfo {
            started: self.started,
            ingest_conns: self.n_ingest,
            http_conns: self.n_http,
            frames: self.frames,
            acks: self.acks,
            sync_errors: self.sync_errors,
            sessions: self.sessions.len(),
            flush_ms_last: self.flush_ms_last,
            flush_ms_max: self.flush_ms_max,
            sync_ms_last: self.sync_ms_last,
            sync_ms_max: self.sync_ms_max,
            tick_ms_max: self.tick_ms_max,
            seal_ms_last: self.seal_ms_last,
            seal_ms_max: self.seal_ms_max,
            queries_async: self.queries_async,
            queries_pending: self.queries_pending,
            query_ms_last: self.query_ms_last,
            query_ms_max: self.query_ms_max,
            http_main_ms_max: self.http_main_ms_max,
        }
    }

    /// 读入并处理。返回 `true` 表示这条连接该关了。
    fn read_conn(&mut self, idx: usize, now: u32) -> bool {
        let info = self.server_info();
        let conn = match self.conns[idx].as_mut() {
            Some(c) => c,
            None => return true,
        };
        conn.last_io = now;
        let pre_hello = matches!(&conn.kind, ConnKind::Ingest(st) if !st.hello);
        let eof = match conn.stream.read_into(
            &mut conn.rbuf,
            pre_hello,
            MAX_HELLO_FRAME,
            self.tls_cfg.as_ref(),
            &conn.peer,
        ) {
            ReadOutcome::Ok { eof } => eof,
            ReadOutcome::CloseNow => return true,
        };

        let Conn { rbuf, wbuf, kind, close_after_write, peer, pending, gen, stream, .. } = conn;
        if pending.is_some() {
            // 挂起期间没有登记可读事件，能到这里只可能是连接出错或被对端重置。
            return true;
        }
        if *close_after_write {
            // 已经决定断开，剩下的输入不再处理。
            rbuf.clear();
            return eof;
        }
        match kind {
            ConnKind::Ingest(st) => {
                let mut used = 0usize;
                loop {
                    if !st.hello {
                        if let Err(msg) = check_pre_hello_buf(&rbuf[used..]) {
                            log_warn!("ingest {}: {}", peer, msg);
                            Frame::Error { code: errcode::BAD_FRAME, reference: 0, msg: msg.to_string() }.encode(wbuf);
                            *close_after_write = true;
                            used = rbuf.len();
                            break;
                        }
                    }
                    match split_frame(&rbuf[used..]) {
                        Ok(Some((ty, payload, n))) => {
                            used += n;
                            self.frames += 1;
                            let r = ingest::handle(
                                &mut self.store,
                                &mut self.sessions,
                                &self.cfg,
                                &self.auth,
                                st,
                                ty,
                                payload,
                                now,
                                now_ms(),
                                wbuf,
                            );
                            if let Err(msg) = r {
                                log_warn!("ingest {}: {}", peer, msg);
                                *close_after_write = true;
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            log_rl!(crate::log::Level::Warn, "ingest {}: {}", peer, e);
                            *close_after_write = true;
                            break;
                        }
                    }
                }
                rbuf.drain(..used);
                if rbuf.len() > MAX_FRAME + 4 {
                    return true;
                }
            }
            ConnKind::Http => match http::parse_request(rbuf) {
                Ok(Some(req)) => {
                    rbuf.clear();
                    let began = Instant::now();
                    let mut parked = false;
                    match http::handle(&mut self.store, &info, &req, now) {
                        Reply::Now(resp) => wbuf.extend_from_slice(&resp),
                        Reply::Later(job) => {
                            let token = token_of(*gen, idx);
                            if self.queries_pending >= MAX_QUERY_QUEUE {
                                wbuf.extend_from_slice(&http::fail(503, "too many queries in flight"));
                            } else if self.query_tx.send((token, job)).is_ok() {
                                self.queries_async += 1;
                                self.queries_pending += 1;
                                parked = true;
                            } else {
                                wbuf.extend_from_slice(&http::fail(500, "query threads are gone"));
                            }
                        }
                    }
                    let ms = began.elapsed().as_millis() as u64;
                    self.http_main_ms_max = self.http_main_ms_max.max(ms);
                    if parked {
                        // 等结果期间不看这条连接的输入（对端半关也不理），只留出错 / 挂断的通知。
                        *pending = Some(began);
                        if self.ep.modify(stream.as_raw_fd(), 0, token_of(*gen, idx)).is_err() {
                            return true;
                        }
                        return false;
                    }
                    *close_after_write = true;
                }
                Ok(None) => {}
                Err(msg) => {
                    let body = format!("{{\"error\":\"{}\"}}", msg);
                    wbuf.extend_from_slice(&http::response(400, &body));
                    rbuf.clear();
                    *close_after_write = true;
                }
            },
        }
        eof
    }

    /// 把待发的输出尽量发出去，并按是否还有剩余调整 epoll 登记。返回 `true` 表示该关了。
    fn pump_out(&mut self, idx: usize) -> bool {
        let conn = match self.conns[idx].as_mut() {
            Some(c) => c,
            None => return true,
        };
        if conn.stream.flush_out(&conn.wbuf, &mut conn.wpos, conn.close_after_write).is_err() {
            return true;
        }
        let wbuf_empty = conn.wpos >= conn.wbuf.len();
        if wbuf_empty {
            conn.wbuf.clear();
            conn.wpos = 0;
        } else if conn.wbuf.len() - conn.wpos > MAX_WBUF {
            return true;
        }
        let drained = wbuf_empty && !conn.stream.wants_write();
        if drained && conn.close_after_write {
            return true;
        }
        if conn.want_out == drained {
            // 登记状态要变：还有剩余（或 TLS 待发握手/密文）就要可写事件，发完了就不要。
            let token = ((conn.gen as u64) << 32) | (idx as u64 + TOKEN_BASE);
            let events = if drained { EV_IN } else { EV_IN | EV_OUT };
            if self.ep.modify(conn.stream.as_raw_fd(), events, token).is_err() {
                return true;
            }
            conn.want_out = !drained;
        }
        false
    }

    fn close_conn(&mut self, idx: usize) {
        if let Some(conn) = self.conns[idx].take() {
            match conn.kind {
                ConnKind::Http => self.n_http = self.n_http.saturating_sub(1),
                ConnKind::Ingest(_) => self.n_ingest = self.n_ingest.saturating_sub(1),
            }
            if let ConnKind::Ingest(st) = &conn.kind {
                if st.hello {
                    let skey = st.session_key();
                    if let Some(s) = self.sessions.get_mut(&skey) {
                        s.recv_seq = s.recv_seq.max(st.recv_seq);
                    }
                    log_info!("ingest {} ({}@{}) closed: {} objects, {} rows", conn.peer, st.source, st.host, st.objects.len(), st.rows);
                }
            }
            // 关闭描述符会让内核自动把它从 epoll 里拿掉。
            drop(conn);
            self.free.push(idx);
        }
    }

    /// 同步线程做完了一次 `syncfs`：按那次落盘时记下的序号回 ACK。
    fn sync_done(&mut self) {
        let mut v: u64 = 0;
        unsafe {
            libc::read(self.sync_efd, &mut v as *mut u64 as *mut libc::c_void, 8);
        }
        if let Some(t) = self.sync_started.take() {
            self.sync_ms_last = t.elapsed().as_millis() as u64;
            self.sync_ms_max = self.sync_ms_max.max(self.sync_ms_last);
        }
        let marks = match self.in_sync.take() {
            Some(m) => m,
            None => return,
        };
        let superseded = std::mem::take(&mut self.sync_superseded);
        if SYNC_FAILED.load(Ordering::SeqCst) {
            self.sync_errors += 1;
            self.store.restore_superseded(superseded);
            log_error!("syncfs failed; not acknowledging this round");
            return;
        }
        // 新段已经落盘，被它取代的旧日志现在可以删了（同步扣减增量磁盘记账，OT-S01）。
        self.store.delete_superseded(&superseded);
        for m in marks {
            if let Some(s) = self.sessions.get_mut(&m.session_key) {
                s.acked = s.acked.max(m.seq);
            }
            let mut send = false;
            if let Some(Some(conn)) = self.conns.get_mut(m.idx) {
                if conn.gen == m.gen && !conn.close_after_write {
                    Frame::Ack { seq: m.seq }.encode(&mut conn.wbuf);
                    send = true;
                }
            }
            if send {
                self.acks += 1;
                if self.pump_out(m.idx) {
                    self.close_conn(m.idx);
                }
            }
        }
    }

    /// 封存线程做完了一个任务：登记结果。
    fn seal_done(&mut self) {
        let mut v: u64 = 0;
        unsafe {
            libc::read(self.seal_efd, &mut v as *mut u64 as *mut libc::c_void, 8);
        }
        while let Ok(done) = self.seal_rx.try_recv() {
            self.seal_ms_last = done.elapsed_ms;
            self.seal_ms_max = self.seal_ms_max.max(done.elapsed_ms);
            if let Err(e) = self.store.finish_seal(done) {
                log_error!("seal failed: {}", e);
            }
            self.seal_busy = false;
        }
    }

    /// 查询线程答完了若干请求：做收尾，把响应挂到各自的连接上发出去。
    fn query_done(&mut self, now: u32) {
        let mut v: u64 = 0;
        unsafe {
            libc::read(self.query_efd, &mut v as *mut u64 as *mut libc::c_void, 8);
        }
        while let Ok((token, fin)) = self.query_rx.try_recv() {
            self.queries_pending = self.queries_pending.saturating_sub(1);
            let slot = token & 0xffff_ffff;
            if slot < TOKEN_BASE {
                continue;
            }
            let idx = (slot - TOKEN_BASE) as usize;
            let gen = (token >> 32) as u32;
            // 连接可能已经没了（对端断开、等太久被回收），那就不用收尾了。
            let waiting = matches!(self.conns.get(idx), Some(Some(c)) if c.gen == gen && c.pending.is_some());
            if !waiting {
                continue;
            }
            let began = Instant::now();
            let resp = fin(&self.store);
            self.http_main_ms_max = self.http_main_ms_max.max(began.elapsed().as_millis() as u64);
            if let Some(Some(conn)) = self.conns.get_mut(idx) {
                if let Some(t) = conn.pending.take() {
                    self.query_ms_last = t.elapsed().as_millis() as u64;
                    self.query_ms_max = self.query_ms_max.max(self.query_ms_last);
                }
                conn.wbuf.extend_from_slice(&resp);
                conn.close_after_write = true;
                conn.last_io = now;
            }
            if self.pump_out(idx) {
                self.close_conn(idx);
            }
        }
    }

    fn reload_tokens(&mut self, force: bool) {
        if !self.auth.reload_if_changed(force) {
            return;
        }
        let mut revoked = Vec::new();
        for (idx, slot) in self.conns.iter().enumerate() {
            if let Some(conn) = slot {
                if let ConnKind::Ingest(st) = &conn.kind {
                    if st.hello {
                        let active = st
                            .principal
                            .as_ref()
                            .map(|p| self.auth.is_active(p, st.auth_gen))
                            .unwrap_or(false);
                        if !active {
                            log_warn!(
                                "revoking ingest connection {} ({}@{}): principal token removed or changed",
                                conn.peer,
                                st.source,
                                st.host
                            );
                            revoked.push(idx);
                        }
                    }
                }
            }
        }
        for idx in revoked {
            self.close_conn(idx);
        }
    }

    fn timers(&mut self, now: u32, reload: &AtomicBool) {
        if reload.swap(false, Ordering::SeqCst) {
            self.reload_tokens(true);
        }
        if now != self.last_reap {
            self.last_reap = now;
            self.reap_idle(now);
        }
        if now.saturating_sub(self.last_tick) >= 5 {
            let wall_delta = now.saturating_sub(self.last_tick) as u64;
            let mono_delta = self.last_tick_mono.elapsed().as_secs();
            if wall_delta > mono_delta.saturating_add(3600) {
                log_warn!(
                    "wall-clock jumped +{}s while monotonic elapsed {}s (OT-S04)",
                    wall_delta,
                    mono_delta
                );
            }
            self.last_tick = now;
            self.last_tick_mono = Instant::now();
            self.reload_tokens(false);
            let began = Instant::now();
            self.store.tick(now);
            if !self.seal_busy {
                if let Some(job) = self.store.next_seal(now) {
                    match self.seal_tx.send(job) {
                        Ok(()) => self.seal_busy = true,
                        Err(mpsc::SendError(job)) => {
                            // D-2: 封存通道断开时立即调 finish_seal 解冻日志并清零 seal_busy，绝不永久卡死。
                            let done = job.abort(io::Error::other("seal thread disconnected"));
                            if let Err(e) = self.store.finish_seal(done) {
                                log_error!("seal send failed: {}", e);
                            }
                            self.seal_busy = false;
                        }
                    }
                }
            }
            self.tick_ms_max = self.tick_ms_max.max(began.elapsed().as_millis() as u64);
            self.sessions.retain(|_, s| now.saturating_sub(s.last_seen) <= SESSION_KEEP);
        }
        if now.saturating_sub(self.last_flush) >= self.cfg.store.flush_interval && self.in_sync.is_none() {
            self.last_flush = now;
            self.flush(now);
        }
    }

    /// 落盘（§3.4 第 2 步）：写文件，记下各连接的序号，请同步线程做 `syncfs`。
    fn flush(&mut self, now: u32) {
        let began = Instant::now();
        let res = self.store.flush_all(false, now);
        self.flush_ms_last = began.elapsed().as_millis() as u64;
        self.flush_ms_max = self.flush_ms_max.max(self.flush_ms_last);
        if let Err(e) = res {
            // 没写完整就不确认；数据还在内存里，下一轮再写。
            log_error!("flush failed: {}", e);
            return;
        }
        let mut marks = Vec::new();
        for (idx, slot) in self.conns.iter().enumerate() {
            if let Some(conn) = slot {
                if let ConnKind::Ingest(st) = &conn.kind {
                    if st.hello && st.recv_seq > 0 {
                        marks.push(AckMark { idx, gen: conn.gen, session_key: st.session_key(), seq: st.recv_seq });
                    }
                }
            }
        }
        // 已经断开的会话也要记：它重连时 WELCOME 里要带上已落盘的序号。
        for (skey, s) in &self.sessions {
            if s.recv_seq > s.acked && !marks.iter().any(|m| m.session_key == *skey) {
                marks.push(AckMark { idx: usize::MAX, gen: 0, session_key: skey.clone(), seq: s.recv_seq });
            }
        }
        let superseded = self.store.take_superseded();
        if self.sync_tx.send(()).is_ok() {
            self.sync_started = Some(Instant::now());
            self.sync_superseded = superseded;
            self.in_sync = Some(marks);
        } else {
            self.store.restore_superseded(superseded);
        }
    }

    fn reap_idle(&mut self, now: u32) {
        let mut dead = Vec::new();
        for (idx, slot) in self.conns.iter().enumerate() {
            if let Some(conn) = slot {
                let expired = match &conn.kind {
                    ConnKind::Http => now.saturating_sub(conn.last_io) > HTTP_IDLE,
                    ConnKind::Ingest(st) if !st.hello => {
                        now.saturating_sub(conn.accepted_at) > HELLO_TIMEOUT
                            || now.saturating_sub(conn.last_io) > HELLO_TIMEOUT
                    }
                    ConnKind::Ingest(_) => {
                        self.cfg.idle_timeout > 0 && now.saturating_sub(conn.last_io) > self.cfg.idle_timeout
                    }
                };
                if expired {
                    dead.push(idx);
                }
            }
        }
        for idx in dead {
            self.close_conn(idx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pre_hello_frame_size_cap_rejects_oversized_frames() {
        // 合法的短 HELLO 帧头通过
        let ok_hdr = (128u32).to_le_bytes();
        assert!(check_pre_hello_buf(&ok_hdr).is_ok());

        // 0 长度或超过 16 KiB 的长度头立即被拒（即使只收到 4 字节）
        assert!(check_pre_hello_buf(&0u32.to_le_bytes()).is_err());
        let big_hdr = ((MAX_HELLO_FRAME + 1) as u32).to_le_bytes();
        assert!(check_pre_hello_buf(&big_hdr).is_err());

        // 未完成握手的缓冲超过 MAX_HELLO_FRAME + 4 立即被拒
        let mut big_buf = vec![0u8; MAX_HELLO_FRAME + 5];
        big_buf[..4].copy_from_slice(&(MAX_HELLO_FRAME as u32).to_le_bytes());
        assert!(check_pre_hello_buf(&big_buf).is_err());
    }

    #[test]
    fn http_slots_are_isolated_from_ingest_flood() {
        // 默认 8192 下接入最多 8192 - 256 = 7936，而 HTTP 仍有 256 个专属槽位
        assert!(can_accept_conn(false, 7935, 0, 8192));
        assert!(!can_accept_conn(false, 7936, 0, 8192));
        assert!(can_accept_conn(true, 7936, 0, 8192));
        assert!(can_accept_conn(true, 7936, 255, 8192));
        assert!(!can_accept_conn(true, 0, 256, 8192));

        // 小配额测试场景：接入填满 max_conns=4 后，HTTP 依然畅通
        assert!(!can_accept_conn(false, 4, 0, 4));
        assert!(can_accept_conn(true, 4, 0, 4));
    }

    #[test]
    fn seal_channel_disconnect_aborts_and_unfreezes_store() {
        let dir = std::env::temp_dir().join(format!("kestreld-seal-abort-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let t0 = 1_700_000_040u32;
        let mut cfg = kestrel_store::StoreCfg::default();
        cfg.flush_interval = 10;
        cfg.max_skew = 10;
        let mut store = Store::open(&dir, cfg, t0).unwrap();
        let schema = kestrel_proto::Schema::new("s", vec![kestrel_proto::FieldDef::gauge("g", "")]);
        let id = store.register("vm/1", &schema, 10, 0, &[], "t", "h", t0).unwrap();
        let (mask, vals) = kestrel_proto::pack_values(&[Some(1.0f64.to_bits())]);
        store.push(id, t0 as i64 * 1000, mask, &vals, t0).unwrap();
        store.flush_all(false, t0).unwrap();

        let (tx, rx) = mpsc::channel::<SealJob>();
        drop(rx); // 模拟封存线程已退出

        let due = t0 + 2000;
        let job = store.next_seal(due).unwrap();
        // 此时窗口日志处于 sealing=true，再取一次应为 None
        assert!(store.next_seal(due).is_none());

        // 发送失败后立即调 abort + finish_seal：日志必须被解冻，退避 10s（OT-S16）后仍可重试！
        if let Err(mpsc::SendError(job)) = tx.send(job) {
            let _ = store.finish_seal(job.abort(io::Error::other("seal thread disconnected")));
        }
        assert!(store.next_seal(due).is_none(), "failed window should enter 10s backoff");
        assert!(
            store.next_seal(due + 10).is_some(),
            "expected log.sealing to be unfrozen and retryable after backoff"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn test_tmpdir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("kestreld-srv-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_test_certs(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let cert = dir.join("server.crt");
        let key = dir.join("server.key");
        std::fs::write(&cert, crate::tls::test_certs::TEST_CERT_PEM).unwrap();
        std::fs::write(&key, crate::tls::test_certs::TEST_KEY_PEM).unwrap();
        (cert, key)
    }

    fn spawn_test_server(
        cfg: Config,
    ) -> (std::net::SocketAddr, std::net::SocketAddr, Arc<AtomicBool>, Arc<AtomicBool>, thread::JoinHandle<()>) {
        let mut srv = Server::new(cfg).unwrap();
        let (ingest_addr, http_addr) = srv.local_addrs().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let reload = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let reload_c = Arc::clone(&reload);
        let handle = thread::spawn(move || {
            let _ = srv.run_until(&stop_c, &reload_c);
        });
        (ingest_addr, http_addr, stop, reload, handle)
    }

    fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
        use std::io::{Read, Write};
        use std::net::TcpStream;
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        write!(s, "GET {} HTTP/1.1\r\nHost: localhost\r\n\r\n", path).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        resp
    }

    #[test]
    fn server_rejects_empty_token_at_startup_sys35b() {
        let dir = test_tmpdir("empty-token");
        let mut cfg = Config::default();
        cfg.data = dir.to_string_lossy().into_owned();
        cfg.listen = "127.0.0.1:0".into();
        cfg.http = "127.0.0.1:0".into();
        let err = Server::new(cfg).err().expect("empty token must fail Server::new");
        assert!(err.contains("SYS-35b"), "unexpected error: {}", err);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tls_required_accepts_pinned_client_and_rejects_wrong_pin_and_plaintext() {
        use std::io::{Read, Write};
        use std::net::TcpStream;
        use std::time::Duration;

        let dir = test_tmpdir("tls-required");
        let data = dir.join("data");
        let tdir = dir.join("tokens.d");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&tdir).unwrap();
        std::fs::write(tdir.join("h1.conf"), "host_id = mid-tls\ntoken = secret-tls\nallow_vm = true\n").unwrap();
        let (cert, key) = write_test_certs(&dir);

        let mut cfg = Config::default();
        cfg.data = data.to_string_lossy().into_owned();
        cfg.listen = "127.0.0.1:0".into();
        cfg.http = "127.0.0.1:0".into();
        cfg.tokens_dir = Some(tdir);
        cfg.tls_mode = TlsMode::Required;
        cfg.tls_cert = Some(cert);
        cfg.tls_key = Some(key);
        cfg.store.min_free_bytes = 0;
        cfg.store.flush_interval = 1;

        let (ingest_addr, http_addr, stop, _reload, handle) = spawn_test_server(cfg);

        // 1) Plaintext client on TlsMode::Required must be rejected immediately (no WELCOME)
        {
            let mut plain = TcpStream::connect(ingest_addr).unwrap();
            plain.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let hello = Frame::Hello {
                version: kestrel_proto::PROTO_VERSION,
                source: "plain".into(),
                host: "mid-tls".into(),
                session: 1,
                token: "secret-tls".into(),
            };
            let _ = plain.write_all(&hello.to_bytes());
            let mut buf = [0u8; 256];
            let mut got_welcome = false;
            loop {
                match plain.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(Some((ty, _, _))) = split_frame(&buf[..n]) {
                            if ty == kestrel_proto::ty::WELCOME {
                                got_welcome = true;
                            }
                        }
                    }
                }
            }
            assert!(!got_welcome, "plaintext client must not receive WELCOME under TlsMode::Required");
        }

        // 2) TLS client with WRONG fingerprint pin must fail to connect
        {
            let mut bad_opts = kestrel_client::Options::new(&ingest_addr.to_string(), "bad-pin");
            bad_opts.token = "secret-tls".into();
            bad_opts.tls = true;
            bad_opts.tls_fingerprint =
                Some("sha256:0000000000000000000000000000000000000000000000000000000000000000".into());
            let c_bad = kestrel_client::Client::start(bad_opts);
            for _ in 0..50 {
                if !c_bad.stats().last_error.is_empty() {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            assert!(!c_bad.stats().connected);
            assert!(!c_bad.stats().last_error.is_empty());
            c_bad.close();
        }

        // 3) TLS client with MATCHING fingerprint pin connects, registers host/mid-tls, and flushes!
        {
            let mut ok_opts = kestrel_client::Options::new(&ingest_addr.to_string(), "ok-tls");
            ok_opts.token = "secret-tls".into();
            ok_opts.tls = true;
            ok_opts.tls_fingerprint = Some(crate::tls::test_certs::TEST_CERT_SHA256.into());
            let c_ok = kestrel_client::Client::start(ok_opts);
            let sid = c_ok.schema(kestrel_proto::Schema::new(
                "host.basic",
                vec![kestrel_proto::FieldDef::gauge("cpu", "%")],
            ));
            let obj = c_ok.object("host/mid-tls", sid, 1, &[]);
            obj.push(&[kestrel_client::Value::Gauge(33.5)]);
            assert!(c_ok.flush(Duration::from_secs(20)), "TLS pinned client failed to flush: {:?}", c_ok.stats());
            c_ok.close();
        }

        let body = http_get(http_addr, "/api/v1/objects?class=host");
        assert!(body.contains("host/mid-tls"), "expected host/mid-tls in HTTP response: {}", body);
        assert!(body.contains("\"owner\":\"mid-tls\""), "expected owner=mid-tls in HTTP response: {}", body);

        stop.store(true, Ordering::SeqCst);
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tls_optional_accepts_both_tls_and_plaintext_via_msg_peek() {
        use std::time::Duration;

        let dir = test_tmpdir("tls-optional");
        let data = dir.join("data");
        let tdir = dir.join("tokens.d");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&tdir).unwrap();
        std::fs::write(tdir.join("p.conf"), "host_id = mid-plain\ntoken = tok-plain\n").unwrap();
        std::fs::write(tdir.join("t.conf"), "host_id = mid-tls\ntoken = tok-tls\n").unwrap();
        let (cert, key) = write_test_certs(&dir);

        let mut cfg = Config::default();
        cfg.data = data.to_string_lossy().into_owned();
        cfg.listen = "127.0.0.1:0".into();
        cfg.http = "127.0.0.1:0".into();
        cfg.tokens_dir = Some(tdir);
        cfg.tls_mode = TlsMode::Optional;
        cfg.tls_cert = Some(cert);
        cfg.tls_key = Some(key);
        cfg.store.min_free_bytes = 0;
        cfg.store.flush_interval = 1;

        let (ingest_addr, http_addr, stop, _reload, handle) = spawn_test_server(cfg);

        // Plaintext client on the SAME :7410 listener
        let mut p_opts = kestrel_client::Options::new(&ingest_addr.to_string(), "plain-cli");
        p_opts.token = "tok-plain".into();
        p_opts.tls = false;
        let c_plain = kestrel_client::Client::start(p_opts);
        let psid = c_plain.schema(kestrel_proto::Schema::new(
            "host.basic",
            vec![kestrel_proto::FieldDef::gauge("cpu", "%")],
        ));
        c_plain.object("host/mid-plain", psid, 1, &[]).push(&[kestrel_client::Value::Gauge(11.0)]);

        // TLS client on the SAME :7410 listener
        let mut t_opts = kestrel_client::Options::new(&ingest_addr.to_string(), "tls-cli");
        t_opts.token = "tok-tls".into();
        t_opts.tls = true;
        t_opts.tls_fingerprint = Some(crate::tls::test_certs::TEST_CERT_SHA256.into());
        let c_tls = kestrel_client::Client::start(t_opts);
        let tsid = c_tls.schema(kestrel_proto::Schema::new(
            "host.basic",
            vec![kestrel_proto::FieldDef::gauge("cpu", "%")],
        ));
        c_tls.object("host/mid-tls", tsid, 1, &[]).push(&[kestrel_client::Value::Gauge(22.0)]);

        assert!(c_plain.flush(Duration::from_secs(20)), "plain failed: {:?}", c_plain.stats());
        assert!(c_tls.flush(Duration::from_secs(20)), "tls failed: {:?}", c_tls.stats());
        c_plain.close();
        c_tls.close();

        let body = http_get(http_addr, "/api/v1/objects?class=host");
        assert!(body.contains("host/mid-plain"), "missing host/mid-plain: {}", body);
        assert!(body.contains("host/mid-tls"), "missing host/mid-tls: {}", body);

        stop.store(true, Ordering::SeqCst);
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hot_reload_revocation_disconnects_active_ingest_conns() {
        use std::io::{Read, Write};
        use std::net::TcpStream;
        use std::time::Duration;

        let dir = test_tmpdir("revoke");
        let data = dir.join("data");
        let tdir = dir.join("tokens.d");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&tdir).unwrap();
        std::fs::write(tdir.join("a.conf"), "host_id = mid-a\ntoken = tok-a-1\n").unwrap();
        std::fs::write(tdir.join("b.conf"), "host_id = mid-b\ntoken = tok-b-1\n").unwrap();

        let mut cfg = Config::default();
        cfg.data = data.to_string_lossy().into_owned();
        cfg.listen = "127.0.0.1:0".into();
        cfg.http = "127.0.0.1:0".into();
        cfg.tokens_dir = Some(tdir.clone());
        cfg.store.min_free_bytes = 0;

        let (ingest_addr, _http_addr, stop, reload, handle) = spawn_test_server(cfg);

        let connect_and_hello = |tok: &str, sess: u64| -> (TcpStream, Frame) {
            let mut s = TcpStream::connect(ingest_addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let h = Frame::Hello {
                version: kestrel_proto::PROTO_VERSION,
                source: "test".into(),
                host: "h".into(),
                session: sess,
                token: tok.into(),
            };
            s.write_all(&h.to_bytes()).unwrap();
            let mut rbuf = Vec::new();
            let mut tmp = [0u8; 256];
            loop {
                let n = s.read(&mut tmp).unwrap();
                assert!(n > 0, "unexpected EOF waiting for reply");
                rbuf.extend_from_slice(&tmp[..n]);
                if let Some((ty, pl, _)) = split_frame(&rbuf).unwrap() {
                    return (s, Frame::decode(ty, pl).unwrap());
                }
            }
        };

        let (mut sa, fa) = connect_and_hello("tok-a-1", 1);
        assert!(matches!(fa, Frame::Welcome { .. }));
        let (mut sb, fb) = connect_and_hello("tok-b-1", 2);
        assert!(matches!(fb, Frame::Welcome { .. }));

        // Rotate mid-a's token AND delete mid-b's token, then trigger reload (SIGHUP equivalent)
        std::fs::write(tdir.join("a.conf"), "host_id = mid-a\ntoken = tok-a-2\n").unwrap();
        std::fs::remove_file(tdir.join("b.conf")).unwrap();
        reload.store(true, Ordering::SeqCst);

        // Both active connections MUST be closed immediately by server!
        let mut buf = [0u8; 64];
        assert!(matches!(sa.read(&mut buf), Ok(0) | Err(_)), "rotated host conn must be closed");
        assert!(matches!(sb.read(&mut buf), Ok(0) | Err(_)), "deleted host conn must be closed");

        // Old tokens now rejected with AUTH, new token accepted!
        let (_, f_old) = connect_and_hello("tok-a-1", 3);
        assert!(matches!(f_old, Frame::Error { code: errcode::AUTH, .. }));
        let (_, f_del) = connect_and_hello("tok-b-1", 4);
        assert!(matches!(f_del, Frame::Error { code: errcode::AUTH, .. }));
        let (_, f_new) = connect_and_hello("tok-a-2", 5);
        assert!(matches!(f_new, Frame::Welcome { .. }));

        stop.store(true, Ordering::SeqCst);
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
