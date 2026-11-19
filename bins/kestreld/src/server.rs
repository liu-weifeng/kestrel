//! 主循环（设计 §8）：一个线程用 epoll 处理接入连接、查询连接和定时任务。
//!
//! 落盘与确认（§3.4）：每 `flush_interval` 把 Store 写进文件，记下此刻每条接入连接
//! 已收到的序号，交给同步线程做 `syncfs`；同步线程做完用 eventfd 通知，主循环再按
//! 记下的序号回 ACK。`syncfs` 期间主循环照常收数。
//!
//! 封存（§5.1）：主循环只负责取任务和登记结果，读写文件在封存线程里做，同一时间只有一个任务。

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use kestrel_proto::{split_frame, Frame, MAX_FRAME};
use kestrel_store::{SealDone, SealJob, Store};

use crate::config::Config;
use crate::http::{self, ServerInfo};
use crate::ingest::{self, IngestState, Session};

/// 收到 SIGTERM / SIGINT 后置位，主循环看到就收尾退出。
pub static STOP: AtomicBool = AtomicBool::new(false);
/// 同步线程最近一次 `syncfs` 是否失败。
static SYNC_FAILED: AtomicBool = AtomicBool::new(false);

const TOKEN_INGEST: u64 = 0;
const TOKEN_HTTP: u64 = 1;
const TOKEN_SYNC: u64 = 2;
const TOKEN_SEAL: u64 = 3;
/// 连接的 token = (代号 << 32) | (槽位 + TOKEN_BASE)。
const TOKEN_BASE: u64 = 16;

const EV_IN: u32 = (libc::EPOLLIN | libc::EPOLLRDHUP) as u32;
const EV_OUT: u32 = libc::EPOLLOUT as u32;
const EV_ERR: u32 = (libc::EPOLLERR | libc::EPOLLHUP) as u32;

/// 查询连接多久没动静就断开（秒）。
const HTTP_IDLE: u32 = 30;
/// 会话记忆保留多久（秒）。
const SESSION_KEEP: u32 = 3600;
/// 发不出去的输出积到这么多就断开这条连接。
const MAX_WBUF: usize = 64 << 20;

pub fn now_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i64,
        Err(_) => 0,
    }
}

macro_rules! log {
    ($($arg:tt)*) => {
        eprintln!("[{}] {}", $crate::server::now_ms() / 1000, format!($($arg)*))
    };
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

enum ConnKind {
    Ingest(IngestState),
    Http,
}

struct Conn {
    gen: u32,
    stream: TcpStream,
    peer: String,
    rbuf: Vec<u8>,
    wbuf: Vec<u8>,
    wpos: usize,
    /// 当前是否向 epoll 登记了可写事件。
    want_out: bool,
    /// 输出发完后断开。
    close_after_write: bool,
    last_io: u32,
    kind: ConnKind,
}

/// 一次落盘时记下的：这条连接此刻已收到的序号。
struct AckMark {
    idx: usize,
    gen: u32,
    session: u64,
    seq: u64,
}

pub struct Server {
    cfg: Config,
    store: Store,
    ep: Epoll,
    ingest_l: TcpListener,
    http_l: TcpListener,
    conns: Vec<Option<Conn>>,
    free: Vec<usize>,
    next_gen: u32,
    sessions: HashMap<u64, Session>,
    sync_tx: Sender<()>,
    sync_efd: RawFd,
    /// 同步线程正在做的那一次落盘对应的确认标记；`None` = 空闲。
    in_sync: Option<Vec<AckMark>>,
    /// 这次同步完成后可以删掉的旧日志（已被封存的新段取代）。
    sync_superseded: Vec<std::path::PathBuf>,
    last_flush: u32,
    last_tick: u32,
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

impl Server {
    pub fn new(cfg: Config) -> Result<Server, String> {
        let now = (now_ms() / 1000) as u32;
        let store = Store::open(std::path::Path::new(&cfg.data), cfg.store.clone(), now)
            .map_err(|e| format!("open store at {}: {}", cfg.data, e))?;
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
        Ok(Server {
            cfg,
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
        })
    }

    pub fn run(&mut self) -> io::Result<()> {
        let mut evs = vec![libc::epoll_event { events: 0, u64: 0 }; 256];
        log!(
            "kestreld up: data={} ingest={} http={} objects={}",
            self.cfg.data,
            self.cfg.listen,
            self.cfg.http,
            self.store.objects().count()
        );
        while !STOP.load(Ordering::SeqCst) {
            let n = self.ep.wait(&mut evs, 1000)?;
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
                    t => self.conn_event(t, flags, now),
                }
            }
            self.timers(now);
        }
        log!("stopping: flushing");
        let now = (now_ms() / 1000) as u32;
        if let Err(e) = self.store.close(now) {
            log!("final flush failed: {}", e);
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
                    log!("accept: {}", e);
                    return;
                }
            };
            let open = self.conns.len() - self.free.len();
            if open >= self.cfg.max_conns {
                log!("too many connections, dropping {}", addr);
                continue;
            }
            if stream.set_nonblocking(true).is_err() {
                continue;
            }
            let _ = stream.set_nodelay(true);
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
            if let Err(e) = self.ep.add(stream.as_raw_fd(), EV_IN, token) {
                log!("epoll add: {}", e);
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
                stream,
                peer: addr.to_string(),
                rbuf: Vec::new(),
                wbuf: Vec::new(),
                wpos: 0,
                want_out: false,
                close_after_write: false,
                last_io: now,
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

    /// 读入并处理。返回 `true` 表示这条连接该关了。
    fn read_conn(&mut self, idx: usize, now: u32) -> bool {
        let info = ServerInfo {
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
        };
        let conn = match self.conns[idx].as_mut() {
            Some(c) => c,
            None => return true,
        };
        conn.last_io = now;
        let mut buf = [0u8; 65536];
        let mut eof = false;
        for _ in 0..16 {
            match conn.stream.read(&mut buf) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    conn.rbuf.extend_from_slice(&buf[..n]);
                    if n < buf.len() {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return true,
            }
        }

        let Conn { rbuf, wbuf, kind, close_after_write, peer, .. } = conn;
        if *close_after_write {
            // 已经决定断开，剩下的输入不再处理。
            rbuf.clear();
            return eof;
        }
        match kind {
            ConnKind::Ingest(st) => {
                let mut used = 0usize;
                loop {
                    match split_frame(&rbuf[used..]) {
                        Ok(Some((ty, payload, n))) => {
                            used += n;
                            self.frames += 1;
                            let r = ingest::handle(
                                &mut self.store,
                                &mut self.sessions,
                                &self.cfg,
                                st,
                                ty,
                                payload,
                                now,
                                now_ms(),
                                wbuf,
                            );
                            if let Err(msg) = r {
                                log!("ingest {}: {}", peer, msg);
                                *close_after_write = true;
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            log!("ingest {}: {}", peer, e);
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
                    let resp = http::handle(&mut self.store, &info, &req, now);
                    wbuf.extend_from_slice(&resp);
                    rbuf.clear();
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
        while conn.wpos < conn.wbuf.len() {
            match conn.stream.write(&conn.wbuf[conn.wpos..]) {
                Ok(0) => return true,
                Ok(n) => conn.wpos += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return true,
            }
        }
        let drained = conn.wpos >= conn.wbuf.len();
        if drained {
            conn.wbuf.clear();
            conn.wpos = 0;
            if conn.close_after_write {
                return true;
            }
        } else if conn.wbuf.len() - conn.wpos > MAX_WBUF {
            return true;
        }
        if conn.want_out == drained {
            // 登记状态要变：还有剩余就要可写事件，发完了就不要。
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
                    if let Some(s) = self.sessions.get_mut(&st.session) {
                        s.recv_seq = s.recv_seq.max(st.recv_seq);
                    }
                    log!("ingest {} ({}@{}) closed: {} objects, {} rows", conn.peer, st.source, st.host, st.objects.len(), st.rows);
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
            log!("syncfs failed; not acknowledging this round");
            return;
        }
        // 新段已经落盘，被它取代的旧日志现在可以删了。
        Store::remove_superseded(&superseded);
        for m in marks {
            if let Some(s) = self.sessions.get_mut(&m.session) {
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
                log!("seal failed: {}", e);
            }
            self.seal_busy = false;
        }
    }

    fn timers(&mut self, now: u32) {
        if now.saturating_sub(self.last_tick) >= 5 {
            self.last_tick = now;
            let began = Instant::now();
            self.store.tick(now);
            if !self.seal_busy {
                if let Some(job) = self.store.next_seal(now) {
                    // 发不出去（线程没了）时任务被丢弃，冻结的日志要到重启才解冻；这种情况不该发生。
                    self.seal_busy = self.seal_tx.send(job).is_ok();
                }
            }
            self.tick_ms_max = self.tick_ms_max.max(began.elapsed().as_millis() as u64);
            self.reap_idle(now);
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
            log!("flush failed: {}", e);
            return;
        }
        let mut marks = Vec::new();
        for (idx, slot) in self.conns.iter().enumerate() {
            if let Some(conn) = slot {
                if let ConnKind::Ingest(st) = &conn.kind {
                    if st.hello && st.recv_seq > 0 {
                        marks.push(AckMark { idx, gen: conn.gen, session: st.session, seq: st.recv_seq });
                    }
                }
            }
        }
        // 已经断开的会话也要记：它重连时 WELCOME 里要带上已落盘的序号。
        for (session, s) in &self.sessions {
            if s.recv_seq > s.acked && !marks.iter().any(|m| m.session == *session) {
                marks.push(AckMark { idx: usize::MAX, gen: 0, session: *session, seq: s.recv_seq });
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
                let limit = match conn.kind {
                    ConnKind::Http => HTTP_IDLE,
                    ConnKind::Ingest(_) => self.cfg.idle_timeout,
                };
                if limit > 0 && now.saturating_sub(conn.last_io) > limit {
                    dead.push(idx);
                }
            }
        }
        for idx in dead {
            self.close_conn(idx);
        }
    }
}
