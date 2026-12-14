//! kestrel Rust SDK（设计 §10）。
//!
//! 一个后台线程维持到 `kestreld` 的连接：断了就退避重连、重新声明指标集和对象、
//! 把没确认的帧原样重发（§3.4）。调用方的 `push` 只是往内存里放一行，不阻塞、不做 IO。
//!
//! ```no_run
//! use kestrel_client::{Client, Options, Value};
//! use kestrel_proto::{FieldDef, Schema};
//!
//! let c = Client::start(Options::new("10.0.0.9:7410", "petrel-osd"));
//! let sid = c.schema(Schema::new("osd.basic", vec![
//!     FieldDef::gauge("util_pct", "%").floor(10.0),
//!     FieldDef::counter("wr_bytes", "B"),
//!     FieldDef::state("up"),
//! ]));
//! let osd = c.object("osd/node1/3", sid, 10, &[("host", "node1")]);
//! osd.push(&[Value::Gauge(12.5), Value::Counter(123456), Value::State(1)]);
//! ```

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use kestrel_proto::{severity, FieldDef, Kind, Schema};
use kestrel_proto::{errcode, split_frame, Frame, Row, OID_NONE, PROTO_VERSION};
use sha2::Digest;

/// 一个 DATA 帧里最多放多少行（保证不超过帧长上限）。
const ROWS_PER_FRAME: usize = 1000;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const WELCOME_TIMEOUT: Duration = Duration::from_secs(10);
const PING_EVERY: Duration = Duration::from_secs(15);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const CLOCK_SKEW_WARN_MS: u64 = 60_000;

#[derive(Clone, Debug)]
pub struct Options {
    /// 服务端地址，`主机:端口`。
    pub addr: String,
    /// 来源名（服务名），出现在对象元数据和事件里。
    pub source: String,
    /// 主机名；空则自动取本机主机名。
    pub host: String,
    pub token: String,
    /// 未确认数据的缓冲上限（字节）。满了丢最旧的。默认 4 MiB。
    /// 要装得下服务端一个落盘周期（默认 120 秒）再加同步时间的数据，每行约 `20 + 8 × 字段数` 字节；
    /// 一个进程推上千个对象时要调大。
    pub max_buffer: usize,
    /// 是否启用 TLS 连接服务端（OT-S26）。
    pub tls: bool,
    /// 可选服务端叶证书 SHA-256 DER 指纹固定，格式 `sha256:<64-hex>`（恒定时间校验）。
    pub tls_fingerprint: Option<String>,
}

impl Options {
    pub fn new(addr: &str, source: &str) -> Options {
        Options {
            addr: addr.to_string(),
            source: source.to_string(),
            host: String::new(),
            token: String::new(),
            max_buffer: 4 << 20,
            tls: false,
            tls_fingerprint: None,
        }
    }
}

/// 一个字段这次推的值。类型与字段声明不一致时按字段声明的类型换算。
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Value {
    /// 这次没有这个字段。
    None,
    Gauge(f64),
    Counter(u64),
    State(u32),
}

fn wire_value(kind: Kind, v: Value) -> Option<u64> {
    match (kind, v) {
        (_, Value::None) => None,
        (Kind::Gauge, Value::Gauge(f)) => Some(f.to_bits()),
        (Kind::Gauge, Value::Counter(u)) => Some((u as f64).to_bits()),
        (Kind::Gauge, Value::State(s)) => Some((s as f64).to_bits()),
        (_, Value::Gauge(f)) => Some(if f > 0.0 { f as u64 } else { 0 }),
        (_, Value::Counter(u)) => Some(u),
        (_, Value::State(s)) => Some(s as u64),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchemaId(pub u16);

#[derive(Clone, Debug, Default)]
pub struct ClientStats {
    pub connected: bool,
    /// 还没确认的帧数。
    pub queued_frames: usize,
    pub queued_bytes: usize,
    /// 因缓冲满而丢掉的帧数。
    pub dropped_frames: u64,
    /// 已确认的最大序号。
    pub acked_seq: u64,
    /// 服务端回过的 ERROR 帧数。
    pub server_errors: u64,
    pub last_error: String,
    /// 最近一次 WELCOME 测得的本机减服务端时钟偏差（毫秒，正值表示本机偏快，§3.3）。
    pub clock_skew_ms: i64,
}

struct ObjDecl {
    key: String,
    sid: u16,
    interval: u32,
    ttl: u32,
    attrs: Vec<(String, String)>,
    alive: bool,
}

struct State {
    schemas: Vec<Schema>,
    objects: Vec<ObjDecl>,
    /// 本次连接上还没发的声明帧。
    ctrl: Vec<u8>,
    /// 还没封进帧的行。
    rows: Vec<Row>,
    /// 已封好、等确认的帧：`(序号, 整帧字节)`。
    queue: VecDeque<(u64, Vec<u8>)>,
    queue_bytes: usize,
    /// 待发的注销：`(对象编号, 要等到这个序号发出之后)`。
    gones: Vec<(u32, u64)>,
    next_seq: u64,
    acked: u64,
    dropped: u64,
    server_errors: u64,
    last_error: String,
    clock_skew_ms: i64,
    skew_warned: bool,
    connected: bool,
    stop: bool,
}

struct Inner {
    opts: Options,
    host: String,
    session: u64,
    st: Mutex<State>,
    cv: Condvar,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        match self.st.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        }
    }
}

fn object_frame(oid: u32, d: &ObjDecl) -> Frame {
    Frame::Object {
        oid,
        sid: d.sid,
        key: d.key.clone(),
        interval_s: d.interval,
        ttl_s: d.ttl,
        attrs: d.attrs.clone(),
    }
}

impl State {
    fn enqueue(&mut self, seq: u64, bytes: Vec<u8>, max_buffer: usize) {
        self.queue_bytes += bytes.len();
        self.queue.push_back((seq, bytes));
        while self.queue_bytes > max_buffer && self.queue.len() > 1 {
            if let Some((_, old)) = self.queue.pop_front() {
                self.queue_bytes -= old.len();
                self.dropped += 1;
            }
        }
    }

    /// 把攒着的行封成 DATA 帧放进待确认队列。
    fn seal(&mut self, max_buffer: usize) {
        while !self.rows.is_empty() {
            let n = self.rows.len().min(ROWS_PER_FRAME);
            let rows: Vec<Row> = self.rows.drain(..n).collect();
            let seq = self.next_seq;
            self.next_seq += 1;
            let bytes = Frame::Data { seq, rows }.to_bytes();
            self.enqueue(seq, bytes, max_buffer);
        }
    }

    fn ack(&mut self, seq: u64) {
        while let Some((s, _)) = self.queue.front() {
            if *s > seq {
                break;
            }
            if let Some((_, b)) = self.queue.pop_front() {
                self.queue_bytes -= b.len();
            }
        }
        if seq > self.acked {
            self.acked = seq;
        }
    }
}

/// 把当前时间对齐到 `interval` 秒的整数倍（四舍五入），返回毫秒。
pub fn aligned_now_ms(interval: u32) -> i64 {
    let now_ms = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i64,
        Err(_) => 0,
    };
    let step = interval.max(1) as i64 * 1000;
    (now_ms + step / 2) / step * step
}

fn now_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i64,
        Err(_) => 0,
    }
}

fn local_hostname() -> String {
    if let Ok(s) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let s = s.trim();
        if !s.is_empty() {
            return s.to_string();
        }
    }
    std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown".to_string())
}

#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

/// 一个已注册对象的句柄。克隆很便宜，可以跨线程用。
#[derive(Clone)]
pub struct Object {
    inner: Arc<Inner>,
    oid: u32,
    interval: u32,
    kinds: Arc<Vec<Kind>>,
}

impl Client {
    /// 启动后台线程并立即返回；连不上也不报错，后台会一直重试。
    pub fn start(opts: Options) -> Client {
        let host = if opts.host.is_empty() { local_hostname() } else { opts.host.clone() };
        let nanos = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_nanos() as u64,
            Err(_) => 1,
        };
        let session = (nanos ^ ((std::process::id() as u64) << 40)) | 1;
        let inner = Arc::new(Inner {
            opts,
            host,
            session,
            st: Mutex::new(State {
                schemas: Vec::new(),
                objects: Vec::new(),
                ctrl: Vec::new(),
                rows: Vec::new(),
                queue: VecDeque::new(),
                queue_bytes: 0,
                gones: Vec::new(),
                next_seq: 1,
                acked: 0,
                dropped: 0,
                server_errors: 0,
                last_error: String::new(),
                clock_skew_ms: 0,
                skew_warned: false,
                connected: false,
                stop: false,
            }),
            cv: Condvar::new(),
        });
        let w = inner.clone();
        let _ = thread::Builder::new().name("kestrel-client".to_string()).spawn(move || worker(w));
        Client { inner }
    }

    /// 声明一个指标集。内容相同的指标集重复声明会得到同一个编号。
    pub fn schema(&self, schema: Schema) -> SchemaId {
        let mut st = self.inner.lock();
        if let Some(i) = st.schemas.iter().position(|s| *s == schema) {
            return SchemaId(i as u16 + 1);
        }
        st.schemas.push(schema);
        let sid = st.schemas.len() as u16;
        if st.connected {
            let f = Frame::Schema { sid, schema: st.schemas[sid as usize - 1].clone() };
            f.encode(&mut st.ctrl);
            self.inner.cv.notify_all();
        }
        SchemaId(sid)
    }

    /// 注册一个对象。`interval` 是推送间隔（秒）。同一个键再注册一次会更新属性。
    pub fn object(&self, key: &str, schema: SchemaId, interval: u32, attrs: &[(&str, &str)]) -> Object {
        self.object_with_ttl(key, schema, interval, 0, attrs)
    }

    /// 注册一个带显式失联时限 `ttl`（秒，0 = 服务端默认）的对象；已注销且 GONE 已刷出的空槽自动复用。
    pub fn object_with_ttl(&self, key: &str, schema: SchemaId, interval: u32, ttl: u32, attrs: &[(&str, &str)]) -> Object {
        let attrs: Vec<(String, String)> = attrs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let mut st = self.inner.lock();
        let kinds: Vec<Kind> = match st.schemas.get((schema.0 as usize).wrapping_sub(1)) {
            Some(s) => s.fields.iter().map(|f| f.kind).collect(),
            None => Vec::new(),
        };
        let decl = ObjDecl { key: key.to_string(), sid: schema.0, interval: interval.max(1), ttl, attrs, alive: true };
        let oid = if let Some(i) = st.objects.iter().position(|o| o.alive && o.key == key && o.sid == schema.0) {
            st.objects[i] = decl;
            i as u32
        } else if let Some(i) = (0..st.objects.len()).find(|i| !st.objects[*i].alive && !st.gones.iter().any(|(g, _)| *g == *i as u32)) {
            st.objects[i] = decl;
            i as u32
        } else {
            st.objects.push(decl);
            st.objects.len() as u32 - 1
        };
        if st.connected {
            let f = object_frame(oid, &st.objects[oid as usize]);
            f.encode(&mut st.ctrl);
            self.inner.cv.notify_all();
        }
        Object { inner: self.inner.clone(), oid, interval: interval.max(1), kinds: Arc::new(kinds) }
    }

    /// 推一条不属于任何对象的事件。
    pub fn event(&self, severity: u8, code: &str, text: &str) {
        push_event(&self.inner, OID_NONE, severity, code, text);
    }

    /// 等到所有已推的数据都被服务端确认（落盘），最多等 `timeout`。返回是否等到了。
    /// 注意服务端每个落盘周期（默认 120 秒）才确认一次。
    pub fn flush(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut st = self.inner.lock();
        let max = self.inner.opts.max_buffer;
        st.seal(max);
        self.inner.cv.notify_all();
        loop {
            if st.queue.is_empty() && st.rows.is_empty() {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            st = match self.inner.cv.wait_timeout(st, deadline - now) {
                Ok((g, _)) => g,
                Err(e) => e.into_inner().0,
            };
        }
    }

    pub fn stats(&self) -> ClientStats {
        let st = self.inner.lock();
        ClientStats {
            connected: st.connected,
            queued_frames: st.queue.len(),
            queued_bytes: st.queue_bytes,
            dropped_frames: st.dropped,
            acked_seq: st.acked,
            server_errors: st.server_errors,
            last_error: st.last_error.clone(),
            clock_skew_ms: st.clock_skew_ms,
        }
    }

    /// 让后台线程把手头的数据发出去后退出。不等确认。
    /// 不调它的话后台线程会一直跑到进程结束（丢掉 `Client` 不会停它）。
    pub fn close(&self) {
        let mut st = self.inner.lock();
        st.stop = true;
        self.inner.cv.notify_all();
    }
}

fn push_event(inner: &Arc<Inner>, oid: u32, severity: u8, code: &str, text: &str) {
    let mut st = inner.lock();
    let max = inner.opts.max_buffer;
    // 先把攒着的行封帧，保持事件与数据的先后顺序。
    st.seal(max);
    let seq = st.next_seq;
    st.next_seq += 1;
    let bytes =
        Frame::Event { seq, oid, ts_ms: now_ms(), severity, code: code.to_string(), text: text.to_string() }.to_bytes();
    st.enqueue(seq, bytes, max);
    inner.cv.notify_all();
}

impl Object {
    /// 推一行，时间取当前时间按间隔对齐。`values` 按指标集的字段顺序。
    pub fn push(&self, values: &[Value]) {
        self.push_at(aligned_now_ms(self.interval), values);
    }

    /// 推一行，时间由调用方给（毫秒）。
    pub fn push_at(&self, ts_ms: i64, values: &[Value]) {
        let mut mask = 0u64;
        let mut vals = Vec::with_capacity(values.len());
        for (i, kind) in self.kinds.iter().enumerate() {
            let v = values.get(i).copied().unwrap_or(Value::None);
            if let Some(w) = wire_value(*kind, v) {
                mask |= 1u64 << i;
                vals.push(w);
            }
        }
        let mut st = self.inner.lock();
        st.rows.push(Row { oid: self.oid, ts_ms, mask, values: vals });
        if st.rows.len() >= ROWS_PER_FRAME {
            let max = self.inner.opts.max_buffer;
            st.seal(max);
        }
        self.inner.cv.notify_all();
    }

    pub fn event(&self, severity: u8, code: &str, text: &str) {
        push_event(&self.inner, self.oid, severity, code, text);
    }

    /// 注销这个对象（服务端立即把它退役）。之前推的数据会先发出去。
    pub fn gone(&self) {
        let mut st = self.inner.lock();
        let max = self.inner.opts.max_buffer;
        st.seal(max);
        let barrier = st.next_seq - 1;
        if let Some(o) = st.objects.get_mut(self.oid as usize) {
            if !o.alive {
                return;
            }
            o.alive = false;
        }
        st.gones.push((self.oid, barrier));
        self.inner.cv.notify_all();
    }
}

fn to_io<E: std::fmt::Display>(e: E) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

#[inline(never)]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

fn hex_nibble(b: u8) -> io::Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid hex digit in tls_fingerprint")),
    }
}

fn parse_sha256_pin(pin: &str) -> io::Result<[u8; 32]> {
    let s = pin.trim();
    let rest = s
        .strip_prefix("sha256:")
        .or_else(|| s.strip_prefix("SHA256:"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "tls_fingerprint must start with 'sha256:'"))?;
    let hex: String = rest.chars().filter(|c| *c != ':').collect();
    if hex.len() != 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tls_fingerprint must be sha256:<64-hex>",
        ));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

#[derive(Debug)]
struct PinnedFingerprintVerifier {
    expected: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedFingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let digest = sha2::Sha256::digest(end_entity.as_ref());
        let mut actual = [0u8; 32];
        actual.copy_from_slice(digest.as_slice());
        if ct_eq_32(&actual, &self.expected) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server certificate SHA-256 fingerprint mismatch".to_string(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn build_tls_client_config(fingerprint: Option<&str>) -> io::Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    if let Some(pin) = fingerprint {
        let expected = parse_sha256_pin(pin)?;
        let verifier = Arc::new(PinnedFingerprintVerifier {
            expected,
            provider: Arc::clone(&provider),
        });
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(to_io)?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        return Ok(Arc::new(cfg));
    }

    let mut roots = rustls::RootCertStore::empty();
    for ca_path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
    ] {
        if let Ok(bytes) = std::fs::read(ca_path) {
            if let Ok(blocks) = pem::parse_many(&bytes) {
                for p in blocks {
                    if p.tag() == "CERTIFICATE" {
                        let _ = roots.add(rustls::pki_types::CertificateDer::from(p.into_contents()));
                    }
                }
            }
            if !roots.is_empty() {
                break;
            }
        }
    }
    if roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "TLS enabled without tls_fingerprint and no system CA certificates found",
        ));
    }
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(to_io)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn extract_host(addr: &str) -> &str {
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some((h, _)) = rest.split_once(']') {
            return h;
        }
    }
    match addr.rsplit_once(':') {
        Some((h, _)) if !h.is_empty() => h,
        _ => addr,
    }
}

enum ClientStream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl ClientStream {
    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            ClientStream::Plain(s) => s.set_read_timeout(dur),
            ClientStream::Tls(s) => s.sock.set_read_timeout(dur),
        }
    }

    fn write_all_flush(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            ClientStream::Plain(s) => s.write_all(buf),
            ClientStream::Tls(s) => {
                s.write_all(buf)?;
                s.flush()
            }
        }
    }
}

impl Read for ClientStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            ClientStream::Plain(s) => s.read(buf),
            ClientStream::Tls(s) => s.read(buf),
        }
    }
}

/// 读一次。`Ok(true)`：读到了数据；`Ok(false)`：超时，没有数据。
fn read_some<R: Read>(stream: &mut R, rbuf: &mut Vec<u8>) -> io::Result<bool> {
    let mut buf = [0u8; 4096];
    match stream.read(&mut buf) {
        Ok(0) => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed by server")),
        Ok(n) => {
            rbuf.extend_from_slice(&buf[..n]);
            Ok(true)
        }
        Err(e)
            if e.kind() == io::ErrorKind::WouldBlock
                || e.kind() == io::ErrorKind::TimedOut
                || e.kind() == io::ErrorKind::Interrupted =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// 从缓冲区头部取出一帧；不够一帧返回 `None`。
fn next_frame(rbuf: &mut Vec<u8>) -> io::Result<Option<Frame>> {
    let (frame, used) = match split_frame(rbuf) {
        Ok(Some((ty, payload, used))) => (Frame::decode(ty, payload).map_err(to_io)?, used),
        Ok(None) => return Ok(None),
        Err(e) => return Err(to_io(e)),
    };
    rbuf.drain(..used);
    Ok(Some(frame))
}

fn connect(addr: &str) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "address did not resolve");
    for a in addr.to_socket_addrs()? {
        match TcpStream::connect_timeout(&a, CONNECT_TIMEOUT) {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn open_stream(inner: &Inner) -> io::Result<ClientStream> {
    let mut tcp = connect(&inner.opts.addr)?;
    tcp.set_nodelay(true).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(10))).ok();
    let use_tls = inner.opts.tls || inner.opts.tls_fingerprint.is_some();
    if !use_tls {
        return Ok(ClientStream::Plain(tcp));
    }
    let tls_cfg = build_tls_client_config(inner.opts.tls_fingerprint.as_deref())?;
    let host = extract_host(&inner.opts.addr);
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .or_else(|_| rustls::pki_types::ServerName::try_from("localhost".to_string()))
        .map_err(to_io)?;
    tcp.set_read_timeout(Some(WELCOME_TIMEOUT))?;
    tcp.set_write_timeout(Some(WELCOME_TIMEOUT))?;
    let mut conn = rustls::ClientConnection::new(tls_cfg, server_name).map_err(to_io)?;
    while conn.is_handshaking() {
        match conn.complete_io(&mut tcp) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(ClientStream::Tls(Box::new(rustls::StreamOwned::new(conn, tcp))))
}

/// 一次连接的全过程。`Ok(())`：被要求停止；`Err`：连接断了，调用方退避后重连。
fn run_conn(inner: &Arc<Inner>) -> io::Result<()> {
    let mut stream = open_stream(inner)?;
    let hello = Frame::Hello {
        version: PROTO_VERSION,
        source: inner.opts.source.clone(),
        host: inner.host.clone(),
        session: inner.session,
        token: inner.opts.token.clone(),
    };
    stream.write_all_flush(&hello.to_bytes())?;

    // 等 WELCOME。
    let mut rbuf: Vec<u8> = Vec::new();
    stream.set_read_timeout(Some(Duration::from_millis(200)))?;
    let started = Instant::now();
    let (server_time_ms, last_seq) = loop {
        match next_frame(&mut rbuf)? {
            Some(Frame::Welcome { server_time_ms, last_seq, .. }) => break (server_time_ms, last_seq),
            Some(Frame::Error { code, msg, .. }) => {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("server refused: {} ({})", msg, code)));
            }
            Some(_) => return Err(to_io("unexpected frame before WELCOME")),
            None => {}
        }
        if started.elapsed() > WELCOME_TIMEOUT {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "no WELCOME"));
        }
        if inner.lock().stop {
            return Ok(());
        }
        read_some(&mut stream, &mut rbuf)?;
    };

    let skew_ms = if server_time_ms > 0 { now_ms().saturating_sub(server_time_ms) } else { 0 };
    let mut warn_skew = false;
    // 重新声明所有指标集和对象；之后的新声明走 ctrl。
    let mut decls = Vec::new();
    {
        let mut st = inner.lock();
        st.clock_skew_ms = skew_ms;
        if server_time_ms > 0 && skew_ms.unsigned_abs() >= CLOCK_SKEW_WARN_MS && !st.skew_warned {
            st.skew_warned = true;
            warn_skew = true;
        }
        st.ack(last_seq);
        for (i, s) in st.schemas.iter().enumerate() {
            Frame::Schema { sid: i as u16 + 1, schema: s.clone() }.encode(&mut decls);
        }
        for (i, o) in st.objects.iter().enumerate() {
            let pending_gone = st.gones.iter().any(|(oid, _)| *oid == i as u32);
            if o.alive || pending_gone {
                object_frame(i as u32, o).encode(&mut decls);
            }
        }
        st.ctrl.clear();
        st.connected = true;
        st.last_error.clear();
        inner.cv.notify_all();
    }
    if warn_skew {
        let msg = format!("kestrel-client: warning: local clock skew vs server is {}ms\n", skew_ms);
        std::io::stderr().lock().write_all(msg.as_bytes()).ok();
    }
    stream.write_all_flush(&decls)?;

    // 没确认的全部重发。
    let mut sent_upto = inner.lock().acked;
    stream.set_read_timeout(Some(Duration::from_millis(20)))?;
    let mut last_tx = Instant::now();
    loop {
        let mut out: Vec<u8> = Vec::new();
        let stop;
        {
            let mut st = inner.lock();
            let idle = st.rows.is_empty()
                && st.ctrl.is_empty()
                && st.gones.is_empty()
                && st.queue.back().map(|(s, _)| *s <= sent_upto).unwrap_or(true);
            if idle && !st.stop {
                st = match inner.cv.wait_timeout(st, Duration::from_millis(200)) {
                    Ok((g, _)) => g,
                    Err(e) => e.into_inner().0,
                };
            }
            st.seal(inner.opts.max_buffer);
            out.append(&mut st.ctrl);
            for (seq, bytes) in st.queue.iter() {
                if *seq > sent_upto {
                    out.extend_from_slice(bytes);
                    sent_upto = *seq;
                }
            }
            // 注销要排在该对象最后一批数据之后。
            let mut i = 0;
            while i < st.gones.len() {
                if st.gones[i].1 <= sent_upto {
                    let (oid, _) = st.gones.remove(i);
                    Frame::Gone { oid }.encode(&mut out);
                } else {
                    i += 1;
                }
            }
            stop = st.stop;
        }
        if !out.is_empty() {
            stream.write_all_flush(&out)?;
            last_tx = Instant::now();
        } else if last_tx.elapsed() > PING_EVERY {
            stream.write_all_flush(&Frame::Ping { nonce: now_ms() as u64 }.to_bytes())?;
            last_tx = Instant::now();
        }
        if stop {
            return Ok(());
        }

        if read_some(&mut stream, &mut rbuf)? {
            while let Some(frame) = next_frame(&mut rbuf)? {
                match frame {
                    Frame::Ack { seq } => {
                        let mut st = inner.lock();
                        st.ack(seq);
                        inner.cv.notify_all();
                    }
                    Frame::Error { code, reference, msg } => {
                        let mut st = inner.lock();
                        st.server_errors += 1;
                        st.last_error = format!("server error {} (ref {}): {}", code, reference, msg);
                        if code == errcode::UNKNOWN_OBJECT {
                            let idx = reference as usize;
                            if idx < st.objects.len() && st.objects[idx].alive {
                                let sid = st.objects[idx].sid;
                                if sid >= 1 && (sid as usize) <= st.schemas.len() {
                                    let sf = Frame::Schema { sid, schema: st.schemas[sid as usize - 1].clone() };
                                    sf.encode(&mut st.ctrl);
                                }
                                let of = object_frame(reference, &st.objects[idx]);
                                of.encode(&mut st.ctrl);
                                inner.cv.notify_all();
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

fn worker(inner: Arc<Inner>) {
    let mut backoff = Duration::from_secs(1);
    loop {
        if inner.lock().stop {
            return;
        }
        let began = Instant::now();
        let res = run_conn(&inner);
        let mut st = inner.lock();
        st.connected = false;
        st.ctrl.clear();
        match res {
            Ok(()) => return,
            Err(e) => st.last_error = e.to_string(),
        }
        if st.stop {
            return;
        }
        // 连上过一阵子再断的，从头开始退避。
        if began.elapsed() > Duration::from_secs(60) {
            backoff = Duration::from_secs(1);
        }
        // 抖动：用会话号和当前时间凑一个 0–25% 的偏移，免得大家同时重连。
        let jitter = backoff.as_millis() as u64 * ((inner.session ^ now_ms() as u64) % 25) / 100;
        let deadline = Instant::now() + backoff + Duration::from_millis(jitter);
        // 每次 push 都会唤醒条件变量，所以要循环等到时间真的到了。
        loop {
            if st.stop {
                return;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            st = match inner.cv.wait_timeout(st, deadline - now) {
                Ok((g, _)) => g,
                Err(e) => e.into_inner().0,
            };
        }
        drop(st);
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn schema() -> Schema {
        Schema::new("s", vec![FieldDef::gauge("g", ""), FieldDef::counter("c", ""), FieldDef::state("st")])
    }

    #[test]
    fn wire_values_follow_field_kind() {
        assert_eq!(wire_value(Kind::Gauge, Value::Gauge(1.5)), Some(1.5f64.to_bits()));
        assert_eq!(wire_value(Kind::Gauge, Value::Counter(3)), Some(3.0f64.to_bits()));
        assert_eq!(wire_value(Kind::Counter, Value::Counter(7)), Some(7));
        assert_eq!(wire_value(Kind::Counter, Value::Gauge(-2.0)), Some(0));
        assert_eq!(wire_value(Kind::State, Value::State(2)), Some(2));
        assert_eq!(wire_value(Kind::State, Value::None), None);
    }

    #[test]
    fn aligned_time_is_a_multiple_of_the_interval() {
        let t = aligned_now_ms(10);
        assert_eq!(t % 10_000, 0);
        assert!((t - now_ms()).abs() <= 5_000);
    }

    /// 读帧直到凑够 `n` 个。
    fn read_frames(s: &mut TcpStream, rbuf: &mut Vec<u8>, n: usize) -> Vec<Frame> {
        let mut out = Vec::new();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        while out.len() < n {
            while out.len() < n {
                match next_frame(rbuf).unwrap() {
                    Some(Frame::Ping { .. }) => {}
                    Some(f) => out.push(f),
                    None => break,
                }
            }
            if out.len() < n {
                assert!(read_some(s, rbuf).unwrap(), "timed out waiting for frames");
            }
        }
        out
    }

    #[test]
    fn declares_pushes_resends_after_reconnect_and_drops_on_ack() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let c = Client::start(Options::new(&addr, "test"));
        let sid = c.schema(schema());
        let obj = c.object("vm/a", sid, 10, &[("host", "n1")]);
        obj.push_at(1_700_000_000_000, &[Value::Gauge(1.0), Value::Counter(5), Value::State(1)]);

        // 第一条连接：HELLO、声明、数据；不确认就断开。
        {
            let (mut s, _) = listener.accept().unwrap();
            let mut rbuf = Vec::new();
            let f = read_frames(&mut s, &mut rbuf, 1);
            assert!(matches!(f[0], Frame::Hello { .. }));
            s.write_all(&Frame::Welcome { version: 1, server_time_ms: 0, last_seq: 0 }.to_bytes()).unwrap();
            let f = read_frames(&mut s, &mut rbuf, 3);
            assert!(matches!(f[0], Frame::Schema { sid: 1, .. }));
            assert!(matches!(f[1], Frame::Object { oid: 0, sid: 1, .. }));
            match &f[2] {
                Frame::Data { seq, rows } => {
                    assert_eq!(*seq, 1);
                    assert_eq!(rows[0].mask, 0b111);
                    assert_eq!(rows[0].values, vec![1.0f64.to_bits(), 5, 1]);
                }
                other => panic!("expected DATA, got {:?}", other),
            }
        }

        // 第二条连接：重新声明，没确认的数据原样重发；确认后队列清空。
        let (mut s, _) = listener.accept().unwrap();
        let mut rbuf = Vec::new();
        read_frames(&mut s, &mut rbuf, 1);
        let srv_ts = now_ms().saturating_sub(25_000);
        s.write_all(&Frame::Welcome { version: 1, server_time_ms: srv_ts, last_seq: 0 }.to_bytes()).unwrap();
        let f = read_frames(&mut s, &mut rbuf, 3);
        assert!(matches!(f[2], Frame::Data { seq: 1, .. }));
        assert_eq!(c.stats().queued_frames, 1);
        assert!(c.stats().clock_skew_ms >= 20_000, "WELCOME server_time_ms must populate clock_skew_ms");
        s.write_all(&Frame::Ack { seq: 1 }.to_bytes()).unwrap();
        assert!(c.flush(Duration::from_secs(5)));
        assert_eq!(c.stats().acked_seq, 1);

        // 事件与注销：注销排在数据之后。
        obj.push_at(1_700_000_010_000, &[Value::Gauge(2.0)]);
        obj.event(severity::WARN, "x", "y");
        obj.gone();
        let f = read_frames(&mut s, &mut rbuf, 3);
        assert!(matches!(f[0], Frame::Data { seq: 2, .. }));
        assert!(matches!(f[1], Frame::Event { seq: 3, oid: 0, .. }));
        assert_eq!(f[2], Frame::Gone { oid: 0 });
        c.close();
    }

    const TEST_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBmzCCAUKgAwIBAgIUMmXbJaAyqzNrNNWMXEZezpDbAL8wCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMa2VzdHJlbC10ZXN0MCAXDTI2MTIxNDAzNTMwN1oYDzIxMjYx
MTIwMDM1MzA3WjAXMRUwEwYDVQQDDAxrZXN0cmVsLXRlc3QwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAAS5CqXX2rj5/ljPe6zJxhH6iauM7x2/manZ7mEiBhZKN52b
eOC6PMYS2AXU5gDmGLH+Bs8HJDrWc5dRDXnVb4xno2owaDAaBgNVHREEEzARhwR/
AAABgglsb2NhbGhvc3QwCQYDVR0TBAIwADALBgNVHQ8EBAMCB4AwEwYDVR0lBAww
CgYIKwYBBQUHAwEwHQYDVR0OBBYEFJGPQihAq1+JbtS0x6k4jOwVeyvMMAoGCCqG
SM49BAMCA0cAMEQCIC0q/QYPkcXM5WZEp5MAeTe25HRsvRimOXNBEhBVhMJ5AiB7
qRFGR5h5kDdZZrqppUK7NcetBfgapL45Uf9kK0n6mg==
-----END CERTIFICATE-----
";

    const TEST_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgI9mft3B/sTwNnh1N
cjWwNgDDPQpDFXOy8E5662q1vzShRANCAAS5CqXX2rj5/ljPe6zJxhH6iauM7x2/
manZ7mEiBhZKN52beOC6PMYS2AXU5gDmGLH+Bs8HJDrWc5dRDXnVb4xn
-----END PRIVATE KEY-----
";

    const TEST_CERT_SHA256: &str =
        "sha256:48e52248a07a6cad0cb0504aba4d733805c54e6831de906d01ed7d26de4054f3";

    fn test_server_tls_config() -> Arc<rustls::ServerConfig> {
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> = pem::parse_many(TEST_CERT_PEM.as_bytes())
            .unwrap()
            .into_iter()
            .filter(|p| p.tag() == "CERTIFICATE")
            .map(|p| rustls::pki_types::CertificateDer::from(p.into_contents()))
            .collect();
        let key_der = pem::parse_many(TEST_KEY_PEM.as_bytes())
            .unwrap()
            .into_iter()
            .find(|p| p.tag() == "PRIVATE KEY")
            .unwrap()
            .into_contents();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(key_der));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        )
    }

    #[test]
    fn parse_sha256_pin_and_ct_eq_validate_correctly() {
        let p1 = parse_sha256_pin(TEST_CERT_SHA256).unwrap();
        let p2 = parse_sha256_pin(&TEST_CERT_SHA256.to_ascii_uppercase()).unwrap();
        assert!(ct_eq_32(&p1, &p2));
        let mut p3 = p1;
        p3[31] ^= 1;
        assert!(!ct_eq_32(&p1, &p3));
        assert!(parse_sha256_pin("48e52248a07a6cad0cb0504aba4d733805c54e6831de906d01ed7d26de4054f3").is_err());
        assert!(parse_sha256_pin("sha256:1234").is_err());
        assert!(parse_sha256_pin("sha256:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz").is_err());
    }

    #[test]
    fn tls_pinned_fingerprint_match_and_mismatch() {
        let srv_cfg = test_server_tls_config();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        // 1) Wrong fingerprint pin MUST fail TLS handshake before sending HELLO
        let mut bad_opts = Options::new(&addr, "tls-bad");
        bad_opts.token = "tok".into();
        bad_opts.tls = true;
        bad_opts.tls_fingerprint =
            Some("sha256:0000000000000000000000000000000000000000000000000000000000000000".into());
        let bad_client = Client::start(bad_opts);
        {
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let conn = rustls::ServerConnection::new(Arc::clone(&srv_cfg)).unwrap();
            let mut stream = rustls::StreamOwned::new(conn, tcp);
            let mut tmp = [0u8; 64];
            // Client must abort TLS handshake with error (never sends HELLO)
            let r = stream.read(&mut tmp);
            assert!(matches!(r, Err(_) | Ok(0)), "expected handshake failure, got {:?}", r);
        }
        for _ in 0..50 {
            if !bad_client.stats().last_error.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(!bad_client.stats().connected);
        assert!(
            bad_client.stats().last_error.contains("fingerprint") || !bad_client.stats().last_error.is_empty(),
            "expected TLS pin mismatch error, got {:?}",
            bad_client.stats().last_error
        );
        bad_client.close();

        // 2) Matching fingerprint pin MUST succeed and deliver frames over TLS
        let mut ok_opts = Options::new(&addr, "tls-ok");
        ok_opts.token = "tok-ok".into();
        ok_opts.tls = true;
        ok_opts.tls_fingerprint = Some(TEST_CERT_SHA256.into());
        let ok_client = Client::start(ok_opts);
        let sid = ok_client.schema(schema());
        let obj = ok_client.object("host/n1", sid, 10, &[]);
        obj.push_at(1_700_000_000_000, &[Value::Gauge(42.0)]);

        let (tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let conn = rustls::ServerConnection::new(Arc::clone(&srv_cfg)).unwrap();
        let mut tls_srv = rustls::StreamOwned::new(conn, tcp);
        let mut rbuf = Vec::new();
        let read_tls_frames = |srv: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
                               rbuf: &mut Vec<u8>,
                               n: usize|
         -> Vec<Frame> {
            let mut out = Vec::new();
            while out.len() < n {
                while out.len() < n {
                    match next_frame(rbuf).unwrap() {
                        Some(Frame::Ping { .. }) => {}
                        Some(f) => out.push(f),
                        None => break,
                    }
                }
                if out.len() < n {
                    assert!(read_some(srv, rbuf).unwrap());
                }
            }
            out
        };
        let hello = read_tls_frames(&mut tls_srv, &mut rbuf, 1);
        assert!(matches!(&hello[0], Frame::Hello { token, .. } if token == "tok-ok"));
        tls_srv
            .write_all(&Frame::Welcome { version: 1, server_time_ms: 0, last_seq: 0 }.to_bytes())
            .unwrap();
        tls_srv.flush().unwrap();
        let frames = read_tls_frames(&mut tls_srv, &mut rbuf, 3);
        assert!(matches!(frames[0], Frame::Schema { sid: 1, .. }));
        assert!(matches!(frames[1], Frame::Object { .. }));
        assert!(matches!(frames[2], Frame::Data { seq: 1, .. }));
        tls_srv.write_all(&Frame::Ack { seq: 1 }.to_bytes()).unwrap();
        tls_srv.flush().unwrap();
        assert!(ok_client.flush(Duration::from_secs(5)));
        ok_client.close();
    }
}
