//! 查询接口（设计 §9）：最小的 HTTP/1.1 GET + JSON。每个请求一条连接，答完即关。
//!
//! 只看内存的请求（objects、latest、stats）当场答。要读文件的（series、bursts、events）分两步：
//! 这里在主线程校验参数、向 Store 取一个查询计划，包成 [`Job`] 交给查询线程去读文件；
//! 查询线程返回一个 [`Finish`]，主线程拿它（需要时再看一眼 Store）得到最终的响应字节。

use kestrel_proto::Kind;
use kestrel_store::{Event, ObjMeta, ObjState, Series, Store, StoreError};

use crate::json;

/// 请求头的上限；超过还没见到空行就断开。
pub const MAX_HEADER: usize = 16 * 1024;

/// 查询线程做完后交回主线程的收尾：给出完整的响应字节。大多数查询在查询线程里已经拼好了，
/// 这一步只是把字节递出来；事件查询要在这里按对象 id 补上键。
pub type Finish = Box<dyn FnOnce(&Store) -> Vec<u8> + Send>;
/// 交给查询线程执行的部分：读文件、解码、拼 JSON。不碰 Store。
pub type Job = Box<dyn FnOnce() -> Finish + Send>;

/// [`handle`] 的结果。
pub enum Reply {
    /// 当场答完。
    Now(Vec<u8>),
    /// 要读文件，交给查询线程。
    Later(Job),
}

fn ready(bytes: Vec<u8>) -> Finish {
    Box::new(move |_: &Store| bytes)
}

/// 主循环提供给 `/api/v1/stats` 的服务端自身数据。
pub struct ServerInfo {
    pub started: u32,
    pub ingest_conns: usize,
    pub http_conns: usize,
    pub frames: u64,
    pub acks: u64,
    pub sync_errors: u64,
    pub sessions: usize,
    /// 最近一次、最慢一次落盘（写文件，不含 syncfs）与 syncfs 各花了多少毫秒。
    pub flush_ms_last: u64,
    pub flush_ms_max: u64,
    pub sync_ms_last: u64,
    pub sync_ms_max: u64,
    /// 周期维护（判失联、删过期窗口、封存）最慢一次花了多少毫秒。
    pub tick_ms_max: u64,
    /// 后台封存最近一次、最慢一次花了多少毫秒（不占主循环）。
    pub seal_ms_last: u64,
    pub seal_ms_max: u64,
    /// 交给查询线程的请求数、此刻还没答完的个数。
    pub queries_async: u64,
    pub queries_pending: usize,
    /// 这类请求从收到到答复就绪，最近一次、最慢一次花了多少毫秒（含排队和读盘）。
    pub query_ms_last: u64,
    pub query_ms_max: u64,
    /// 主循环在单个查询请求上（解析、定计划、收尾）最多被占了多少毫秒。
    pub http_main_ms_max: u64,
}

pub struct Request {
    pub path: String,
    pub params: Vec<(String, String)>,
}

impl Request {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.params.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 在缓冲区里找一个完整的请求头。`Ok(None)`：还没收全。`Err`：不是能处理的请求。
pub fn parse_request(buf: &[u8]) -> Result<Option<Request>, &'static str> {
    let end = match buf.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(p) => p,
        None => {
            if buf.len() > MAX_HEADER {
                return Err("header too large");
            }
            return Ok(None);
        }
    };
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| "header is not utf-8")?;
    let line = head.lines().next().unwrap_or("");
    let mut it = line.split(' ');
    let method = it.next().unwrap_or("");
    let target = it.next().unwrap_or("");
    if method != "GET" {
        return Err("only GET is supported");
    }
    if !target.starts_with('/') {
        return Err("bad request target");
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let mut params = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some(kv) => kv,
            None => (pair, ""),
        };
        params.push((url_decode(k), url_decode(v)));
    }
    Ok(Some(Request { path: url_decode(path), params }))
}

/// 拼一个完整的响应（状态行 + 头 + 体）。
pub fn response(status: u16, body: &str) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "Internal Server Error",
    };
    let mut out = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        reason,
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body.as_bytes());
    out
}

pub fn fail(status: u16, msg: &str) -> Vec<u8> {
    response(status, &json::obj(&[("error", json::s(msg))]))
}

fn store_fail(e: StoreError) -> Vec<u8> {
    match e {
        StoreError::NotFound => fail(404, "not found"),
        StoreError::Invalid(m) => fail(400, &m),
        StoreError::Forbidden(m) => fail(403, &m),
        StoreError::StoreFull => fail(507, "store full: disk quota or free space floor reached"),
        StoreError::Io(e) => fail(500, &e.to_string()),
    }
}

/// 时间参数（秒）：缺省用 `default`；不大于 0 的值表示相对当前时间。
fn time_param(req: &Request, name: &str, default: u32, now: u32) -> Result<u32, Vec<u8>> {
    match req.get(name) {
        None => Ok(default),
        Some(v) => match v.parse::<i64>() {
            Ok(x) if x <= 0 => Ok((now as i64 + x).max(0) as u32),
            Ok(x) => Ok(x.min(u32::MAX as i64) as u32),
            Err(_) => Err(fail(400, &format!("bad {}", name))),
        },
    }
}

fn uint_param(req: &Request, name: &str, default: u64) -> Result<u64, Vec<u8>> {
    match req.get(name) {
        None => Ok(default),
        Some(v) => v.parse::<u64>().map_err(|_| fail(400, &format!("bad {}", name))),
    }
}

/// 从 `id=` 或 `key=` 找对象。
fn object_param(store: &Store, req: &Request) -> Result<u64, Vec<u8>> {
    if let Some(v) = req.get("id") {
        let id = v.parse::<u64>().map_err(|_| fail(400, "bad id"))?;
        if store.object(id).is_none() {
            return Err(fail(404, "no such object"));
        }
        return Ok(id);
    }
    match req.get("key") {
        Some(k) => store.id_of(k).ok_or_else(|| fail(404, "no such object")),
        None => Err(fail(400, "need key or id")),
    }
}

/// `class`、`state`、`prefix`、`attr.<k>` 这几个筛选条件。
fn matches_filters(m: &ObjMeta, req: &Request) -> bool {
    for (k, v) in &req.params {
        let ok = match k.as_str() {
            "class" => m.class() == v.as_str(),
            "state" => m.state.name() == v.as_str(),
            "prefix" => m.key.starts_with(v.as_str()),
            other => match other.strip_prefix("attr.") {
                Some(name) => m.attr(name) == Some(v.as_str()),
                None => true,
            },
        };
        if !ok {
            return false;
        }
    }
    true
}

fn objects(store: &Store, req: &Request) -> Vec<u8> {
    let limit = match uint_param(req, "limit", 10_000) {
        Ok(v) => v as usize,
        Err(e) => return e,
    };
    let with_schema = req.get("schema") == Some("1");
    let mut list: Vec<&ObjMeta> = store.objects().filter(|m| matches_filters(m, req)).collect();
    list.sort_by(|a, b| a.key.cmp(&b.key));
    let total = list.len();
    let mut items = Vec::with_capacity(total.min(limit));
    for m in list.into_iter().take(limit) {
        let attrs: Vec<(&str, String)> = m.attrs.iter().map(|(k, v)| (k.as_str(), json::s(v))).collect();
        let mut fields: Vec<(&str, String)> = vec![
            ("id", json::int(m.id)),
            ("key", json::s(&m.key)),
            ("class", json::s(m.class())),
            ("state", json::s(m.state.name())),
            ("state_since", json::int(m.state_since)),
            ("interval", json::int(m.interval)),
            ("ttl", json::int(m.ttl)),
            ("source", json::s(&m.source)),
            ("host", json::s(&m.host)),
            ("owner", json::s(&m.owner)),
            ("created", json::int(m.created)),
            ("last_data", json::int(m.last_data)),
            ("attrs", json::obj(&attrs)),
            ("schema", json::s(&m.schema.name)),
        ];
        if with_schema {
            let fs: Vec<String> = m
                .schema
                .fields
                .iter()
                .map(|f| {
                    json::obj(&[
                        ("name", json::s(&f.name)),
                        ("kind", json::s(f.kind.name())),
                        ("unit", json::s(&f.unit)),
                        ("floor", json::num(f.floor)),
                    ])
                })
                .collect();
            fields.push(("fields", json::arr(&fs)));
        }
        items.push(json::obj(&fields));
    }
    response(200, &json::obj(&[("total", json::int(total)), ("objects", json::arr(&items))]))
}

fn latest(store: &Store, req: &Request, now: u32) -> Vec<u8> {
    let field = match req.get("field") {
        Some(f) => f,
        None => return fail(400, "need field"),
    };
    let limit = match uint_param(req, "limit", 100) {
        Ok(v) => v as usize,
        Err(e) => return e,
    };
    let asc = req.get("order") == Some("asc");
    let mut rows: Vec<(f64, u32, &ObjMeta)> = Vec::new();
    for m in store.objects() {
        if m.state != ObjState::Live || !matches_filters(m, req) {
            continue;
        }
        let idx = match m.schema.field_index(field) {
            Some(i) => i,
            None => continue,
        };
        if let Some((t, vals)) = store.latest(m.id) {
            let v = vals[idx];
            // Do not show expired data during startup grace or between ticks.
            if now.saturating_sub(t) <= m.ttl && !v.is_nan() {
                rows.push((v, t, m));
            }
        }
    }
    rows.sort_by(|a, b| {
        let o = a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal);
        if asc { o } else { o.reverse() }
    });
    let total = rows.len();
    let items: Vec<String> = rows
        .iter()
        .take(limit)
        .map(|(v, t, m)| {
            json::obj(&[("key", json::s(&m.key)), ("id", json::int(m.id)), ("t", json::int(*t)), ("v", json::num(*v))])
        })
        .collect();
    response(200, &json::obj(&[("field", json::s(field)), ("total", json::int(total)), ("values", json::arr(&items))]))
}

fn series(store: &mut Store, req: &Request, now: u32) -> Result<Job, Vec<u8>> {
    let id = object_param(store, req)?;
    let to = time_param(req, "to", now, now)?;
    let from = time_param(req, "from", to.saturating_sub(3600), now)?;
    let points = uint_param(req, "points", 600)?.clamp(1, 100_000) as u32;
    let tier = match req.get("tier") {
        None => None,
        Some(v) => match v.parse::<usize>() {
            Ok(t) => Some(t),
            Err(_) => return Err(fail(400, "bad tier")),
        },
    };
    let fields: Vec<String> = match req.get("fields") {
        Some(f) => f.split(',').filter(|s| !s.is_empty()).map(|s| s.to_string()).collect(),
        None => Vec::new(),
    };
    let q = store.plan_series(id, &fields, from, to, points, tier, now).map_err(store_fail)?;
    Ok(Box::new(move || {
        ready(match q.run() {
            Ok(sr) => render_series(id, from, to, &sr),
            Err(e) => store_fail(e),
        })
    }))
}

fn render_series(id: u64, from: u32, to: u32, sr: &Series) -> Vec<u8> {
    let cols: Vec<String> = sr
        .cols
        .iter()
        .map(|c| {
            let mut f: Vec<(&str, String)> =
                vec![("name", json::s(&c.name)), ("kind", json::s(c.kind.name())), ("unit", json::s(&c.unit))];
            if sr.raw {
                f.push(("v", json::nums(&c.v)));
            } else if c.kind == Kind::State {
                f.push(("last", json::nums(&c.v)));
                f.push(("changes", json::ints(&c.count)));
                f.push(("seen", json::ints(&c.mask)));
            } else {
                f.push(("avg", json::nums(&c.v)));
                f.push(("min", json::nums(&c.min)));
                f.push(("max", json::nums(&c.max)));
                f.push(("count", json::ints(&c.count)));
                f.push(("tmax", json::ints(&c.tmax)));
            }
            json::obj(&f)
        })
        .collect();
    response(
        200,
        &json::obj(&[
            ("id", json::int(id)),
            ("tier", json::int(sr.tier)),
            ("step", json::int(sr.step)),
            ("raw", json::boolean(sr.raw)),
            ("from", json::int(from)),
            ("to", json::int(to)),
            ("t", json::ints(&sr.t)),
            ("fields", json::arr(&cols)),
        ]),
    )
}

fn bursts(store: &Store, req: &Request, now: u32) -> Result<Job, Vec<u8>> {
    let id = object_param(store, req)?;
    let to = time_param(req, "to", now, now)?;
    let from = time_param(req, "from", 0, now)?;
    let with_data = req.get("data") != Some("0");
    let names: Vec<String> = match store.object(id) {
        Some(m) => m.schema.fields.iter().map(|f| f.name.clone()).collect(),
        None => return Err(fail(404, "no such object")),
    };
    let q = store.plan_bursts(id, from, to).map_err(store_fail)?;
    Ok(Box::new(move || {
        ready(match q.run() {
            Ok(segs) => render_bursts(id, &names, with_data, &segs),
            Err(e) => store_fail(e),
        })
    }))
}

fn render_bursts(id: u64, names: &[String], with_data: bool, segs: &[kestrel_store::Segment]) -> Vec<u8> {
    let items: Vec<String> = segs
        .iter()
        .map(|sg| {
            let hot: Vec<String> = names
                .iter()
                .enumerate()
                .filter(|(i, _)| *i < 64 && sg.mask & (1u64 << *i) != 0)
                .map(|(_, n)| json::s(n))
                .collect();
            let mut f: Vec<(&str, String)> = vec![
                ("from", json::int(sg.t_start)),
                ("to", json::int(sg.t_end)),
                ("step", json::int(sg.step)),
                ("score", json::num(sg.score as f64)),
                ("peak_t", json::int(sg.peak_t)),
                ("triggered", json::arr(&hot)),
                ("points", json::int(sg.rows.len())),
            ];
            if with_data {
                let t: Vec<u32> = sg.rows.iter().map(|r| r.0).collect();
                f.push(("t", json::ints(&t)));
                let cols: Vec<String> = names
                    .iter()
                    .enumerate()
                    .map(|(i, n)| {
                        let v: Vec<f64> = sg.rows.iter().map(|r| r.1.get(i).copied().unwrap_or(f64::NAN)).collect();
                        json::obj(&[("name", json::s(n)), ("v", json::nums(&v))])
                    })
                    .collect();
                f.push(("fields", json::arr(&cols)));
            }
            json::obj(&f)
        })
        .collect();
    response(200, &json::obj(&[("id", json::int(id)), ("bursts", json::arr(&items))]))
}

fn events(store: &mut Store, req: &Request, now: u32) -> Result<Job, Vec<u8>> {
    let to = time_param(req, "to", now, now)?;
    let from = time_param(req, "from", to.saturating_sub(3600), now)?;
    let limit = uint_param(req, "limit", 1000)? as usize;
    let obj = if req.get("id").is_some() || req.get("key").is_some() {
        Some(object_param(store, req)?)
    } else {
        None
    };
    // `to` 那一秒整个算在内。
    let q = store.plan_events(from as i64 * 1000, to as i64 * 1000 + 999, obj, limit).map_err(store_fail)?;
    Ok(Box::new(move || {
        let res = q.run();
        // 事件里只有对象 id，键要回到主线程查。
        let fin: Finish = Box::new(move |store: &Store| match res {
            Ok(evs) => render_events(store, &evs),
            Err(e) => store_fail(e),
        });
        fin
    }))
}

fn render_events(store: &Store, evs: &[Event]) -> Vec<u8> {
    let items: Vec<String> = evs
        .iter()
        .map(|e| {
            let key = if e.obj == 0 {
                "null".to_string()
            } else {
                match store.object(e.obj) {
                    Some(m) => json::s(&m.key),
                    None => "null".to_string(),
                }
            };
            json::obj(&[
                ("t_ms", json::int(e.ts_ms)),
                ("id", json::int(e.obj)),
                ("key", key),
                ("severity", json::int(e.severity)),
                ("source", json::s(&e.source)),
                ("code", json::s(&e.code)),
                ("text", json::s(&e.text)),
            ])
        })
        .collect();
    response(200, &json::obj(&[("events", json::arr(&items))]))
}

fn stats(store: &Store, info: &ServerInfo, now: u32) -> Vec<u8> {
    let (mut live, mut stale, mut retired) = (0u64, 0u64, 0u64);
    for m in store.objects() {
        match m.state {
            ObjState::Live => live += 1,
            ObjState::Stale => stale += 1,
            ObjState::Retired => retired += 1,
        }
    }
    let st = store.stats();
    let sg = store.seg_stats();
    let (windows, windows_open) = store.seg_windows();
    response(
        200,
        &json::obj(&[
            ("uptime", json::int(now.saturating_sub(info.started))),
            ("objects_live", json::int(live)),
            ("objects_stale", json::int(stale)),
            ("objects_retired", json::int(retired)),
            ("objects_loaded", json::int(store.loaded())),
            ("ingest_conns", json::int(info.ingest_conns)),
            ("http_conns", json::int(info.http_conns)),
            ("sessions", json::int(info.sessions)),
            ("frames", json::int(info.frames)),
            ("acks", json::int(info.acks)),
            ("sync_errors", json::int(info.sync_errors)),
            ("flush_ms_last", json::int(info.flush_ms_last)),
            ("flush_ms_max", json::int(info.flush_ms_max)),
            ("sync_ms_last", json::int(info.sync_ms_last)),
            ("sync_ms_max", json::int(info.sync_ms_max)),
            ("tick_ms_max", json::int(info.tick_ms_max)),
            ("seal_ms_last", json::int(info.seal_ms_last)),
            ("seal_ms_max", json::int(info.seal_ms_max)),
            ("queries_async", json::int(info.queries_async)),
            ("queries_pending", json::int(info.queries_pending)),
            ("query_ms_last", json::int(info.query_ms_last)),
            ("query_ms_max", json::int(info.query_ms_max)),
            ("http_main_ms_max", json::int(info.http_main_ms_max)),
            ("rows_ok", json::int(st.rows_ok)),
            ("rows_dup", json::int(st.rows_dup)),
            ("rows_rejected", json::int(st.rows_rejected)),
            ("rows_out_of_range", json::int(st.rows_out_of_range)),
            ("events", json::int(st.events)),
            ("bursts", json::int(st.bursts)),
            ("flushes", json::int(st.flushes)),
            ("flush_errors", json::int(st.flush_errors)),
            ("loads", json::int(st.loads)),
            ("io_errors", json::int(st.io_errors)),
            ("seg_windows", json::int(windows)),
            ("seg_windows_open", json::int(windows_open)),
            ("seg_blocks", json::int(sg.blocks)),
            ("seg_bytes_appended", json::int(sg.bytes_appended)),
            ("seg_seals", json::int(sg.seals)),
            ("seg_bytes_sealed", json::int(sg.bytes_sealed)),
            ("seg_windows_expired", json::int(sg.windows_expired)),
        ]),
    )
}

/// 处理一个请求：只看内存的当场答，要读文件的返回一个交给查询线程的任务。
pub fn handle(store: &mut Store, info: &ServerInfo, req: &Request, now: u32) -> Reply {
    let later = |r: Result<Job, Vec<u8>>| match r {
        Ok(job) => Reply::Later(job),
        Err(resp) => Reply::Now(resp),
    };
    match req.path.as_str() {
        "/api/v1/objects" => Reply::Now(objects(store, req)),
        "/api/v1/latest" => Reply::Now(latest(store, req, now)),
        "/api/v1/series" => later(series(store, req, now)),
        "/api/v1/bursts" => later(bursts(store, req, now)),
        "/api/v1/events" => later(events(store, req, now)),
        "/api/v1/stats" => Reply::Now(stats(store, info, now)),
        _ => Reply::Now(fail(404, "unknown path")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_request_line_and_query() {
        let r = parse_request(b"GET /api/v1/series?key=vm%2Fa&from=-600&fields=cpu,mem&x HTTP/1.1\r\nHost: h\r\n\r\n")
            .unwrap()
            .unwrap();
        assert_eq!(r.path, "/api/v1/series");
        assert_eq!(r.get("key"), Some("vm/a"));
        assert_eq!(r.get("from"), Some("-600"));
        assert_eq!(r.get("fields"), Some("cpu,mem"));
        assert_eq!(r.get("x"), Some(""));
        assert_eq!(r.get("nope"), None);
    }

    #[test]
    fn latest_filters_expired_rows_before_the_next_tick() {
        use kestrel_proto::{FieldDef, Schema};
        let dir = std::env::temp_dir().join(format!("kst-http-ttl-{}", std::process::id()));
        let mut store = Store::open(&dir, Default::default(), 1000).unwrap();
        let schema = Schema::new("host", vec![FieldDef::gauge("cpu", "%")]);
        let id = store.register("host/a", &schema, 10, 30, &[], "test", "n1", 1000).unwrap();
        store.push(id, 1000000, 1, &[0f64.to_bits()], 1000).unwrap();
        let req = parse_request(b"GET /api/v1/latest?field=cpu HTTP/1.1\r\n\r\n").unwrap().unwrap();
        let body = |now| String::from_utf8(latest(&store, &req, now)).unwrap();
        assert!(body(1030).contains("host/a"), "a real zero is still valid at the TTL boundary");
        assert!(!body(1031).contains("host/a"), "stale value must not rank as zero");
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn incomplete_and_bad_requests() {
        assert!(parse_request(b"GET / HTTP/1.1\r\nHost: h\r\n").unwrap().is_none());
        assert!(parse_request(b"POST / HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_request(&vec![b'a'; MAX_HEADER + 1]).is_err());
    }

    #[test]
    fn url_decoding() {
        assert_eq!(url_decode("a%20b+c%2f%zz%4"), "a b c/%zz%4");
        assert_eq!(url_decode("%E4%B8%AD"), "中");
    }

    #[test]
    fn response_has_length_and_close() {
        let r = String::from_utf8(response(200, "{}")).unwrap();
        assert!(r.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(r.contains("Content-Length: 2\r\n"));
        assert!(r.ends_with("\r\n\r\n{}"));
    }
}
