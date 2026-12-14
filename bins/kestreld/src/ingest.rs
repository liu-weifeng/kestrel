//! 接入：处理底层推来的帧（设计 §3）。
//!
//! 每条连接一个 [`IngestState`]，记着连接内的认证主体、指标集编号、对象编号各自对应什么。
//! 这里只动内存和 Store；何时落盘、何时回 ACK 由主循环安排（§3.4）。

use std::collections::{HashMap, HashSet};

use kestrel_proto::{errcode, Frame, Schema, OID_NONE, PROTO_VERSION};
use kestrel_store::{class_of, PushError, Store, StoreError};

use crate::auth::{AuthStore, Principal};
use crate::config::Config;

const MAX_UNKNOWN_OIDS_PER_FRAME: usize = 64;

/// 严格按主机前缀隔离的对象类别：`key.split('/').nth(1)` 必须等于认证后的 `host_id`（OT-S26）。
const HOST_SCOPED_CLASSES: &[&str] = &[
    "host",
    "hostnic",
    "hostfs",
    "ds",
    "plan",
    "drarch",
    "drcache",
    "drhost",
    "drstream",
    "drshiphost",
];

/// 可随热迁移跨主机交接的 VM 对象类别（需要 `allow_vm = true`，OT-S26）。
const VM_CLASSES: &[&str] = &[
    "vm",
    "vmdisk",
    "vmnic",
    "guest",
    "guestfs",
    "vmtier",
];

/// 集群级 Petrel 对象类别（需要 `allow_petrel = true`，支持 Mon 切换交接，OT-S26）。
const PETREL_CLASSES: &[&str] = &[
    "petrel",
    "petrelosd",
    "petrelpool",
];

/// 一个会话（底层进程的一次运行）在服务端的记忆，跨连接保留，用来给重传去重。
#[derive(Clone, Copy, Debug, Default)]
pub struct Session {
    /// 已收下（已进内存）的最大序号。
    pub recv_seq: u64,
    /// 已落盘并确认过的最大序号。
    pub acked: u64,
    pub last_seen: u32,
}

#[derive(Default)]
pub struct IngestState {
    pub hello: bool,
    pub principal: Option<Principal>,
    pub auth_gen: u64,
    pub source: String,
    pub host: String,
    pub session: u64,
    pub schemas: HashMap<u16, Schema>,
    /// 连接内对象编号 → 对象 id。
    pub objects: HashMap<u32, u64>,
    pub recv_seq: u64,
    pub rows: u64,
}

impl IngestState {
    pub fn session_key(&self) -> (String, u64) {
        let pid = self.principal.as_ref().map(|p| p.id()).unwrap_or("");
        (pid.to_string(), self.session)
    }

    pub fn owner(&self) -> &str {
        self.principal.as_ref().map(|p| p.owner()).unwrap_or("")
    }
}

fn error(out: &mut Vec<u8>, code: u16, reference: u32, msg: &str) {
    Frame::Error { code, reference, msg: msg.to_string() }.encode(out);
}

/// 校验当前认证主体是否允许注册/刷新 `key`（严禁信任 `Frame::Hello.host`，只认 `st.principal`）。
/// 返回 `Ok(allow_handover)` 表示允许，`allow_handover = true` 表示允许不活跃时跨主机交接归属。
fn authorize_object(store: &Store, principal: Option<&Principal>, key: &str) -> Result<bool, String> {
    let principal = principal.ok_or_else(|| "unauthenticated connection".to_string())?;
    let (host_id, allow_vm, allow_petrel) = match principal {
        Principal::LegacyGlobal | Principal::Insecure => return Ok(false),
        Principal::Host { host_id, allow_vm, allow_petrel } => (host_id.as_str(), *allow_vm, *allow_petrel),
    };
    let class = class_of(key);
    if HOST_SCOPED_CLASSES.contains(&class) {
        if key.split('/').nth(1) != Some(host_id) {
            return Err(format!(
                "host '{}' is not allowed to register host-scoped key '{}'",
                host_id, key
            ));
        }
        return Ok(false);
    }
    if VM_CLASSES.contains(&class) {
        if !allow_vm {
            return Err(format!(
                "host '{}' lacks allow_vm permission for key '{}'",
                host_id, key
            ));
        }
        return Ok(true);
    }
    if PETREL_CLASSES.contains(&class) {
        if !allow_petrel {
            return Err(format!(
                "host '{}' lacks allow_petrel permission for key '{}'",
                host_id, key
            ));
        }
        return Ok(true);
    }
    // 未知/其他类别：仅允许已归属当前 host_id 或旧记录（空 owner）的对象，拒绝新建或越权访问。
    match store.id_of(key).and_then(|id| store.object(id)) {
        Some(m) if m.owner.is_empty() || m.owner == host_id => Ok(false),
        Some(m) => Err(format!(
            "host '{}' is not allowed to access object '{}' owned by '{}'",
            host_id, key, m.owner
        )),
        None => Err(format!(
            "host '{}' is not allowed to register unknown class '{}' in key '{}'",
            host_id, class, key
        )),
    }
}

fn handle_data_frame(
    store: &mut Store,
    st: &mut IngestState,
    seq: u64,
    rows: &[kestrel_proto::Row],
    now: u32,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if seq <= st.recv_seq {
        return Ok(());
    }
    let caller_owner = st.owner().to_string();
    // RV-37(3)：对同一 DATA 帧里的所有不同未知/已退役对象编号逐一返回 UNKNOWN_OBJECT，使多对象恢复一轮完成。
    let mut unknown_oids: HashSet<u32> = HashSet::new();
    let mut auth_denied_oids: HashSet<u32> = HashSet::new();
    let mut told_rejected = false;
    let mut transient_err: Option<String> = None;
    for r in rows {
        let id = match st.objects.get(&r.oid) {
            Some(id) => *id,
            None => {
                if unknown_oids.len() < MAX_UNKNOWN_OIDS_PER_FRAME && unknown_oids.insert(r.oid) {
                    error(out, errcode::UNKNOWN_OBJECT, r.oid, "object not registered on this connection");
                }
                continue;
            }
        };
        if !caller_owner.is_empty() {
            if let Some(meta) = store.object(id) {
                if !meta.owner.is_empty() && meta.owner != caller_owner {
                    st.objects.remove(&r.oid);
                    if auth_denied_oids.len() < MAX_UNKNOWN_OIDS_PER_FRAME && auth_denied_oids.insert(r.oid) {
                        error(out, errcode::AUTH, r.oid, "object ownership transferred to another host");
                    }
                    continue;
                }
            }
        }
        match store.push(id, r.ts_ms, r.mask, &r.values, now) {
            Ok(()) => st.rows += 1,
            Err(PushError::Duplicate) => {}
            Err(PushError::UnknownObject) => {
                st.objects.remove(&r.oid);
                if unknown_oids.len() < MAX_UNKNOWN_OIDS_PER_FRAME && unknown_oids.insert(r.oid) {
                    error(out, errcode::UNKNOWN_OBJECT, r.oid, "object is retired; register it again");
                }
            }
            Err(PushError::OutOfRange) => {
                // OT-S05（§3.3）：时间越界拒收限频告警，避免静默丢数无迹可寻。
                log_rl!(
                    crate::log::Level::Warn,
                    "ingest {}@{}: row ts_ms={} out of range for oid={} (now={}s, max_skew={}s)",
                    st.source,
                    st.host,
                    r.ts_ms,
                    r.oid,
                    now,
                    store.cfg().max_skew
                );
                if !told_rejected {
                    told_rejected = true;
                    error(out, errcode::ROW_REJECTED, r.oid, "row rejected: timestamp out of range");
                }
            }
            Err(PushError::BadRow) => {
                if !told_rejected {
                    told_rejected = true;
                    error(out, errcode::ROW_REJECTED, r.oid, "row rejected: malformed field mask or values");
                }
            }
            Err(PushError::StoreFull) => {
                // OT-S17（§3.3 / S-4）：瞬态存储故障绝不推进 recv_seq，回 INTERNAL 后断开连接触发 SDK 重连重发。
                error(out, errcode::INTERNAL, r.oid, "store full: disk quota or free space floor reached");
                transient_err = Some("transient store full during data ingest".to_string());
                break;
            }
            Err(PushError::Io(e)) => {
                let msg = format!("io error: {}", e);
                error(out, errcode::INTERNAL, r.oid, &msg);
                transient_err = Some(msg);
                break;
            }
        }
    }
    if let Some(err) = transient_err {
        return Err(err);
    }
    st.recv_seq = seq;
    Ok(())
}

fn handle_hello(
    sessions: &mut HashMap<(String, u64), Session>,
    cfg: &Config,
    auth: &AuthStore,
    st: &mut IngestState,
    ty: u8,
    frame: Frame,
    now: u32,
    now_ms: i64,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    match frame {
        Frame::Hello { version, source, host, session, token } => {
            if version != PROTO_VERSION {
                error(out, errcode::BAD_VERSION, version as u32, "unsupported protocol version");
                return Err(format!("unsupported protocol version {}", version));
            }
            // 纵深防御（SYS-35b）：未显式放行且当前没有任何有效令牌时，拒绝一切接入。
            if !cfg.allow_insecure_no_auth && !auth.has_any_tokens() {
                error(out, errcode::AUTH, 0, "authentication required: no valid tokens configured");
                return Err("no valid tokens configured (SYS-35b)".to_string());
            }
            let (principal, auth_gen) = match auth.authenticate(&token) {
                Some(p) => p,
                None => {
                    error(out, errcode::AUTH, 0, "bad token");
                    return Err("bad token".to_string());
                }
            };
            if matches!(principal, Principal::LegacyGlobal) {
                log_warn!(
                    "ingest {}@{}: authenticated with legacy global token (deprecated; migrate to per-host tokens_dir)",
                    source,
                    host
                );
            }
            let skey = (principal.id().to_string(), session);
            let sess = sessions.entry(skey).or_default();
            sess.last_seen = now;
            st.hello = true;
            st.principal = Some(principal);
            st.auth_gen = auth_gen;
            st.source = source;
            st.host = host;
            st.session = session;
            // 这个会话以前收下的不再重复处理（它们已在内存里，下次落盘后确认）。
            st.recv_seq = sess.recv_seq;
            Frame::Welcome { version: PROTO_VERSION, server_time_ms: now_ms, last_seq: sess.acked }.encode(out);
            Ok(())
        }
        _ => {
            error(out, errcode::BAD_FRAME, ty as u32, "expected HELLO");
            Err("frame before HELLO".to_string())
        }
    }
}

/// 处理一帧。回给对端的帧追加到 `out`。
/// 返回 `Err` 表示这条连接应该在把 `out` 发完后断开。
#[allow(clippy::too_many_arguments)]
pub fn handle(
    store: &mut Store,
    sessions: &mut HashMap<(String, u64), Session>,
    cfg: &Config,
    auth: &AuthStore,
    st: &mut IngestState,
    ty: u8,
    payload: &[u8],
    now: u32,
    now_ms: i64,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let frame = match Frame::decode(ty, payload) {
        Ok(f) => f,
        Err(e) => {
            error(out, errcode::BAD_FRAME, ty as u32, &e.to_string());
            return Err(format!("bad frame: {}", e));
        }
    };

    if !st.hello {
        return handle_hello(sessions, cfg, auth, st, ty, frame, now, now_ms, out);
    }

    match frame {
        Frame::Hello { .. } => {
            error(out, errcode::BAD_FRAME, ty as u32, "duplicate HELLO");
            return Err("duplicate HELLO".to_string());
        }
        Frame::Schema { sid, schema } => match schema.validate() {
            Ok(()) => {
                st.schemas.insert(sid, schema);
            }
            Err(e) => error(out, errcode::BAD_SCHEMA, sid as u32, &e.to_string()),
        },
        Frame::Object { oid, sid, key, interval_s, ttl_s, attrs } => {
            let schema = match st.schemas.get(&sid) {
                Some(s) => s,
                None => {
                    error(out, errcode::UNKNOWN_SCHEMA, sid as u32, "schema not declared");
                    return Ok(());
                }
            };
            let allow_handover = match authorize_object(store, st.principal.as_ref(), &key) {
                Ok(h) => h,
                Err(msg) => {
                    st.objects.remove(&oid);
                    error(out, errcode::AUTH, oid, &msg);
                    return Ok(());
                }
            };
            let caller_owner = st.owner().to_string();
            match store.register_as(
                &key,
                schema,
                interval_s,
                ttl_s,
                &attrs,
                &st.source,
                &st.host,
                &caller_owner,
                allow_handover,
                now,
            ) {
                Ok(id) => {
                    st.objects.insert(oid, id);
                }
                Err(StoreError::Forbidden(msg)) => {
                    st.objects.remove(&oid);
                    error(out, errcode::AUTH, oid, &msg);
                }
                Err(e) => {
                    st.objects.remove(&oid);
                    error(out, errcode::BAD_OBJECT, oid, &e.to_string());
                }
            }
        }
        Frame::Data { seq, rows } => {
            handle_data_frame(store, st, seq, &rows, now, out)?;
        }
        Frame::Event { seq, oid, ts_ms, severity, code, text } => {
            if seq <= st.recv_seq {
                return Ok(());
            }
            let id = if oid == OID_NONE { None } else { st.objects.get(&oid).copied() };
            let caller_owner = st.owner();
            if let (Some(obj_id), false) = (id, caller_owner.is_empty()) {
                if let Some(meta) = store.object(obj_id) {
                    if !meta.owner.is_empty() && meta.owner != caller_owner {
                        st.objects.remove(&oid);
                        error(out, errcode::AUTH, oid, "object ownership transferred to another host");
                        st.recv_seq = seq;
                        let skey = st.session_key();
                        if let Some(sess) = sessions.get_mut(&skey) {
                            sess.recv_seq = st.recv_seq;
                            sess.last_seen = now;
                        }
                        return Ok(());
                    }
                }
            }
            match store.try_event(id, ts_ms, severity, &st.source, &code, &text, now) {
                Ok(()) => st.recv_seq = seq,
                Err(PushError::StoreFull) => {
                    error(out, errcode::INTERNAL, oid, "store full: disk quota or free space floor reached");
                    return Err("transient store full during event ingest".to_string());
                }
                Err(PushError::Io(e)) => {
                    let msg = format!("io error: {}", e);
                    error(out, errcode::INTERNAL, oid, &msg);
                    return Err(msg);
                }
                Err(_) => st.recv_seq = seq,
            }
        }
        Frame::Gone { oid } => {
            if let Some(id) = st.objects.get(&oid).copied() {
                let caller_owner = st.owner().to_string();
                match store.gone_as(id, &caller_owner, now) {
                    Ok(()) => {
                        st.objects.remove(&oid);
                    }
                    Err(StoreError::Forbidden(msg)) => {
                        st.objects.remove(&oid);
                        error(out, errcode::AUTH, oid, &msg);
                    }
                    Err(e) => {
                        error(out, errcode::INTERNAL, oid, &e.to_string());
                    }
                }
            }
        }
        Frame::Ping { nonce } => Frame::Pong { nonce }.encode(out),
        Frame::Welcome { .. } | Frame::Ack { .. } | Frame::Pong { .. } | Frame::Error { .. } => {
            error(out, errcode::BAD_FRAME, ty as u32, "unexpected frame from client");
            return Err("server-side frame from client".to_string());
        }
    }
    let skey = st.session_key();
    if let Some(sess) = sessions.get_mut(&skey) {
        sess.recv_seq = st.recv_seq;
        sess.last_seen = now;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kestrel_proto::{pack_values, split_frame, FieldDef, Row};
    use kestrel_store::{ObjState, StoreCfg};

    const T0: u32 = 1_700_000_040;

    fn tmpdir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("kestreld-test-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct Rig {
        store: Store,
        sessions: HashMap<(String, u64), Session>,
        cfg: Config,
        auth: AuthStore,
    }

    impl Rig {
        fn new(name: &str) -> Rig {
            let mut cfg = Config::default();
            cfg.allow_insecure_no_auth = true;
            Self::with_cfg(name, cfg)
        }

        fn with_cfg(name: &str, cfg: Config) -> Rig {
            let auth = AuthStore::from_config(&cfg);
            let mut scfg = StoreCfg::default();
            scfg.startup_grace = 0;
            Rig {
                store: Store::open(&tmpdir(name), scfg, T0).unwrap(),
                sessions: HashMap::new(),
                cfg,
                auth,
            }
        }

        /// 喂一帧，返回（是否要断开，回给对端的帧）。
        fn feed(&mut self, st: &mut IngestState, f: Frame, now: u32) -> (bool, Vec<Frame>) {
            let bytes = f.to_bytes();
            let (ty, payload, _) = split_frame(&bytes).unwrap().unwrap();
            let mut out = Vec::new();
            let r = handle(
                &mut self.store,
                &mut self.sessions,
                &self.cfg,
                &self.auth,
                st,
                ty,
                payload,
                now,
                now as i64 * 1000,
                &mut out,
            );
            let mut replies = Vec::new();
            let mut p = 0;
            while let Some((t, pl, n)) = split_frame(&out[p..]).unwrap() {
                replies.push(Frame::decode(t, pl).unwrap());
                p += n;
            }
            (r.is_err(), replies)
        }
    }

    fn hello(session: u64) -> Frame {
        Frame::Hello { version: PROTO_VERSION, source: "t".into(), host: "n1".into(), session, token: String::new() }
    }

    fn hello_tok(host: &str, session: u64, token: &str) -> Frame {
        Frame::Hello {
            version: PROTO_VERSION,
            source: "t".into(),
            host: host.into(),
            session,
            token: token.into(),
        }
    }

    fn schema() -> Frame {
        Frame::Schema { sid: 1, schema: Schema::new("s", vec![FieldDef::gauge("cpu", "%")]) }
    }

    fn schema_counter() -> Frame {
        Frame::Schema {
            sid: 1,
            schema: Schema::new("vm.c", vec![FieldDef::gauge("cpu", "%"), FieldDef::counter("bytes", "B")]),
        }
    }

    fn object(oid: u32) -> Frame {
        Frame::Object { oid, sid: 1, key: format!("vm/{}", oid), interval_s: 10, ttl_s: 0, attrs: vec![] }
    }

    fn object_key(oid: u32, sid: u16, key: &str, interval_s: u32) -> Frame {
        Frame::Object { oid, sid, key: key.into(), interval_s, ttl_s: 30, attrs: vec![] }
    }

    fn data(seq: u64, oid: u32, ts: u32, v: f64) -> Frame {
        let (mask, values) = pack_values(&[Some(v.to_bits())]);
        Frame::Data { seq, rows: vec![Row { oid, ts_ms: ts as i64 * 1000, mask, values }] }
    }

    fn data_ctr(seq: u64, oid: u32, ts: u32, v: f64, c: u64) -> Frame {
        let (mask, values) = pack_values(&[Some(v.to_bits()), Some(c)]);
        Frame::Data { seq, rows: vec![Row { oid, ts_ms: ts as i64 * 1000, mask, values }] }
    }

    fn multi_host_rig(name: &str) -> (Rig, std::path::PathBuf) {
        let tdir = tmpdir(&format!("{}-toks", name));
        std::fs::write(
            tdir.join("host-a.conf"),
            "host_id = hostA\ntoken = tok-host-a\nallow_vm = true\nallow_petrel = true\n",
        )
        .unwrap();
        std::fs::write(
            tdir.join("host-b.conf"),
            "host_id = hostB\ntoken = tok-host-b\nallow_vm = true\nallow_petrel = false\n",
        )
        .unwrap();
        std::fs::write(
            tdir.join("host-c.conf"),
            "host_id = hostC\ntoken = tok-host-c\nallow_vm = false\nallow_petrel = true\n",
        )
        .unwrap();
        let mut cfg = Config::default();
        cfg.tokens_dir = Some(tdir.clone());
        (Rig::with_cfg(name, cfg), tdir)
    }

    #[test]
    fn full_exchange_and_reconnect_dedup() {
        let mut rig = Rig::new("exchange");
        let mut st = IngestState::default();

        // HELLO 之前的帧：断开
        let (close, _) = rig.feed(&mut IngestState::default(), schema(), T0);
        assert!(close);

        let (close, replies) = rig.feed(&mut st, hello(7), T0);
        assert!(!close);
        assert!(matches!(replies[0], Frame::Welcome { last_seq: 0, .. }));
        assert!(rig.feed(&mut st, schema(), T0).1.is_empty());
        assert!(rig.feed(&mut st, object(5), T0).1.is_empty());
        assert!(rig.feed(&mut st, data(1, 5, T0, 1.0), T0).1.is_empty());
        assert!(rig.feed(&mut st, data(2, 5, T0 + 10, 2.0), T0 + 10).1.is_empty());
        assert_eq!(st.rows, 2);
        assert_eq!(rig.sessions[&("__insecure__".to_string(), 7)].recv_seq, 2);

        // 没注册过的对象编号：回一条错误，连接不断
        let (close, replies) = rig.feed(&mut st, data(3, 99, T0 + 20, 3.0), T0 + 20);
        assert!(!close);
        assert!(matches!(replies[0], Frame::Error { code: errcode::UNKNOWN_OBJECT, .. }));

        // 重连：同一个会话，序号不大于已收的被跳过
        let mut st2 = IngestState::default();
        rig.feed(&mut st2, hello(7), T0 + 30);
        assert_eq!(st2.recv_seq, 3);
        rig.feed(&mut st2, schema(), T0 + 30);
        rig.feed(&mut st2, object(5), T0 + 30);
        rig.feed(&mut st2, data(2, 5, T0 + 10, 2.0), T0 + 30);
        assert_eq!(st2.rows, 0);
        rig.feed(&mut st2, data(4, 5, T0 + 30, 4.0), T0 + 30);
        assert_eq!(st2.rows, 1);
        assert_eq!(rig.store.stats().rows_ok, 3);

        let (_, replies) = rig.feed(&mut st2, Frame::Ping { nonce: 9 }, T0 + 30);
        assert_eq!(replies, vec![Frame::Pong { nonce: 9 }]);
    }

    #[test]
    fn token_is_checked_when_configured_and_zero_tokens_rejected_sys35b() {
        // Defense-in-depth (SYS-35b): 0 valid tokens + !allow_insecure_no_auth => reject HELLO with AUTH
        let mut rig_empty = Rig::with_cfg("sys35b-empty", Config::default());
        let (close, replies) = rig_empty.feed(&mut IngestState::default(), hello(1), T0);
        assert!(close);
        assert!(matches!(replies[0], Frame::Error { code: errcode::AUTH, .. }));

        // Legacy token configured
        let mut cfg = Config::default();
        cfg.token = "secret".into();
        let mut rig = Rig::with_cfg("token", cfg);
        let (close, replies) = rig.feed(&mut IngestState::default(), hello(1), T0);
        assert!(close);
        assert!(matches!(replies[0], Frame::Error { code: errcode::AUTH, .. }));
        let ok = Frame::Hello { version: PROTO_VERSION, source: "t".into(), host: "h".into(), session: 1, token: "secret".into() };
        let mut st = IngestState::default();
        assert!(!rig.feed(&mut st, ok, T0).0);
        assert_eq!(st.principal, Some(Principal::LegacyGlobal));
    }

    #[test]
    fn host_prefix_isolation_and_spoofed_hello_host_rejected() {
        let (mut rig, tdir) = multi_host_rig("prefix-iso");
        let mut st_a = IngestState::default();
        // Host A authenticates with hostA's token while spoofing Frame::Hello.host = "hostB"!
        let (close, replies) = rig.feed(&mut st_a, hello_tok("hostB", 10, "tok-host-a"), T0);
        assert!(!close);
        assert!(matches!(replies[0], Frame::Welcome { .. }));
        assert!(rig.feed(&mut st_a, schema(), T0).1.is_empty());

        // Host A registering host/hostA and hostnic/hostA/eth0 succeeds
        assert!(rig.feed(&mut st_a, object_key(1, 1, "host/hostA", 10), T0).1.is_empty());
        assert!(rig.feed(&mut st_a, object_key(2, 1, "hostnic/hostA/eth0", 10), T0).1.is_empty());
        assert!(rig.feed(&mut st_a, object_key(3, 1, "ds/hostA/local", 10), T0).1.is_empty());
        assert!(rig.feed(&mut st_a, object_key(4, 1, "drarch/hostA/s1", 10), T0).1.is_empty());

        // Host A registering host/hostB (even though Hello.host was spoofed as hostB!) MUST be rejected with AUTH!
        let (close, replies) = rig.feed(&mut st_a, object_key(5, 1, "host/hostB", 10), T0);
        assert!(!close);
        assert!(matches!(replies[0], Frame::Error { code: errcode::AUTH, reference: 5, .. }));
        assert!(rig.store.id_of("host/hostB").is_none());

        // Host A cannot register prefix-lookalike host/hostA-evil or hostfs/hostB/root
        let (_, replies) = rig.feed(&mut st_a, object_key(6, 1, "host/hostA-evil", 10), T0);
        assert!(matches!(replies[0], Frame::Error { code: errcode::AUTH, reference: 6, .. }));
        let (_, replies) = rig.feed(&mut st_a, object_key(7, 1, "hostfs/hostB/root", 10), T0);
        assert!(matches!(replies[0], Frame::Error { code: errcode::AUTH, reference: 7, .. }));

        // Unknown class cannot be created under Principal::Host
        let (_, replies) = rig.feed(&mut st_a, object_key(8, 1, "custom/anything", 10), T0);
        assert!(matches!(replies[0], Frame::Error { code: errcode::AUTH, reference: 8, .. }));

        // Host C has allow_vm=false -> rejected on vm/1; Host B has allow_petrel=false -> rejected on petrel/fs1
        let mut st_b = IngestState::default();
        rig.feed(&mut st_b, hello_tok("hostB", 10, "tok-host-b"), T0);
        rig.feed(&mut st_b, schema(), T0);
        let (_, replies) = rig.feed(&mut st_b, object_key(1, 1, "petrel/fs1", 30), T0);
        assert!(matches!(replies[0], Frame::Error { code: errcode::AUTH, reference: 1, .. }));

        let mut st_c = IngestState::default();
        rig.feed(&mut st_c, hello_tok("hostC", 10, "tok-host-c"), T0);
        rig.feed(&mut st_c, schema(), T0);
        let (_, replies) = rig.feed(&mut st_c, object_key(1, 1, "vm/v1", 10), T0);
        assert!(matches!(replies[0], Frame::Error { code: errcode::AUTH, reference: 1, .. }));

        // Session isolation: hostA and hostB both used session=10 without colliding!
        assert!(rig.feed(&mut st_a, data(1, 1, T0, 50.0), T0).1.is_empty());
        assert!(rig.feed(&mut st_b, object_key(2, 1, "host/hostB", 10), T0).1.is_empty());
        // If sessions collided, seq=1 from hostB would have been deduped!
        assert!(rig.feed(&mut st_b, data(1, 2, T0, 60.0), T0).1.is_empty());
        assert_eq!(st_a.rows, 1);
        assert_eq!(st_b.rows, 1);

        let _ = std::fs::remove_dir_all(&tdir);
    }

    #[test]
    fn cross_host_overwrite_gone_and_vm_live_migration_handover() {
        let (mut rig, tdir) = multi_host_rig("vm-handover");
        let mut st_a = IngestState::default();
        let mut st_b = IngestState::default();
        rig.feed(&mut st_a, hello_tok("hostA", 1, "tok-host-a"), T0);
        rig.feed(&mut st_b, hello_tok("hostB", 1, "tok-host-b"), T0);
        rig.feed(&mut st_a, schema_counter(), T0);
        rig.feed(&mut st_b, schema_counter(), T0);

        // Host A registers vm/mig1 and pushes 2 fresh points
        assert!(rig.feed(&mut st_a, object_key(1, 1, "vm/mig1", 10), T0).1.is_empty());
        assert!(rig.feed(&mut st_a, data_ctr(1, 1, T0, 10.0, 1000), T0).1.is_empty());
        assert!(rig.feed(&mut st_a, data_ctr(2, 1, T0 + 10, 12.0, 2000), T0 + 10).1.is_empty());
        let id = rig.store.id_of("vm/mig1").unwrap();
        assert_eq!(rig.store.object(id).unwrap().owner, "hostA");

        // Host B tries to overwrite with different schema -> REJECTED with AUTH, hostA's object intact!
        let evil_schema = Frame::Schema { sid: 2, schema: Schema::new("evil", vec![FieldDef::gauge("x", "")]) };
        rig.feed(&mut st_b, evil_schema, T0 + 12);
        let (_, replies) = rig.feed(&mut st_b, object_key(9, 2, "vm/mig1", 10), T0 + 12);
        assert!(matches!(replies[0], Frame::Error { code: errcode::AUTH, reference: 9, .. }));
        assert_eq!(rig.store.id_of("vm/mig1"), Some(id));
        assert_eq!(rig.store.object(id).unwrap().state, ObjState::Live);

        // Host B tries to register same schema while hostA is fresh (T0+15 - T0+10 = 5 < 10) -> REJECTED!
        let (_, replies) = rig.feed(&mut st_b, object_key(10, 1, "vm/mig1", 10), T0 + 15);
        assert!(matches!(replies[0], Frame::Error { code: errcode::AUTH, reference: 10, .. }));
        assert_eq!(rig.store.object(id).unwrap().owner, "hostA");

        // Host A goes quiet; at T0+20 (delta = 10 >= interval.max(10)), host B takes over vm/mig1!
        let (_, replies) = rig.feed(&mut st_b, object_key(10, 1, "vm/mig1", 10), T0 + 20);
        assert!(replies.is_empty(), "expected handover to succeed, got {:?}", replies);
        assert_eq!(rig.store.object(id).unwrap().owner, "hostB");

        // Post-handover: Host A trying to send GONE for its old oid=1 MUST be rejected with AUTH and NOT retire!
        let (_, replies) = rig.feed(&mut st_a, Frame::Gone { oid: 1 }, T0 + 21);
        assert!(matches!(replies[0], Frame::Error { code: errcode::AUTH, reference: 1, .. }));
        assert_eq!(rig.store.object(id).unwrap().state, ObjState::Live);
        assert_eq!(rig.store.id_of("vm/mig1"), Some(id));

        // Host B pushes new data cleanly (counter baseline reset -> no fake spike)
        assert!(rig.feed(&mut st_b, data_ctr(1, 10, T0 + 20, 20.0, 999_000), T0 + 20).1.is_empty());
        assert!(rig.feed(&mut st_b, data_ctr(2, 10, T0 + 30, 21.0, 999_500), T0 + 30).1.is_empty());
        let series = rig.store.query_series(id, &["bytes".into()], T0, T0 + 35, 100, Some(0), T0 + 35).unwrap();
        assert!(series.cols[0].v[2].is_nan(), "counter baseline must reset on handover");
        assert_eq!(series.cols[0].v[3], 50.0);

        // Petrel Mon failover: hostA owns petrel/fs1 -> blocked while fresh -> hostC takes over when inactive
        let mut st_c = IngestState::default();
        rig.feed(&mut st_c, hello_tok("hostC", 1, "tok-host-c"), T0 + 30);
        rig.feed(&mut st_c, schema(), T0 + 30);
        rig.feed(&mut st_a, Frame::Schema { sid: 3, schema: Schema::new("s", vec![FieldDef::gauge("cpu", "%")]) }, T0 + 30);
        assert!(rig.feed(&mut st_a, object_key(20, 3, "petrel/fs1", 30), T0 + 30).1.is_empty());
        assert!(rig.feed(&mut st_a, data(3, 20, T0 + 30, 1.0), T0 + 30).1.is_empty());
        let (_, replies) = rig.feed(&mut st_c, object_key(20, 1, "petrel/fs1", 30), T0 + 40);
        assert!(matches!(replies[0], Frame::Error { code: errcode::AUTH, .. }));
        let (_, replies) = rig.feed(&mut st_c, object_key(20, 1, "petrel/fs1", 30), T0 + 60);
        assert!(replies.is_empty());
        assert_eq!(rig.store.object(rig.store.id_of("petrel/fs1").unwrap()).unwrap().owner, "hostC");

        let _ = std::fs::remove_dir_all(&tdir);
    }

    #[test]
    fn multi_object_unknown_in_single_data_frame_reports_all_oids() {
        // RV-37(3): When multiple objects in one DATA frame are unknown or retired simultaneously,
        // ingest must emit UNKNOWN_OBJECT for every distinct unknown oid (deduping duplicates of the same oid)
        // so clients recover all objects in 1 round!
        let mut rig = Rig::new("multi-unknown");
        let mut st = IngestState::default();
        rig.feed(&mut st, hello(42), T0);
        rig.feed(&mut st, schema(), T0);
        rig.feed(&mut st, object(10), T0);
        rig.feed(&mut st, object(20), T0);

        // Retire both objects on the store side (simulating simultaneous retirement)
        let id10 = rig.store.id_of("vm/10").unwrap();
        let id20 = rig.store.id_of("vm/20").unwrap();
        rig.store.gone(id10, T0 + 5).unwrap();
        rig.store.gone(id20, T0 + 5).unwrap();

        let (mask, values) = pack_values(&[Some(1.0f64.to_bits())]);
        let batch = Frame::Data {
            seq: 1,
            rows: vec![
                Row { oid: 10, ts_ms: (T0 + 10) as i64 * 1000, mask, values: values.clone() },
                Row { oid: 10, ts_ms: (T0 + 20) as i64 * 1000, mask, values: values.clone() },
                Row { oid: 20, ts_ms: (T0 + 10) as i64 * 1000, mask, values: values.clone() },
                Row { oid: 30, ts_ms: (T0 + 10) as i64 * 1000, mask, values },
            ],
        };
        let (close, replies) = rig.feed(&mut st, batch, T0 + 20);
        assert!(!close);
        let refs: Vec<u32> = replies
            .into_iter()
            .filter_map(|f| match f {
                Frame::Error { code: errcode::UNKNOWN_OBJECT, reference, .. } => Some(reference),
                _ => None,
            })
            .collect();
        assert_eq!(refs, vec![10, 20, 30], "all distinct unknown/retired oids must be reported in 1 round");
    }

    #[test]
    fn transient_store_full_does_not_advance_recv_seq_and_replays_cleanly() {
        // OT-S17 (S-4): Transient StoreFull / Io during DATA or EVENT ingest MUST NOT advance
        // `st.recv_seq` / `sess.recv_seq`, must reply `INTERNAL` and signal connection close so the SDK
        // keeps unacked frames and replays them on reconnect once free space recovers!
        fn plenty_free(_p: &std::path::Path) -> Option<u64> {
            Some(10 << 30)
        }
        fn disk_full(_p: &std::path::Path) -> Option<u64> {
            Some(0)
        }

        let mut rig = Rig::new("ots17-no-false-ack");
        rig.store.set_free_space_fn(plenty_free, T0);
        let mut st = IngestState::default();
        rig.feed(&mut st, hello(88), T0);
        rig.feed(&mut st, schema(), T0);
        rig.feed(&mut st, object(1), T0);
        assert!(rig.feed(&mut st, data(1, 1, T0, 10.0), T0).1.is_empty());
        assert_eq!(st.recv_seq, 1);
        assert_eq!(rig.sessions[&("__insecure__".to_string(), 88)].recv_seq, 1);

        // Simulate external ENOSPC (`min_free_bytes` floor breached) on seq=2
        rig.store.set_free_space_fn(disk_full, T0 + 10);
        let (close, replies) = rig.feed(&mut st, data(2, 1, T0 + 10, 20.0), T0 + 10);
        assert!(close, "transient StoreFull must close connection to force SDK replay");
        assert!(matches!(replies.first(), Some(Frame::Error { code: errcode::INTERNAL, .. })));
        assert_eq!(st.recv_seq, 1, "st.recv_seq must NOT advance on StoreFull");
        assert_eq!(rig.sessions[&("__insecure__".to_string(), 88)].recv_seq, 1, "session recv_seq must NOT advance on StoreFull");

        // Permanent bad-row / out-of-range rejections DO advance recv_seq without closing connection
        rig.store.set_free_space_fn(plenty_free, T0 + 15);
        let mut st_perm = IngestState::default();
        rig.feed(&mut st_perm, hello(99), T0 + 15);
        rig.feed(&mut st_perm, schema(), T0 + 15);
        rig.feed(&mut st_perm, object(1), T0 + 15);
        let (close_oor, replies_oor) = rig.feed(&mut st_perm, data(1, 1, T0 + 5000, 99.0), T0 + 15);
        assert!(!close_oor);
        assert!(matches!(replies_oor.first(), Some(Frame::Error { code: errcode::ROW_REJECTED, .. })));
        assert_eq!(st_perm.recv_seq, 1);
        assert_eq!(rig.store.stats().rows_out_of_range, 1);

        // Session 88 reconnects and replays seq=2: accepted and persisted!
        let mut st_reconn = IngestState::default();
        rig.feed(&mut st_reconn, hello(88), T0 + 20);
        assert_eq!(st_reconn.recv_seq, 1);
        rig.feed(&mut st_reconn, schema(), T0 + 20);
        rig.feed(&mut st_reconn, object(1), T0 + 20);
        let (close2, replies2) = rig.feed(&mut st_reconn, data(2, 1, T0 + 10, 20.0), T0 + 20);
        assert!(!close2);
        assert!(replies2.is_empty());
        assert_eq!(rig.sessions[&("__insecure__".to_string(), 88)].recv_seq, 2);
        let id = rig.store.id_of("vm/1").unwrap();
        let series = rig.store.query_series(id, &[], T0, T0 + 20, 100, Some(0), T0 + 20).unwrap();
        assert_eq!(series.t, vec![T0, T0 + 10]);
        assert_eq!(series.cols[0].v, vec![10.0, 20.0]);
    }
}
