//! kestrel 推送协议（设计 §3）。
//!
//! 帧：`u32 长度 | u8 类型 | 载荷`，整数全部小端，字符串是 `u16 长度 + UTF-8`。
//! 这个 crate 没有任何依赖，服务端、Rust SDK、注册表的落盘编码都用它。

pub mod wire;

use wire::{Rd, Wr};

/// HELLO 里的魔数，字节序列是 "KSTL"。
pub const MAGIC: u32 = 0x4C54_534B;
pub const PROTO_VERSION: u16 = 1;
/// 一帧（类型 + 载荷）的上限。
pub const MAX_FRAME: usize = 1 << 20;
/// 一个指标集最多的字段数（存在位图是 u64）。
pub const MAX_FIELDS: usize = 64;
/// EVENT 里表示「不属于任何对象」的对象编号。
pub const OID_NONE: u32 = u32::MAX;
pub const DEFAULT_PORT: u16 = 7410;
pub const DEFAULT_HTTP_PORT: u16 = 7411;

/// 帧类型（§3.2）。
pub mod ty {
    pub const HELLO: u8 = 0x01;
    pub const SCHEMA: u8 = 0x02;
    pub const OBJECT: u8 = 0x03;
    pub const DATA: u8 = 0x04;
    pub const EVENT: u8 = 0x05;
    pub const GONE: u8 = 0x06;
    pub const PING: u8 = 0x07;
    pub const WELCOME: u8 = 0x81;
    pub const ACK: u8 = 0x84;
    pub const PONG: u8 = 0x87;
    pub const ERROR: u8 = 0x8E;
}

/// ERROR 帧的错误码。
pub mod errcode {
    /// 帧解不开，服务端随后断开连接。
    pub const BAD_FRAME: u16 = 1;
    /// 协议版本不支持，服务端随后断开连接。
    pub const BAD_VERSION: u16 = 2;
    pub const UNKNOWN_SCHEMA: u16 = 3;
    pub const UNKNOWN_OBJECT: u16 = 4;
    pub const BAD_SCHEMA: u16 = 5;
    pub const BAD_OBJECT: u16 = 6;
    /// 某一行被拒收（时间超出范围），连接不受影响。
    pub const ROW_REJECTED: u16 = 7;
    /// 口令不对，服务端随后断开连接。
    pub const AUTH: u16 = 8;
    pub const INTERNAL: u16 = 9;
}

/// 事件级别。
pub mod severity {
    pub const INFO: u8 = 0;
    pub const WARN: u8 = 1;
    pub const ERROR: u8 = 2;
    pub const CRITICAL: u8 = 3;
}

/// 字段标志：不对这个字段做突发检测。
pub const FLAG_NO_BURST: u8 = 1;

/// 字段类型（§2.2）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// 瞬时值，线上是 f64 的位。
    Gauge = 0,
    /// 累计量，线上是 u64，服务端换算成每秒速率。
    Counter = 1,
    /// 状态，线上是 u64（取值应在 u32 以内）。
    State = 2,
}

impl Kind {
    pub fn from_u8(v: u8) -> Option<Kind> {
        match v {
            0 => Some(Kind::Gauge),
            1 => Some(Kind::Counter),
            2 => Some(Kind::State),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Gauge => "gauge",
            Kind::Counter => "counter",
            Kind::State => "state",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct FieldDef {
    pub name: String,
    pub kind: Kind,
    pub flags: u8,
    pub unit: String,
    /// 突发下限：变化的绝对值小于它不算突发（§6.2）。0 表示不设。
    pub floor: f64,
}

impl FieldDef {
    pub fn new(name: &str, kind: Kind, unit: &str) -> FieldDef {
        FieldDef { name: name.to_string(), kind, flags: 0, unit: unit.to_string(), floor: 0.0 }
    }

    pub fn gauge(name: &str, unit: &str) -> FieldDef {
        FieldDef::new(name, Kind::Gauge, unit)
    }

    pub fn counter(name: &str, unit: &str) -> FieldDef {
        FieldDef::new(name, Kind::Counter, unit)
    }

    pub fn state(name: &str) -> FieldDef {
        FieldDef::new(name, Kind::State, "")
    }

    pub fn floor(mut self, floor: f64) -> FieldDef {
        self.floor = floor;
        self
    }

    pub fn no_burst(mut self) -> FieldDef {
        self.flags |= FLAG_NO_BURST;
        self
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Schema {
    pub name: String,
    pub fields: Vec<FieldDef>,
}

impl Schema {
    pub fn new(name: &str, fields: Vec<FieldDef>) -> Schema {
        Schema { name: name.to_string(), fields }
    }

    pub fn field_index(&self, name: &str) -> Option<usize> {
        self.fields.iter().position(|f| f.name == name)
    }

    /// 决定「是不是同一个指标集」的指纹（FNV-1a）：名字、字段名、字段类型。
    /// 单位、标志、突发下限不算，改它们不会让对象重建。
    pub fn fingerprint(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mut eat = |bytes: &[u8]| {
            for b in bytes {
                h ^= *b as u64;
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
        };
        eat(self.name.as_bytes());
        eat(&[0xff]);
        for f in &self.fields {
            eat(f.name.as_bytes());
            eat(&[0xfe, f.kind as u8]);
        }
        h
    }

    /// 合法性：字段数 1..=64，名字非空且不重复。
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.name.is_empty() {
            return Err(ProtoError::Invalid("schema name is empty"));
        }
        if self.fields.is_empty() || self.fields.len() > MAX_FIELDS {
            return Err(ProtoError::Invalid("schema must have 1..=64 fields"));
        }
        for (i, f) in self.fields.iter().enumerate() {
            if f.name.is_empty() {
                return Err(ProtoError::Invalid("field name is empty"));
            }
            if self.fields[..i].iter().any(|g| g.name == f.name) {
                return Err(ProtoError::Invalid("duplicate field name"));
            }
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut Wr) {
        w.str(&self.name);
        w.u16(self.fields.len() as u16);
        for f in &self.fields {
            w.str(&f.name);
            w.u8(f.kind as u8);
            w.u8(f.flags);
            w.str(&f.unit);
            w.f64(f.floor);
        }
    }

    pub fn decode(r: &mut Rd) -> Result<Schema, ProtoError> {
        let name = r.str()?;
        let n = r.u16()? as usize;
        if n > MAX_FIELDS {
            return Err(ProtoError::Invalid("too many fields"));
        }
        let mut fields = Vec::with_capacity(n);
        for _ in 0..n {
            let fname = r.str()?;
            let kind = Kind::from_u8(r.u8()?).ok_or(ProtoError::Invalid("unknown field kind"))?;
            let flags = r.u8()?;
            let unit = r.str()?;
            let floor = r.f64()?;
            fields.push(FieldDef { name: fname, kind, flags, unit, floor });
        }
        Ok(Schema { name, fields })
    }
}

/// DATA 帧里的一行。`values` 只含存在位图里置位的字段，按字段顺序。
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub oid: u32,
    pub ts_ms: i64,
    pub mask: u64,
    pub values: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Frame {
    Hello { version: u16, source: String, host: String, session: u64, token: String },
    Schema { sid: u16, schema: Schema },
    Object { oid: u32, sid: u16, key: String, interval_s: u32, ttl_s: u32, attrs: Vec<(String, String)> },
    Data { seq: u64, rows: Vec<Row> },
    Event { seq: u64, oid: u32, ts_ms: i64, severity: u8, code: String, text: String },
    Gone { oid: u32 },
    Ping { nonce: u64 },
    Welcome { version: u16, server_time_ms: i64, last_seq: u64 },
    Ack { seq: u64 },
    Pong { nonce: u64 },
    Error { code: u16, reference: u32, msg: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtoError {
    /// 载荷比字段声明的短。
    Truncated,
    /// 帧长度为 0 或超过 [`MAX_FRAME`]。
    BadLength(usize),
    UnknownType(u8),
    BadMagic,
    BadUtf8,
    Invalid(&'static str),
}

impl std::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtoError::Truncated => write!(f, "truncated payload"),
            ProtoError::BadLength(n) => write!(f, "bad frame length {}", n),
            ProtoError::UnknownType(t) => write!(f, "unknown frame type 0x{:02x}", t),
            ProtoError::BadMagic => write!(f, "bad magic"),
            ProtoError::BadUtf8 => write!(f, "string is not utf-8"),
            ProtoError::Invalid(s) => write!(f, "invalid: {}", s),
        }
    }
}

impl std::error::Error for ProtoError {}

/// 从缓冲区头部切出一帧。数据不够返回 `Ok(None)`；
/// 够了返回 `(类型, 载荷, 这一帧总共占的字节数)`。
pub fn split_frame(buf: &[u8]) -> Result<Option<(u8, &[u8], usize)>, ProtoError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(ProtoError::BadLength(len));
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    Ok(Some((buf[4], &buf[5..4 + len], 4 + len)))
}

impl Frame {
    pub fn type_byte(&self) -> u8 {
        match self {
            Frame::Hello { .. } => ty::HELLO,
            Frame::Schema { .. } => ty::SCHEMA,
            Frame::Object { .. } => ty::OBJECT,
            Frame::Data { .. } => ty::DATA,
            Frame::Event { .. } => ty::EVENT,
            Frame::Gone { .. } => ty::GONE,
            Frame::Ping { .. } => ty::PING,
            Frame::Welcome { .. } => ty::WELCOME,
            Frame::Ack { .. } => ty::ACK,
            Frame::Pong { .. } => ty::PONG,
            Frame::Error { .. } => ty::ERROR,
        }
    }

    /// 把整帧（含长度头）追加到 `out`。
    pub fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.push(self.type_byte());
        let mut w = Wr::new(out);
        match self {
            Frame::Hello { version, source, host, session, token } => {
                w.u32(MAGIC);
                w.u16(*version);
                w.str(source);
                w.str(host);
                w.u64(*session);
                w.str(token);
            }
            Frame::Schema { sid, schema } => {
                w.u16(*sid);
                schema.encode(&mut w);
            }
            Frame::Object { oid, sid, key, interval_s, ttl_s, attrs } => {
                w.u32(*oid);
                w.u16(*sid);
                w.str(key);
                w.u32(*interval_s);
                w.u32(*ttl_s);
                w.u16(attrs.len() as u16);
                for (k, v) in attrs {
                    w.str(k);
                    w.str(v);
                }
            }
            Frame::Data { seq, rows } => {
                w.u64(*seq);
                w.u16(rows.len() as u16);
                for r in rows {
                    w.u32(r.oid);
                    w.i64(r.ts_ms);
                    w.u64(r.mask);
                    for v in &r.values {
                        w.u64(*v);
                    }
                }
            }
            Frame::Event { seq, oid, ts_ms, severity, code, text } => {
                w.u64(*seq);
                w.u32(*oid);
                w.i64(*ts_ms);
                w.u8(*severity);
                w.str(code);
                w.str(text);
            }
            Frame::Gone { oid } => w.u32(*oid),
            Frame::Ping { nonce } => w.u64(*nonce),
            Frame::Welcome { version, server_time_ms, last_seq } => {
                w.u16(*version);
                w.i64(*server_time_ms);
                w.u64(*last_seq);
            }
            Frame::Ack { seq } => w.u64(*seq),
            Frame::Pong { nonce } => w.u64(*nonce),
            Frame::Error { code, reference, msg } => {
                w.u16(*code);
                w.u32(*reference);
                w.str(msg);
            }
        }
        let len = (out.len() - start - 4) as u32;
        out[start..start + 4].copy_from_slice(&len.to_le_bytes());
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::new();
        self.encode(&mut v);
        v
    }

    /// 解一帧的载荷（[`split_frame`] 切出来的类型与载荷）。
    pub fn decode(ty_byte: u8, payload: &[u8]) -> Result<Frame, ProtoError> {
        let mut r = Rd::new(payload);
        let f = match ty_byte {
            ty::HELLO => {
                if r.u32()? != MAGIC {
                    return Err(ProtoError::BadMagic);
                }
                Frame::Hello {
                    version: r.u16()?,
                    source: r.str()?,
                    host: r.str()?,
                    session: r.u64()?,
                    token: r.str()?,
                }
            }
            ty::SCHEMA => {
                let sid = r.u16()?;
                let schema = Schema::decode(&mut r)?;
                Frame::Schema { sid, schema }
            }
            ty::OBJECT => {
                let oid = r.u32()?;
                let sid = r.u16()?;
                let key = r.str()?;
                let interval_s = r.u32()?;
                let ttl_s = r.u32()?;
                let n = r.u16()? as usize;
                let mut attrs = Vec::with_capacity(n.min(64));
                for _ in 0..n {
                    let k = r.str()?;
                    let v = r.str()?;
                    attrs.push((k, v));
                }
                Frame::Object { oid, sid, key, interval_s, ttl_s, attrs }
            }
            ty::DATA => {
                let seq = r.u64()?;
                let n = r.u16()? as usize;
                let mut rows = Vec::with_capacity(n.min(4096));
                for _ in 0..n {
                    let oid = r.u32()?;
                    let ts_ms = r.i64()?;
                    let mask = r.u64()?;
                    let cnt = mask.count_ones() as usize;
                    let mut values = Vec::with_capacity(cnt);
                    for _ in 0..cnt {
                        values.push(r.u64()?);
                    }
                    rows.push(Row { oid, ts_ms, mask, values });
                }
                Frame::Data { seq, rows }
            }
            ty::EVENT => Frame::Event {
                seq: r.u64()?,
                oid: r.u32()?,
                ts_ms: r.i64()?,
                severity: r.u8()?,
                code: r.str()?,
                text: r.str()?,
            },
            ty::GONE => Frame::Gone { oid: r.u32()? },
            ty::PING => Frame::Ping { nonce: r.u64()? },
            ty::WELCOME => Frame::Welcome {
                version: r.u16()?,
                server_time_ms: r.i64()?,
                last_seq: r.u64()?,
            },
            ty::ACK => Frame::Ack { seq: r.u64()? },
            ty::PONG => Frame::Pong { nonce: r.u64()? },
            ty::ERROR => Frame::Error { code: r.u16()?, reference: r.u32()?, msg: r.str()? },
            other => return Err(ProtoError::UnknownType(other)),
        };
        Ok(f)
    }
}

/// 把一行各字段的值打包成线上的 `(存在位图, 值数组)`。`None` 表示这次缺这个字段。
pub fn pack_values(values: &[Option<u64>]) -> (u64, Vec<u64>) {
    let mut mask = 0u64;
    let mut out = Vec::with_capacity(values.len());
    for (i, v) in values.iter().enumerate().take(MAX_FIELDS) {
        if let Some(x) = v {
            mask |= 1u64 << i;
            out.push(*x);
        }
    }
    (mask, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(f: Frame) {
        let bytes = f.to_bytes();
        let (t, payload, used) = split_frame(&bytes).unwrap().unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(Frame::decode(t, payload).unwrap(), f);
    }

    fn sample_schema() -> Schema {
        Schema::new(
            "vm.basic",
            vec![
                FieldDef::gauge("cpu_pct", "%").floor(10.0),
                FieldDef::counter("wr_bytes", "B"),
                FieldDef::state("power").no_burst(),
            ],
        )
    }

    #[test]
    fn frames_roundtrip() {
        roundtrip(Frame::Hello {
            version: PROTO_VERSION,
            source: "hyper-agent".into(),
            host: "node1".into(),
            session: 42,
            token: String::new(),
        });
        roundtrip(Frame::Schema { sid: 3, schema: sample_schema() });
        roundtrip(Frame::Object {
            oid: 7,
            sid: 3,
            key: "vm/abc".into(),
            interval_s: 10,
            ttl_s: 0,
            attrs: vec![("host".into(), "node1".into())],
        });
        roundtrip(Frame::Data {
            seq: 9,
            rows: vec![
                Row { oid: 7, ts_ms: 1_700_000_000_000, mask: 0b101, values: vec![1.5f64.to_bits(), 1] },
                Row { oid: 8, ts_ms: 1_700_000_010_000, mask: 0, values: vec![] },
            ],
        });
        roundtrip(Frame::Event {
            seq: 10,
            oid: OID_NONE,
            ts_ms: 1,
            severity: severity::WARN,
            code: "migrate".into(),
            text: "到 node2".into(),
        });
        roundtrip(Frame::Gone { oid: 7 });
        roundtrip(Frame::Ping { nonce: 5 });
        roundtrip(Frame::Welcome { version: 1, server_time_ms: 123, last_seq: 4 });
        roundtrip(Frame::Ack { seq: 10 });
        roundtrip(Frame::Pong { nonce: 5 });
        roundtrip(Frame::Error { code: errcode::ROW_REJECTED, reference: 7, msg: "x".into() });
    }

    #[test]
    fn split_handles_partial_and_bad_length() {
        let bytes = Frame::Ack { seq: 1 }.to_bytes();
        assert_eq!(split_frame(&bytes[..3]).unwrap(), None);
        assert_eq!(split_frame(&bytes[..bytes.len() - 1]).unwrap(), None);
        assert!(split_frame(&[0, 0, 0, 0, 1]).is_err());
        assert!(split_frame(&[0xff, 0xff, 0xff, 0x7f]).is_err());
    }

    #[test]
    fn truncated_payload_is_an_error() {
        let bytes = Frame::Ack { seq: 1 }.to_bytes();
        let (t, payload, _) = split_frame(&bytes).unwrap().unwrap();
        assert_eq!(Frame::decode(t, &payload[..4]), Err(ProtoError::Truncated));
    }

    #[test]
    fn fingerprint_ignores_unit_and_floor() {
        let a = sample_schema();
        let mut b = sample_schema();
        b.fields[0].unit = "percent".into();
        b.fields[0].floor = 1.0;
        assert_eq!(a.fingerprint(), b.fingerprint());
        b.fields[0].kind = Kind::Counter;
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn schema_validation() {
        assert!(sample_schema().validate().is_ok());
        let mut dup = sample_schema();
        dup.fields[1].name = "cpu_pct".into();
        assert!(dup.validate().is_err());
        assert!(Schema::new("x", vec![]).validate().is_err());
    }

    #[test]
    fn pack_values_builds_mask() {
        let (mask, vals) = pack_values(&[Some(1), None, Some(3)]);
        assert_eq!(mask, 0b101);
        assert_eq!(vals, vec![1, 3]);
    }
}
