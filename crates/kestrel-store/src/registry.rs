//! 对象注册表（设计 §4）：`registry.log`，追加写，启动时读完后重写一遍压缩。
//!
//! 记录：`u32 体长 | u32 体校验 | 体`，体的第一个字节是类型：
//! 1 = 对象的完整元数据（同 id 以最后一条为准），2 = 删除（后跟 u64 id）。

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use kestrel_proto::wire::{Rd, Wr};
use kestrel_proto::Schema;

use crate::crc;

const REC_PUT: u8 = 1;
const REC_DEL: u8 = 2;

/// 对象状态（设计 §2.1）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjState {
    Live = 0,
    Stale = 1,
    Retired = 2,
}

impl ObjState {
    fn from_u8(v: u8) -> Option<ObjState> {
        match v {
            0 => Some(ObjState::Live),
            1 => Some(ObjState::Stale),
            2 => Some(ObjState::Retired),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            ObjState::Live => "live",
            ObjState::Stale => "stale",
            ObjState::Retired => "retired",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ObjMeta {
    pub id: u64,
    pub key: String,
    pub schema: Schema,
    pub interval: u32,
    pub ttl: u32,
    pub attrs: Vec<(String, String)>,
    pub source: String,
    pub host: String,
    pub created: u32,
    pub state: ObjState,
    pub state_since: u32,
    /// 最近一次收到数据或注册的时间。只在内存里，启动时取启动时间。
    pub last_seen: u32,
    /// 最新一个数据点的时间。只在内存里，对象加载时从文件恢复。
    pub last_data: u32,
}

impl ObjMeta {
    /// 键里第一个 `/` 之前的部分。
    pub fn class(&self) -> &str {
        class_of(&self.key)
    }

    pub fn attr(&self, k: &str) -> Option<&str> {
        self.attrs.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
    }

    fn encode(&self, w: &mut Wr) {
        w.u8(REC_PUT);
        w.u64(self.id);
        w.str(&self.key);
        self.schema.encode(w);
        w.u32(self.interval);
        w.u32(self.ttl);
        w.u16(self.attrs.len() as u16);
        for (k, v) in &self.attrs {
            w.str(k);
            w.str(v);
        }
        w.str(&self.source);
        w.str(&self.host);
        w.u32(self.created);
        w.u8(self.state as u8);
        w.u32(self.state_since);
    }

    /// `r` 已经读过类型字节。
    fn decode(r: &mut Rd) -> Option<ObjMeta> {
        let id = r.u64().ok()?;
        let key = r.str().ok()?;
        let schema = Schema::decode(r).ok()?;
        let interval = r.u32().ok()?;
        let ttl = r.u32().ok()?;
        let n = r.u16().ok()? as usize;
        let mut attrs = Vec::with_capacity(n.min(64));
        for _ in 0..n {
            let k = r.str().ok()?;
            let v = r.str().ok()?;
            attrs.push((k, v));
        }
        let source = r.str().ok()?;
        let host = r.str().ok()?;
        let created = r.u32().ok()?;
        let state = ObjState::from_u8(r.u8().ok()?)?;
        let state_since = r.u32().ok()?;
        Some(ObjMeta {
            id,
            key,
            schema,
            interval,
            ttl,
            attrs,
            source,
            host,
            created,
            state,
            state_since,
            last_seen: 0,
            last_data: 0,
        })
    }
}

pub fn class_of(key: &str) -> &str {
    match key.find('/') {
        Some(i) => &key[..i],
        None => key,
    }
}

fn frame(body: &[u8]) -> Vec<u8> {
    let mut rec = Vec::with_capacity(8 + body.len());
    rec.extend_from_slice(&(body.len() as u32).to_le_bytes());
    rec.extend_from_slice(&crc::crc32(body).to_le_bytes());
    rec.extend_from_slice(body);
    rec
}

pub struct Registry {
    path: PathBuf,
    log: File,
    by_key: HashMap<String, u64>,
    objs: HashMap<u64, ObjMeta>,
    next_id: u64,
}

impl Registry {
    /// 读出已有记录，重写成压缩后的样子，然后以追加方式打开。
    /// `now` 用作所有对象的 `last_seen` 初值（给底层一个失联时限的宽限来重连）。
    pub fn open(path: &Path, now: u32) -> io::Result<Registry> {
        let mut objs: HashMap<u64, ObjMeta> = HashMap::new();
        let mut next_id = 1u64;
        match fs::read(path) {
            Ok(data) => {
                let mut p = 0usize;
                while data.len() - p >= 8 {
                    let len = u32::from_le_bytes([data[p], data[p + 1], data[p + 2], data[p + 3]]) as usize;
                    let want = u32::from_le_bytes([data[p + 4], data[p + 5], data[p + 6], data[p + 7]]);
                    if data.len() - p - 8 < len {
                        break;
                    }
                    let body = &data[p + 8..p + 8 + len];
                    if crc::crc32(body) != want {
                        break;
                    }
                    p += 8 + len;
                    let mut r = Rd::new(body);
                    match r.u8() {
                        Ok(REC_PUT) => {
                            if let Some(mut m) = ObjMeta::decode(&mut r) {
                                m.last_seen = now;
                                if m.id >= next_id {
                                    next_id = m.id + 1;
                                }
                                objs.insert(m.id, m);
                            }
                        }
                        Ok(REC_DEL) => {
                            if let Ok(id) = r.u64() {
                                if id >= next_id {
                                    next_id = id + 1;
                                }
                                objs.remove(&id);
                            }
                        }
                        _ => {}
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        // 压缩重写。多写一条「删除 next_id - 1」把 id 的高水位留住，
        // 免得最大的那个 id 被删以后重启又分配出去。
        let mut buf = Vec::new();
        let mut ids: Vec<u64> = objs.keys().copied().collect();
        ids.sort_unstable();
        for id in &ids {
            let mut body = Vec::new();
            objs[id].encode(&mut Wr::new(&mut body));
            buf.extend_from_slice(&frame(&body));
        }
        if next_id > 1 && !objs.contains_key(&(next_id - 1)) {
            let mut body = Vec::new();
            {
                let mut w = Wr::new(&mut body);
                w.u8(REC_DEL);
                w.u64(next_id - 1);
            }
            buf.extend_from_slice(&frame(&body));
        }
        let tmp = path.with_extension("log.tmp");
        fs::write(&tmp, &buf)?;
        fs::rename(&tmp, path)?;
        let log = OpenOptions::new().append(true).open(path)?;

        let mut by_key = HashMap::new();
        for (id, m) in &objs {
            by_key.insert(m.key.clone(), *id);
        }
        Ok(Registry { path: path.to_path_buf(), log, by_key, objs, next_id })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn len(&self) -> usize {
        self.objs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.objs.is_empty()
    }

    pub fn id_of(&self, key: &str) -> Option<u64> {
        self.by_key.get(key).copied()
    }

    pub fn get(&self, id: u64) -> Option<&ObjMeta> {
        self.objs.get(&id)
    }

    /// 改内存里的元数据。改了需要落盘的字段后要调 [`Registry::persist`]。不要通过它改键。
    pub fn get_mut(&mut self, id: u64) -> Option<&mut ObjMeta> {
        self.objs.get_mut(&id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &ObjMeta> {
        self.objs.values()
    }

    pub fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// 加入一个新对象并落一条记录。
    pub fn insert(&mut self, meta: ObjMeta) -> io::Result<()> {
        let id = meta.id;
        self.by_key.insert(meta.key.clone(), id);
        self.objs.insert(id, meta);
        self.persist(id)
    }

    /// 把对象当前的元数据追加到日志。
    pub fn persist(&mut self, id: u64) -> io::Result<()> {
        let m = match self.objs.get(&id) {
            Some(m) => m,
            None => return Ok(()),
        };
        let mut body = Vec::new();
        m.encode(&mut Wr::new(&mut body));
        self.log.write_all(&frame(&body))
    }

    /// 退役：状态置为已退役，键改名为 `原键#id`，原键让出来。
    pub fn retire(&mut self, id: u64, now: u32) -> io::Result<()> {
        let old_key = match self.objs.get_mut(&id) {
            Some(m) => {
                if m.state == ObjState::Retired {
                    return Ok(());
                }
                let old = m.key.clone();
                m.key = format!("{}#{}", old, id);
                m.state = ObjState::Retired;
                m.state_since = now;
                old
            }
            None => return Ok(()),
        };
        if self.by_key.get(&old_key) == Some(&id) {
            self.by_key.remove(&old_key);
        }
        let new_key = self.objs[&id].key.clone();
        self.by_key.insert(new_key, id);
        self.persist(id)
    }

    /// 彻底删除（文件由调用方删）。
    pub fn remove(&mut self, id: u64) -> io::Result<()> {
        if let Some(m) = self.objs.remove(&id) {
            if self.by_key.get(&m.key) == Some(&id) {
                self.by_key.remove(&m.key);
            }
            let mut body = Vec::new();
            {
                let mut w = Wr::new(&mut body);
                w.u8(REC_DEL);
                w.u64(id);
            }
            self.log.write_all(&frame(&body))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::tmpdir;
    use kestrel_proto::FieldDef;

    fn meta(id: u64, key: &str) -> ObjMeta {
        ObjMeta {
            id,
            key: key.into(),
            schema: Schema::new("s", vec![FieldDef::gauge("a", "%"), FieldDef::state("p")]),
            interval: 10,
            ttl: 30,
            attrs: vec![("host".into(), "n1".into())],
            source: "t".into(),
            host: "n1".into(),
            created: 100,
            state: ObjState::Live,
            state_since: 100,
            last_seen: 100,
            last_data: 0,
        }
    }

    #[test]
    fn persist_and_reload() {
        let dir = tmpdir("registry");
        let path = dir.join("registry.log");
        {
            let mut r = Registry::open(&path, 100).unwrap();
            let a = r.alloc_id();
            let b = r.alloc_id();
            let c = r.alloc_id();
            r.insert(meta(a, "vm/a")).unwrap();
            r.insert(meta(b, "vm/b")).unwrap();
            r.insert(meta(c, "vm/c")).unwrap();
            r.get_mut(a).unwrap().attrs[0].1 = "n2".into();
            r.persist(a).unwrap();
            r.retire(b, 200).unwrap();
            r.remove(c).unwrap();
            assert_eq!(r.id_of("vm/b"), None);
            assert_eq!(r.id_of("vm/b#2"), Some(b));
        }
        let mut r = Registry::open(&path, 500).unwrap();
        assert_eq!(r.len(), 2);
        let a = r.id_of("vm/a").unwrap();
        assert_eq!(r.get(a).unwrap().attr("host"), Some("n2"));
        assert_eq!(r.get(a).unwrap().last_seen, 500);
        assert_eq!(r.get(a).unwrap().class(), "vm");
        let b = r.id_of("vm/b#2").unwrap();
        assert_eq!(r.get(b).unwrap().state, ObjState::Retired);
        assert_eq!(r.get(b).unwrap().state_since, 200);
        assert_eq!(r.id_of("vm/c"), None);
        // 被删掉的最大 id 不会再分配出去
        assert_eq!(r.alloc_id(), 4);
        drop(r);
        let mut r = Registry::open(&path, 600).unwrap();
        assert_eq!(r.alloc_id(), 4);
    }
}
