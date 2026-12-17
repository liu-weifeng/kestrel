//! 对象注册表（设计 §4）：`registry.log`，追加写，启动时读完后重写一遍压缩。
//!
//! 记录：`u32 体长 | u32 体校验 | 体`，体的第一个字节是类型：
//! 1 = 对象的完整元数据（旧格式，无 owner），2 = 删除（后跟 u64 id），3 = 带 owner 的完整元数据（v2，OT-S26）。

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use kestrel_proto::wire::{Rd, Wr};
use kestrel_proto::Schema;

use crate::crc;
use crate::types::DiskUsage;

const REC_PUT: u8 = 1;
const REC_DEL: u8 = 2;
const REC_PUT_V2: u8 = 3;
const MAX_REG_RECORD: usize = 16 << 20;
const CORRUPT_ID_BUMP_MIN: u64 = 1024;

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
    /// 认证主体归属（OT-S26）：空串表示旧记录或兼容模式，非空为认证后的 host_id。
    pub owner: String,
    pub created: u32,
    pub state: ObjState,
    pub state_since: u32,
    /// 最近有效样本时间，不超过接收时间。首次注册或冷启动时初始化，重连注册不续期。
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
        w.u8(REC_PUT_V2);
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
        w.str(&self.owner);
    }

    /// `r` 已经读过类型字节。`with_owner = false` 解码旧版 `REC_PUT = 1`（`owner = ""`）。
    fn decode(r: &mut Rd, with_owner: bool) -> Option<ObjMeta> {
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
        let owner = if with_owner { r.str().ok()? } else { String::new() };
        Some(ObjMeta {
            id,
            key,
            schema,
            interval,
            ttl,
            attrs,
            source,
            host,
            owner,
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

enum DecodedRec {
    Put(ObjMeta),
    Del(u64),
}

fn parse_record_at(data: &[u8], p: usize) -> Option<(usize, DecodedRec)> {
    if data.len().saturating_sub(p) < 8 {
        return None;
    }
    let len = u32::from_le_bytes([data[p], data[p + 1], data[p + 2], data[p + 3]]) as usize;
    let want = u32::from_le_bytes([data[p + 4], data[p + 5], data[p + 6], data[p + 7]]);
    if !(9..=MAX_REG_RECORD).contains(&len) || data.len().saturating_sub(p + 8) < len {
        return None;
    }
    let body = &data[p + 8..p + 8 + len];
    if crc::crc32(body) != want {
        return None;
    }
    let mut r = Rd::new(body);
    match r.u8().ok()? {
        REC_PUT => {
            let m = ObjMeta::decode(&mut r, false)?;
            if r.remaining() != 0 || m.id == 0 || m.key.is_empty() || !m.key.contains('/') || m.schema.validate().is_err() {
                return None;
            }
            Some((8 + len, DecodedRec::Put(m)))
        }
        REC_PUT_V2 => {
            let m = ObjMeta::decode(&mut r, true)?;
            if r.remaining() != 0 || m.id == 0 || m.key.is_empty() || !m.key.contains('/') || m.schema.validate().is_err() {
                return None;
            }
            Some((8 + len, DecodedRec::Put(m)))
        }
        REC_DEL => {
            if len != 9 {
                return None;
            }
            let id = r.u64().ok()?;
            if id == 0 {
                return None;
            }
            Some((8 + len, DecodedRec::Del(id)))
        }
        _ => None,
    }
}

fn write_sync_rename(tmp: &Path, path: &Path, buf: &[u8]) -> io::Result<()> {
    {
        let mut f = File::create(tmp)?;
        f.write_all(buf)?;
        f.sync_all()?;
    }
    fs::rename(tmp, path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
    Ok(())
}

/// 发生注册表损坏时扫描同级 `obj/` 与 `seg/` 目录中已落盘的最大对象 ID，防止复用旧 ID 造成数据串台（OT-S06）。
fn scan_disk_max_id(reg_path: &Path) -> u64 {
    let root = match reg_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => return 0,
    };
    let mut max_id = 0u64;
    if let Ok(shards) = fs::read_dir(root.join("obj")) {
        for sh in shards.flatten() {
            if let Ok(files) = fs::read_dir(sh.path()) {
                for f in files.flatten() {
                    if let Some(name) = f.file_name().to_str() {
                        if let Some((hex_id, _)) = name.split_once('.') {
                            if let Ok(id) = u64::from_str_radix(hex_id, 16) {
                                max_id = max_id.max(id);
                            }
                        }
                    }
                }
            }
        }
    }
    scan_seg_dir_max_id(&root.join("seg"), &mut max_id);
    max_id
}

fn scan_seg_dir_max_id(dir: &Path, max_id: &mut u64) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if p.is_dir() {
            scan_seg_dir_max_id(&p, max_id);
            continue;
        }
        let name = match p.file_name().and_then(|s| s.to_str()) {
            Some(n) => n,
            None => continue,
        };
        if name.ends_with(".seg") {
            if let Ok(f) = File::open(&p) {
                if let Ok(meta) = f.metadata() {
                    if meta.len() >= 32 {
                        let mut tr = [0u8; 32];
                        if f.read_exact_at(&mut tr, meta.len() - 32).is_ok() && &tr[0..8] == b"KSTLSEG1" {
                            let idx_off = u64::from_le_bytes([tr[8], tr[9], tr[10], tr[11], tr[12], tr[13], tr[14], tr[15]]);
                            let cnt = u64::from_le_bytes([tr[16], tr[17], tr[18], tr[19], tr[20], tr[21], tr[22], tr[23]]);
                            if cnt > 0 && idx_off.saturating_add(cnt.saturating_mul(32)) == meta.len() - 32 {
                                // 段索引按 obj 升序排列，读最后一项即为该段的最大 obj ID
                                let mut last_ent = [0u8; 8];
                                if f.read_exact_at(&mut last_ent, idx_off + (cnt - 1) * 32).is_ok() {
                                    *max_id = (*max_id).max(u64::from_le_bytes(last_ent));
                                }
                            }
                        }
                    }
                }
            }
        } else if name.ends_with(".log") {
            if let Ok(f) = File::open(&p) {
                if let Ok(meta) = f.metadata() {
                    let mut pos = 0u64;
                    let mut hdr = [0u8; 24];
                    while meta.len() - pos >= 24 {
                        if f.read_exact_at(&mut hdr, pos).is_err() {
                            break;
                        }
                        let magic = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                        if magic != 0x4B4C_424B {
                            break;
                        }
                        let rows_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as u64;
                        let padded = (rows_len + 7) & !7;
                        if meta.len() - pos - 24 < padded {
                            break;
                        }
                        let obj = u64::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23]]);
                        *max_id = (*max_id).max(obj);
                        pos += 24 + padded;
                    }
                }
            }
        }
    }
}

pub struct Registry {
    path: PathBuf,
    log: File,
    by_key: HashMap<String, u64>,
    objs: HashMap<u64, ObjMeta>,
    next_id: u64,
    usage: DiskUsage,
}

impl Registry {
    /// 读出已有记录，重写成压缩后的样子，然后以追加方式打开（OT-S06）。
    /// `now` 用作所有对象的 `last_seen` 初值（给底层一个失联时限的宽限来重连）。
    pub fn open(path: &Path, now: u32) -> io::Result<Registry> {
        Self::open_with_usage(path, now, DiskUsage::default())
    }

    pub(crate) fn open_with_usage(path: &Path, now: u32, usage: DiskUsage) -> io::Result<Registry> {
        let mut objs: HashMap<u64, ObjMeta> = HashMap::new();
        let mut max_seen_id = 0u64;
        let mut corrupted = false;
        let mut corrupt_bytes = 0usize;
        match fs::read(path) {
            Ok(data) => {
                let mut p = 0usize;
                while p < data.len() {
                    if let Some((step, rec)) = parse_record_at(&data, p) {
                        match rec {
                            DecodedRec::Put(mut m) => {
                                m.last_seen = now;
                                max_seen_id = max_seen_id.max(m.id);
                                objs.insert(m.id, m);
                            }
                            DecodedRec::Del(id) => {
                                max_seen_id = max_seen_id.max(id);
                                objs.remove(&id);
                            }
                        }
                        p += step;
                        continue;
                    }
                    // 遇到损坏记录或残尾：标记损坏并向后扫描后续完好记录，绝不静默丢弃后续有效记录！
                    corrupted = true;
                    let mut next_valid = None;
                    if data.len() - p >= 8 {
                        let raw_len = u32::from_le_bytes([data[p], data[p + 1], data[p + 2], data[p + 3]]) as usize;
                        if let Some(cand) = p.checked_add(8).and_then(|x| x.checked_add(raw_len)) {
                            if cand < data.len() && parse_record_at(&data, cand).is_some() {
                                next_valid = Some(cand);
                            }
                        }
                    }
                    if next_valid.is_none() {
                        let mut q = p + 1;
                        while q + 17 <= data.len() {
                            if parse_record_at(&data, q).is_some() {
                                next_valid = Some(q);
                                break;
                            }
                            q += 1;
                        }
                    }
                    match next_valid {
                        Some(q) => {
                            corrupt_bytes += q - p;
                            p = q;
                        }
                        None => {
                            corrupt_bytes += data.len() - p;
                            break;
                        }
                    }
                }
                if corrupted {
                    let corrupt_backup = path.with_extension("log.corrupt");
                    if let Ok(mut bf) = File::create(&corrupt_backup) {
                        let _ = bf.write_all(&data);
                        let _ = bf.sync_all();
                    }
                    max_seen_id = max_seen_id.max(scan_disk_max_id(path));
                    crate::diag::emit(crate::diag::Level::Error, format_args!(
                        "registry corruption detected in {:?} ({} corrupt bytes); backed up to {:?}, recovered {} objects",
                        path,
                        corrupt_bytes,
                        corrupt_backup,
                        objs.len()
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        let next_id = if corrupted {
            let bump = ((corrupt_bytes as u64) / 8).max(CORRUPT_ID_BUMP_MIN);
            max_seen_id.saturating_add(bump).saturating_add(1)
        } else {
            max_seen_id.saturating_add(1)
        };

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
        write_sync_rename(&tmp, path, &buf)?;
        let log = OpenOptions::new().append(true).open(path)?;

        let mut by_key = HashMap::new();
        for (id, m) in &objs {
            by_key.insert(m.key.clone(), *id);
        }
        Ok(Registry { path: path.to_path_buf(), log, by_key, objs, next_id, usage })
    }

    pub(crate) fn set_usage(&mut self, usage: DiskUsage) {
        self.usage = usage;
    }

    /// 注册表中已持久化的最大对象时间戳（用于冷启动时钟跳变检测，OT-S04）。
    pub fn max_recorded_ts(&self) -> u32 {
        self.objs
            .values()
            .map(|m| m.created.max(m.state_since).max(m.last_data))
            .max()
            .unwrap_or(0)
    }

    /// 墙钟回拨时把超前于当前墙钟的 `last_seen` / 在线态 `state_since` 钳回 `now`，确保失联与退役检测继续正常工作（OT-S04）。
    pub fn clamp_future_last_seen(&mut self, now: u32) {
        for m in self.objs.values_mut() {
            if m.last_seen > now {
                m.last_seen = now;
            }
            if m.state != ObjState::Retired && m.state_since > now {
                m.state_since = now;
            }
        }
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
        let rec = frame(&body);
        self.log.write_all(&rec)?;
        self.usage.add(rec.len() as u64);
        Ok(())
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
            let rec = frame(&body);
            self.log.write_all(&rec)?;
            self.usage.add(rec.len() as u64);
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
            owner: String::new(),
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

    #[test]
    fn mid_file_corruption_quarantines_backup_recovers_later_records_and_bumps_next_id() {
        let dir = tmpdir("registry-corrupt");
        let path = dir.join("registry.log");
        // Write 3 valid records directly without compaction so record #2 is in the middle
        let mut raw = Vec::new();
        for (id, key) in [(1u64, "vm/one"), (2u64, "vm/two"), (3u64, "vm/three")] {
            let mut body = Vec::new();
            meta(id, key).encode(&mut Wr::new(&mut body));
            let rec = frame(&body);
            if id == 2 {
                // Corrupt payload byte inside record #2
                let mut bad = rec;
                let last = bad.len() - 1;
                bad[last] ^= 0xff;
                raw.extend_from_slice(&bad);
            } else {
                raw.extend_from_slice(&rec);
            }
        }
        fs::write(&path, &raw).unwrap();

        let mut r = Registry::open(&path, 700).unwrap();
        // Backup quarantine file must exist with original bytes
        let backup = dir.join("registry.log.corrupt");
        assert!(backup.exists(), "expected registry.log.corrupt backup");
        assert_eq!(fs::read(&backup).unwrap(), raw);
        // Valid records #1 AND #3 (after the corrupt #2) must both be preserved!
        assert_eq!(r.id_of("vm/one"), Some(1));
        assert_eq!(r.id_of("vm/three"), Some(3));
        // next_id must be conservatively bumped well past 3 so old IDs (including #2) are never reused!
        let next = r.alloc_id();
        assert!(next > 1000, "expected conservative next_id bump, got {}", next);
    }

    #[test]
    fn owner_persists_via_rec_put_v2_and_decodes_legacy_rec_put() {
        let dir = tmpdir("registry-v2");
        let path = dir.join("registry.log");
        // Write a legacy REC_PUT (type 1) record without owner field
        let legacy = meta(1, "vm/legacy");
        let mut legacy_body = Vec::new();
        {
            let mut w = Wr::new(&mut legacy_body);
            w.u8(REC_PUT);
            w.u64(legacy.id);
            w.str(&legacy.key);
            legacy.schema.encode(&mut w);
            w.u32(legacy.interval);
            w.u32(legacy.ttl);
            w.u16(legacy.attrs.len() as u16);
            for (k, v) in &legacy.attrs {
                w.str(k);
                w.str(v);
            }
            w.str(&legacy.source);
            w.str(&legacy.host);
            w.u32(legacy.created);
            w.u8(legacy.state as u8);
            w.u32(legacy.state_since);
        }
        // Append a v2 REC_PUT_V2 (type 3) record with owner = "mid-a"
        let mut owned = meta(2, "host/mid-a");
        owned.owner = "mid-a".into();
        let mut owned_body = Vec::new();
        owned.encode(&mut Wr::new(&mut owned_body));

        let mut raw = Vec::new();
        raw.extend_from_slice(&frame(&legacy_body));
        raw.extend_from_slice(&frame(&owned_body));
        fs::write(&path, &raw).unwrap();

        let r = Registry::open(&path, 500).unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r.get(1).unwrap().owner, "");
        assert_eq!(r.get(2).unwrap().owner, "mid-a");
        drop(r);

        // After compaction rewrite, both records survive reload with exact owners
        let r2 = Registry::open(&path, 600).unwrap();
        assert_eq!(r2.get(1).unwrap().owner, "");
        assert_eq!(r2.get(2).unwrap().owner, "mid-a");
    }
}
