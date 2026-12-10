//! 段存储（设计 §5.1–§5.4）：多个对象共用的、按时间窗口切分的顺序追加文件。
//!
//! 每一层是一个目录，时间轴按固定长度切成窗口，一个窗口的数据放在：
//!
//! - **日志** `<起点>-<窗口长>.<代号>.log`：所有对象的行按落盘批次顺序追加，一批一个块；
//!   块的位置记在内存索引里（对象 → 块列表），启动时扫一遍日志重建。
//! - **段** `<起点>-<窗口长>.seg`：窗口过期一段时间后把日志「封存」一次——按对象排序重写，
//!   尾部带对象索引。之后读一个对象在这个窗口里的数据是一次二分加一次读。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::crc;
use crate::types::DiskUsage;

const BLK_MAGIC: u32 = 0x4B4C_424B; // "KBLK"
const BLK_HDR: usize = 24;
const SEG_MAGIC: &[u8; 8] = b"KSTLSEG1";
const ENT: usize = 32;
const TRAILER: usize = 32;
const WBUF_MAX: usize = 1 << 20;
pub const MAX_WBUF_BYTES: usize = 4 << 20;
pub const MAX_TOTAL_WBUF_BYTES: usize = 64 << 20;
const SEAL_BACKOFF_FIRST_SECS: u32 = 10;
const SEAL_BACKOFF_BASE_SECS: u32 = 30;
const SEAL_BACKOFF_MAX_SHIFT: u32 = 7;

fn seal_backoff_secs(failures: u32) -> u32 {
    if failures <= 1 {
        SEAL_BACKOFF_FIRST_SECS
    } else {
        let shift = (failures - 1).min(SEAL_BACKOFF_MAX_SHIFT);
        SEAL_BACKOFF_BASE_SECS.saturating_mul(1u32 << shift)
    }
}

#[derive(Clone, Debug)]
pub struct TierSpec {
    pub name: String,
    pub window: u32,
    pub span: u64,
    pub seal: bool,
}

#[derive(Clone, Copy)]
struct BlockRef {
    off8: u32,
    len: u32,
}

struct ActiveLog {
    path: PathBuf,
    file: File,
    disk_len: u64,
    wbuf: Vec<u8>,
    created: u32,
    index: HashMap<u64, Vec<BlockRef>>,
    sealing: bool,
}

#[derive(Default)]
struct Win {
    has_seg: bool,
    /// RV-34：旧 `.seg` 损坏已重命名为 `.seg.corrupt` 隔离，跳过重封存以免阻塞其它健康窗口。
    seal_quarantined: bool,
    /// OT-S16：连续封存失败次数与退避截止时间戳（§5.3），防止单个失败窗口队头阻塞其它健康窗口与层。
    seal_failures: u32,
    seal_retry_after: u32,
    logs: Vec<ActiveLog>,
}

struct Tier {
    spec: TierSpec,
    dir: PathBuf,
    wins: BTreeMap<(u32, u32), Win>,
}

#[derive(Clone, Copy)]
struct SegEnt {
    obj: u64,
    off: u64,
    len: u32,
    row_size: u32,
    crc: u32,
}

#[derive(Clone, Debug, Default)]
pub struct SegStats {
    pub blocks: u64,
    pub bytes_appended: u64,
    pub seals: u64,
    pub bytes_sealed: u64,
    pub windows_expired: u64,
}

pub struct SealJob {
    tier: usize,
    key: (u32, u32),
    started_at: u32,
    path: PathBuf,
    has_old: bool,
    logs: Vec<(PathBuf, File, HashMap<u64, Vec<BlockRef>>)>,
    #[cfg(test)]
    panic_in_write: bool,
}

pub struct SealDone {
    tier: usize,
    key: (u32, u32),
    started_at: u32,
    logs: Vec<PathBuf>,
    old_seg_bytes: u64,
    corrupt_old_seg: bool,
    pub bytes: u64,
    pub elapsed_ms: u64,
    pub result: io::Result<()>,
}

impl SealDone {
    pub(crate) fn tier_index(&self) -> usize {
        self.tier
    }

    pub(crate) fn window(&self) -> (u32, u32) {
        self.key
    }

    pub(crate) fn started_at(&self) -> u32 {
        self.started_at
    }

    pub(crate) fn is_corrupt_old_seg(&self) -> bool {
        self.corrupt_old_seg
    }
}

enum ReadPart {
    Seg(PathBuf),
    Log(File, Vec<BlockRef>),
    Mem(Vec<u8>),
}

pub struct ReadPlan {
    obj: u64,
    from: u32,
    to: u32,
    want: Option<usize>,
    parts: Vec<ReadPart>,
}

impl ReadPlan {
    pub fn run(self) -> io::Result<(usize, Vec<u8>)> {
        let ReadPlan { obj, from, to, want, parts } = self;
        let mut rows = Rows::new();
        for part in parts {
            match part {
                ReadPart::Seg(path) => match File::open(&path) {
                    Ok(f) => {
                        if let Some(e) = seg_find(&f, obj)? {
                            if let Some(run) = seg_run(&f, &e)? {
                                rows.add(&run, e.row_size as usize, from, to);
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                },
                ReadPart::Log(file, refs) => {
                    for r in refs {
                        if let Some((rs, b)) = read_block_at(&file, r, obj)? {
                            rows.add(&b, rs, from, to);
                        }
                    }
                }
                ReadPart::Mem(buf) => {
                    if let Some((rs, b)) = parse_block(buf, obj) {
                        rows.add(&b, rs, from, to);
                    }
                }
            }
        }
        Ok(rows.finish(want))
    }
}

impl SealJob {
    #[cfg(test)]
    pub fn force_panic_for_test(&mut self) {
        self.panic_in_write = true;
    }

    pub fn abort(self, err: io::Error) -> SealDone {
        let _ = fs::remove_file(self.path.with_extension("seg.tmp"));
        SealDone {
            tier: self.tier,
            key: self.key,
            started_at: self.started_at,
            logs: self.logs.into_iter().map(|l| l.0).collect(),
            old_seg_bytes: 0,
            corrupt_old_seg: false,
            bytes: 0,
            elapsed_ms: 0,
            result: Err(err),
        }
    }

    pub fn run(self) -> SealDone {
        let began = Instant::now();
        let mut bytes = 0u64;
        let mut old_seg_bytes = 0u64;
        let mut corrupt_old_seg = false;
        let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut b = 0u64;
            let mut ob = 0u64;
            let mut bad_old = false;
            let r = self.write(&mut b, &mut ob, &mut bad_old);
            (r, b, ob, bad_old)
        })) {
            Ok((r, b, ob, bad_old)) => {
                bytes = b;
                old_seg_bytes = ob;
                corrupt_old_seg = bad_old;
                r
            }
            Err(_) => Err(io::Error::other("seal job panicked")),
        };
        if result.is_err() {
            let _ = fs::remove_file(self.path.with_extension("seg.tmp"));
        }
        SealDone {
            tier: self.tier,
            key: self.key,
            started_at: self.started_at,
            logs: self.logs.into_iter().map(|l| l.0).collect(),
            old_seg_bytes,
            corrupt_old_seg,
            bytes,
            elapsed_ms: began.elapsed().as_millis() as u64,
            result,
        }
    }

    fn write(&self, total: &mut u64, old_bytes: &mut u64, corrupt_old: &mut bool) -> io::Result<()> {
        let old = if self.has_old {
            match File::open(&self.path) {
                Ok(f) => {
                    *old_bytes = f.metadata().map(|m| m.len()).unwrap_or(0);
                    Some(f)
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        let old_index = match &old {
            Some(f) => match seg_index_strict(f) {
                Ok(idx) => idx,
                Err(e) => {
                    if e.kind() == io::ErrorKind::InvalidData {
                        *corrupt_old = true;
                    }
                    return Err(e);
                }
            },
            None => Vec::new(),
        };
        let mut objs: BTreeSet<u64> = old_index.iter().map(|e| e.obj).collect();
        for (_, _, index) in &self.logs {
            objs.extend(index.keys().copied());
        }

        let tmp = self.path.with_extension("seg.tmp");
        let mut w = BufWriter::with_capacity(1 << 20, File::create(&tmp)?);
        #[cfg(test)]
        if self.panic_in_write {
            std::panic::resume_unwind(Box::new("simulated panic inside SealJob::write"));
        }
        let mut off = 0u64;
        let mut index: Vec<u8> = Vec::with_capacity(objs.len() * ENT);
        let mut count = 0u64;
        let mut oi = 0usize;
        for obj in objs {
            let mut rows = Rows::new();
            while oi < old_index.len() && old_index[oi].obj < obj {
                oi += 1;
            }
            if oi < old_index.len() && old_index[oi].obj == obj {
                if let Some(f) = &old {
                    let run = match seg_run_strict(f, &old_index[oi]) {
                        Ok(r) => r,
                        Err(e) => {
                            if e.kind() == io::ErrorKind::InvalidData {
                                *corrupt_old = true;
                            }
                            return Err(e);
                        }
                    };
                    rows.add(&run, old_index[oi].row_size as usize, 0, u32::MAX);
                }
            }
            for (_, file, log_index) in &self.logs {
                if let Some(refs) = log_index.get(&obj) {
                    for r in refs {
                        if let Some((rs, b)) = read_block_at(file, *r, obj)? {
                            rows.add(&b, rs, 0, u32::MAX);
                        }
                    }
                }
            }
            let (rs, bytes) = rows.finish(None);
            if rs == 0 || bytes.is_empty() {
                continue;
            }
            w.write_all(&bytes)?;
            index.extend_from_slice(&obj.to_le_bytes());
            index.extend_from_slice(&off.to_le_bytes());
            index.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            index.extend_from_slice(&(rs as u32).to_le_bytes());
            index.extend_from_slice(&crc::crc32(&bytes).to_le_bytes());
            index.extend_from_slice(&[0u8; 4]);
            off += bytes.len() as u64;
            count += 1;
        }
        w.write_all(&index)?;
        let mut trailer = [0u8; TRAILER];
        trailer[0..8].copy_from_slice(SEG_MAGIC);
        trailer[8..16].copy_from_slice(&off.to_le_bytes());
        trailer[16..24].copy_from_slice(&count.to_le_bytes());
        trailer[24..28].copy_from_slice(&crc::crc32(&index).to_le_bytes());
        w.write_all(&trailer)?;
        w.flush()?;
        w.get_ref().sync_all()?;
        drop(w);
        drop(old);
        fs::rename(&tmp, &self.path)?;
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                if let Ok(dir) = File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
        }
        *total = off + index.len() as u64 + TRAILER as u64;
        Ok(())
    }
}

pub struct SegStore {
    tiers: Vec<Tier>,
    seal_delay: u32,
    next_gen: u64,
    superseded: Vec<PathBuf>,
    stats: SegStats,
    max_wbuf: usize,
    max_total_wbuf: usize,
    usage: DiskUsage,
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn u64_at(b: &[u8], i: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[i..i + 8]);
    u64::from_le_bytes(a)
}

fn pad8(n: usize) -> usize {
    (n + 7) & !7
}

fn block_crc(hdr_tail: &[u8], rows: &[u8]) -> u32 {
    !crc::update(crc::update(!0, hdr_tail), rows)
}

fn seg_path(dir: &Path, key: (u32, u32)) -> PathBuf {
    dir.join(format!("{}-{}.seg", key.0, key.1))
}

fn seg_corrupt_path(dir: &Path, key: (u32, u32)) -> PathBuf {
    dir.join(format!("{}-{}.seg.corrupt", key.0, key.1))
}

fn log_path(dir: &Path, key: (u32, u32), gen: u64) -> PathBuf {
    dir.join(format!("{}-{}.{}.log", key.0, key.1, gen))
}

fn tier_evict_priority(spec: &TierSpec) -> (u8, u32) {
    if spec.name == "raw" || spec.name.ends_with("/raw") {
        (0, 0)
    } else if !spec.seal {
        (1, 0)
    } else {
        (2, spec.window)
    }
}

struct Rows {
    arena: Vec<u8>,
    items: Vec<(u32, u32, u32)>,
}

impl Rows {
    fn new() -> Rows {
        Rows { arena: Vec::new(), items: Vec::new() }
    }

    fn add(&mut self, bytes: &[u8], row_size: usize, from: u32, to: u32) {
        if row_size < 4 {
            return;
        }
        for row in bytes.chunks_exact(row_size) {
            let ts = u32_at(row, 0);
            if ts == 0 || ts < from || ts > to {
                continue;
            }
            self.items.push((ts, self.arena.len() as u32, row_size as u32));
            self.arena.extend_from_slice(row);
        }
    }

    fn finish(mut self, want: Option<usize>) -> (usize, Vec<u8>) {
        let rs = match want {
            Some(w) => w,
            None => match self.items.last() {
                Some(it) => it.2 as usize,
                None => 0,
            },
        };
        self.items.retain(|it| it.2 as usize == rs);
        self.items.sort_by_key(|it| it.0);
        let mut out = Vec::with_capacity(self.items.len() * rs);
        for i in 0..self.items.len() {
            if i + 1 < self.items.len() && self.items[i + 1].0 == self.items[i].0 {
                continue;
            }
            let (_, off, len) = self.items[i];
            out.extend_from_slice(&self.arena[off as usize..(off + len) as usize]);
        }
        (rs, out)
    }
}

/// 校验 `pos`（8 字节对齐）处是否是一个魔数、行长与 CRC 均合法的完整块（OT-S12，§5.1）。
fn verify_block_at(file: &File, total: u64, pos: u64, body: &mut Vec<u8>) -> Option<(u64, u32)> {
    if pos % 8 != 0 || total.saturating_sub(pos) < BLK_HDR as u64 {
        return None;
    }
    let mut hdr = [0u8; BLK_HDR];
    file.read_exact_at(&mut hdr, pos).ok()?;
    if u32_at(&hdr, 0) != BLK_MAGIC {
        return None;
    }
    let row_size = u32_at(&hdr, 12) as usize;
    let rows_len = u32_at(&hdr, 4) as usize;
    if row_size < 4 || rows_len < row_size || rows_len % row_size != 0 {
        return None;
    }
    let padded = pad8(rows_len);
    if (padded as u64) > total - pos - (BLK_HDR as u64) {
        return None;
    }
    body.resize(padded, 0);
    file.read_exact_at(body, pos + BLK_HDR as u64).ok()?;
    if block_crc(&hdr[12..24], &body[..rows_len]) != u32_at(&hdr, 8) {
        return None;
    }
    Some((u64_at(&hdr, 16), (BLK_HDR + padded) as u32))
}

/// 从 `from`（8 字节对齐）向后分块扫描下一个合法块起点（OT-S12，§5.1）。
fn find_next_valid_block(file: &File, total: u64, from: u64, body: &mut Vec<u8>) -> Option<u64> {
    const CHUNK: usize = 64 * 1024;
    let mut scan_buf = vec![0u8; CHUNK];
    let mut base = (from + 7) & !7;
    while total.saturating_sub(base) >= BLK_HDR as u64 {
        let to_read = (total - base).min(CHUNK as u64) as usize;
        if file.read_exact_at(&mut scan_buf[..to_read], base).is_err() {
            return None;
        }
        let mut rel = 0usize;
        while rel + 4 <= to_read {
            let q = base + rel as u64;
            if total.saturating_sub(q) < BLK_HDR as u64 {
                return None;
            }
            if u32_at(&scan_buf, rel) == BLK_MAGIC && verify_block_at(file, total, q, body).is_some() {
                return Some(q);
            }
            rel += 8;
        }
        base += (to_read & !7) as u64;
        if to_read < 8 {
            break;
        }
    }
    None
}

impl ActiveLog {
    fn create(path: PathBuf, now: u32) -> io::Result<ActiveLog> {
        let file = OpenOptions::new().read(true).append(true).create_new(true).open(&path)?;
        Ok(ActiveLog { path, file, disk_len: 0, wbuf: Vec::new(), created: now, index: HashMap::new(), sealing: false })
    }

    fn load(path: PathBuf, now: u32) -> io::Result<ActiveLog> {
        let file = OpenOptions::new().read(true).append(true).open(&path)?;
        let total = file.metadata()?.len();
        let mut index: HashMap<u64, Vec<BlockRef>> = HashMap::new();
        let mut r = BufReader::with_capacity(1 << 20, &file);
        let mut pos = 0u64;
        let mut last_valid_end = 0u64;
        let mut corrupt_spans = 0usize;
        let mut corrupt_bytes = 0u64;
        let mut hdr = [0u8; BLK_HDR];
        let mut body = Vec::new();
        while total - pos >= BLK_HDR as u64 {
            let mut valid_len: Option<usize> = None;
            if r.read_exact(&mut hdr).is_ok() && u32_at(&hdr, 0) == BLK_MAGIC {
                let row_size = u32_at(&hdr, 12) as usize;
                let rows_len = u32_at(&hdr, 4) as usize;
                if row_size >= 4 && rows_len >= row_size && rows_len % row_size == 0 {
                    let padded = pad8(rows_len);
                    if total - pos - (BLK_HDR as u64) >= padded as u64 {
                        body.resize(padded, 0);
                        if r.read_exact(&mut body).is_ok()
                            && block_crc(&hdr[12..24], &body[..rows_len]) == u32_at(&hdr, 8)
                        {
                            valid_len = Some(BLK_HDR + padded);
                        }
                    }
                }
            }
            if let Some(len) = valid_len {
                index.entry(u64_at(&hdr, 16)).or_default().push(BlockRef { off8: (pos / 8) as u32, len: len as u32 });
                pos += len as u64;
                last_valid_end = pos;
                continue;
            }
            match find_next_valid_block(&file, total, pos.saturating_add(8), &mut body) {
                Some(next_pos) => {
                    corrupt_spans += 1;
                    corrupt_bytes += next_pos - pos;
                    pos = next_pos;
                    r.seek(SeekFrom::Start(pos))?;
                }
                None => break,
            }
        }
        drop(r);
        if corrupt_spans > 0 {
            crate::diag::emit(crate::diag::Level::Warn, format_args!(
                "skipped {} corrupt span(s) ({} bytes) in active log {:?}; recovered blocks up to {}",
                corrupt_spans,
                corrupt_bytes,
                path,
                last_valid_end
            ));
        }
        if last_valid_end < total {
            file.set_len(last_valid_end)?;
        }
        Ok(ActiveLog { path, file, disk_len: last_valid_end, wbuf: Vec::new(), created: now, index, sealing: false })
    }

    fn append_block(
        &mut self,
        obj: u64,
        row_size: usize,
        rows: &[u8],
        max_wbuf: usize,
        avail_total: usize,
        usage: &DiskUsage,
    ) -> io::Result<usize> {
        let padded = pad8(rows.len());
        let len = BLK_HDR + padded;
        if self.wbuf.len().saturating_add(len) > WBUF_MAX.min(max_wbuf) || len > avail_total {
            let _ = self.write_out(usage);
        }
        if self.wbuf.len().saturating_add(len) > max_wbuf {
            return Err(io::Error::other("active log wbuf cap reached; dropping block"));
        }
        let off = self.disk_len + self.wbuf.len() as u64;
        let mut tail = [0u8; 12];
        tail[0..4].copy_from_slice(&(row_size as u32).to_le_bytes());
        tail[4..12].copy_from_slice(&obj.to_le_bytes());
        self.wbuf.extend_from_slice(&BLK_MAGIC.to_le_bytes());
        self.wbuf.extend_from_slice(&(rows.len() as u32).to_le_bytes());
        self.wbuf.extend_from_slice(&block_crc(&tail, rows).to_le_bytes());
        self.wbuf.extend_from_slice(&tail);
        self.wbuf.extend_from_slice(rows);
        self.wbuf.resize(self.wbuf.len() + padded - rows.len(), 0);
        self.index.entry(obj).or_default().push(BlockRef { off8: (off / 8) as u32, len: len as u32 });
        if self.wbuf.len() >= WBUF_MAX {
            let _ = self.write_out(usage);
        }
        Ok(len)
    }

    fn write_out(&mut self, usage: &DiskUsage) -> io::Result<()> {
        if self.wbuf.is_empty() {
            return Ok(());
        }
        if let Err(e) = self.file.write_all(&self.wbuf) {
            let _ = self.file.set_len(self.disk_len);
            return Err(e);
        }
        let written = self.wbuf.len() as u64;
        self.disk_len += written;
        self.wbuf.clear();
        usage.add(written);
        Ok(())
    }

    fn read_block(&self, r: BlockRef, obj: u64) -> io::Result<Option<(usize, Vec<u8>)>> {
        let off = r.off8 as u64 * 8;
        let mut buf = vec![0u8; r.len as usize];
        if off >= self.disk_len {
            let p = (off - self.disk_len) as usize;
            if p + buf.len() > self.wbuf.len() {
                return Ok(None);
            }
            buf.copy_from_slice(&self.wbuf[p..p + r.len as usize]);
        } else {
            self.file.read_exact_at(&mut buf, off)?;
        }
        Ok(parse_block(buf, obj))
    }
}

fn read_block_at(file: &File, r: BlockRef, obj: u64) -> io::Result<Option<(usize, Vec<u8>)>> {
    let mut buf = vec![0u8; r.len as usize];
    file.read_exact_at(&mut buf, r.off8 as u64 * 8)?;
    Ok(parse_block(buf, obj))
}

fn parse_block(mut buf: Vec<u8>, obj: u64) -> Option<(usize, Vec<u8>)> {
    if buf.len() < BLK_HDR || u32_at(&buf, 0) != BLK_MAGIC || u64_at(&buf, 16) != obj {
        return None;
    }
    let rows_len = u32_at(&buf, 4) as usize;
    if BLK_HDR + rows_len > buf.len() {
        return None;
    }
    if block_crc(&buf[12..24], &buf[BLK_HDR..BLK_HDR + rows_len]) != u32_at(&buf, 8) {
        return None;
    }
    let row_size = u32_at(&buf, 12) as usize;
    buf.truncate(BLK_HDR + rows_len);
    buf.drain(..BLK_HDR);
    Some((row_size, buf))
}

fn seg_trailer(f: &File) -> io::Result<Option<(u64, u64)>> {
    let total = f.metadata()?.len();
    if total < TRAILER as u64 {
        return Ok(None);
    }
    let mut t = [0u8; TRAILER];
    f.read_exact_at(&mut t, total - TRAILER as u64)?;
    if &t[0..8] != SEG_MAGIC {
        return Ok(None);
    }
    let index_off = u64_at(&t, 8);
    let count = u64_at(&t, 16);
    if index_off.checked_add(count.saturating_mul(ENT as u64)) != Some(total - TRAILER as u64) {
        return Ok(None);
    }
    Ok(Some((index_off, count)))
}

fn seg_ent(b: &[u8]) -> SegEnt {
    SegEnt { obj: u64_at(b, 0), off: u64_at(b, 8), len: u32_at(b, 16), row_size: u32_at(b, 20), crc: u32_at(b, 24) }
}

fn seg_find(f: &File, obj: u64) -> io::Result<Option<SegEnt>> {
    let (index_off, count) = match seg_trailer(f)? {
        Some(x) => x,
        None => return Ok(None),
    };
    let (mut lo, mut hi) = (0u64, count);
    let mut b = [0u8; ENT];
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        f.read_exact_at(&mut b, index_off + mid * ENT as u64)?;
        let e = seg_ent(&b);
        if e.obj == obj {
            return Ok(Some(e));
        }
        if e.obj < obj {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    Ok(None)
}

fn seg_index_strict(f: &File) -> io::Result<Vec<SegEnt>> {
    let total = f.metadata()?.len();
    if total < TRAILER as u64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "corrupt segment: truncated trailer"));
    }
    let mut t = [0u8; TRAILER];
    f.read_exact_at(&mut t, total - TRAILER as u64)?;
    if &t[0..8] != SEG_MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "corrupt segment: bad trailer magic"));
    }
    let index_off = u64_at(&t, 8);
    let count = u64_at(&t, 16);
    if index_off.checked_add(count.saturating_mul(ENT as u64)) != Some(total - TRAILER as u64) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "corrupt segment: bad index bounds"));
    }
    let mut buf = vec![0u8; (count as usize) * ENT];
    f.read_exact_at(&mut buf, index_off)?;
    if crc::crc32(&buf) != u32_at(&t, 24) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "corrupt segment: index crc mismatch"));
    }
    Ok(buf.chunks_exact(ENT).map(seg_ent).collect())
}

fn seg_run(f: &File, e: &SegEnt) -> io::Result<Option<Vec<u8>>> {
    let mut buf = vec![0u8; e.len as usize];
    f.read_exact_at(&mut buf, e.off)?;
    if crc::crc32(&buf) != e.crc {
        return Ok(None);
    }
    Ok(Some(buf))
}

fn seg_run_strict(f: &File, e: &SegEnt) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; e.len as usize];
    f.read_exact_at(&mut buf, e.off)?;
    if crc::crc32(&buf) != e.crc {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "corrupt segment: object run crc mismatch"));
    }
    Ok(buf)
}

fn collect_win(dir: &Path, key: (u32, u32), win: &Win, obj: u64, from: u32, to: u32, rows: &mut Rows) -> io::Result<()> {
    let sp = if win.has_seg {
        Some(seg_path(dir, key))
    } else if win.seal_quarantined {
        Some(seg_corrupt_path(dir, key))
    } else {
        None
    };
    if let Some(p) = sp {
        match File::open(p) {
            Ok(f) => {
                if let Some(e) = seg_find(&f, obj)? {
                    if let Some(run) = seg_run(&f, &e)? {
                        rows.add(&run, e.row_size as usize, from, to);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    for log in &win.logs {
        if let Some(refs) = log.index.get(&obj) {
            for r in refs {
                if let Some((rs, b)) = log.read_block(*r, obj)? {
                    rows.add(&b, rs, from, to);
                }
            }
        }
    }
    Ok(())
}

fn max_ts_in_win(dir: &Path, key: (u32, u32), win: &Win) -> u32 {
    let mut max_ts = key.0;
    let sp = if win.has_seg {
        Some(seg_path(dir, key))
    } else if win.seal_quarantined {
        Some(seg_corrupt_path(dir, key))
    } else {
        None
    };
    if let Some(p) = sp {
        if let Ok(f) = File::open(p) {
            if let Ok(Some((index_off, count))) = seg_trailer(&f) {
                let mut b = [0u8; ENT];
                for i in 0..count {
                    if f.read_exact_at(&mut b, index_off + i * ENT as u64).is_err() {
                        break;
                    }
                    let e = seg_ent(&b);
                    if e.row_size >= 4 && e.len >= e.row_size {
                        let last_off = e.off + (e.len - e.row_size) as u64;
                        let mut ts_b = [0u8; 4];
                        if f.read_exact_at(&mut ts_b, last_off).is_ok() {
                            max_ts = max_ts.max(u32::from_le_bytes(ts_b));
                        }
                    }
                }
            }
        }
    }
    for log in &win.logs {
        for (obj, refs) in &log.index {
            if let Some(last_ref) = refs.last() {
                if let Ok(Some((rs, bytes))) = log.read_block(*last_ref, *obj) {
                    if rs >= 4 && bytes.len() >= rs {
                        max_ts = max_ts.max(u32_at(&bytes, bytes.len() - rs));
                    }
                }
            }
        }
    }
    max_ts
}

fn remove_window_files(dir: &Path, key: (u32, u32), win: Win) -> u64 {
    let mut freed = 0u64;
    for sp in [seg_path(dir, key), seg_corrupt_path(dir, key)] {
        if let Ok(md) = fs::metadata(&sp) {
            if fs::remove_file(&sp).is_ok() {
                freed = freed.saturating_add(md.len());
            }
        }
    }
    for log in win.logs {
        if let Ok(md) = fs::metadata(&log.path) {
            if fs::remove_file(&log.path).is_ok() {
                freed = freed.saturating_add(md.len());
            }
        }
    }
    freed
}

impl SegStore {
    pub fn open(dir: &Path, specs: Vec<TierSpec>, seal_delay: u32, now: u32) -> io::Result<SegStore> {
        Self::open_with_usage(dir, specs, seal_delay, now, DiskUsage::default())
    }

    pub(crate) fn open_with_usage(
        dir: &Path,
        specs: Vec<TierSpec>,
        seal_delay: u32,
        now: u32,
        usage: DiskUsage,
    ) -> io::Result<SegStore> {
        let mut tiers = Vec::with_capacity(specs.len());
        let mut next_gen = 1u64;
        for spec in specs {
            if spec.window == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "segment window must be positive"));
            }
            let tdir = dir.join(&spec.name);
            fs::create_dir_all(&tdir)?;
            let mut wins: BTreeMap<(u32, u32), Win> = BTreeMap::new();
            let mut logs: Vec<((u32, u32), u64, PathBuf)> = Vec::new();
            for entry in fs::read_dir(&tdir)? {
                let entry = entry?;
                let name = entry.file_name();
                let name = match name.to_str() {
                    Some(n) => n.to_string(),
                    None => continue,
                };
                if name.ends_with(".tmp") {
                    let _ = fs::remove_file(entry.path());
                    continue;
                }
                let mut parts = name.split('.');
                let stem = parts.next().unwrap_or("");
                let rest: Vec<&str> = parts.collect();
                let key = match stem.split_once('-') {
                    Some((a, b)) => match (a.parse::<u32>(), b.parse::<u32>()) {
                        (Ok(s), Ok(w)) if w > 0 => (s, w),
                        _ => continue,
                    },
                    None => continue,
                };
                match rest.as_slice() {
                    ["seg"] => wins.entry(key).or_default().has_seg = true,
                    ["seg", "corrupt"] => wins.entry(key).or_default().seal_quarantined = true,
                    [gen, "log"] => {
                        if let Ok(g) = gen.parse::<u64>() {
                            logs.push((key, g, entry.path()));
                            if g >= next_gen {
                                next_gen = g + 1;
                            }
                        }
                    }
                    _ => {}
                }
            }
            logs.sort_by_key(|l| (l.0, l.1));
            for (key, _, path) in logs {
                let log = ActiveLog::load(path, now)?;
                wins.entry(key).or_default().logs.push(log);
            }
            tiers.push(Tier { spec, dir: tdir, wins });
        }
        Ok(SegStore {
            tiers,
            seal_delay,
            next_gen,
            superseded: Vec::new(),
            stats: SegStats::default(),
            max_wbuf: MAX_WBUF_BYTES,
            max_total_wbuf: MAX_TOTAL_WBUF_BYTES,
            usage,
        })
    }

    pub(crate) fn set_usage(&mut self, usage: DiskUsage) {
        self.usage = usage;
    }

    pub fn set_wbuf_caps(&mut self, per_log: usize, total: usize) {
        self.max_wbuf = per_log.max(BLK_HDR + 64);
        self.max_total_wbuf = total.max(self.max_wbuf);
    }

    pub fn total_wbuf_bytes(&self) -> usize {
        let mut sum = 0usize;
        for t in &self.tiers {
            for w in t.wins.values() {
                for l in &w.logs {
                    sum = sum.saturating_add(l.wbuf.len());
                }
            }
        }
        sum
    }

    /// 扫描各数据层最新窗口里的最大数据时间戳（用于 Store::open 冷启动时钟跳变检测，OT-S04）。
    pub fn max_recorded_ts(&self) -> u32 {
        let mut max_ts = 0u32;
        for t in &self.tiers {
            if !t.spec.seal {
                continue;
            }
            if let Some((key, win)) = t.wins.iter().next_back() {
                max_ts = max_ts.max(max_ts_in_win(&t.dir, *key, win));
            }
        }
        max_ts
    }

    #[cfg(test)]
    pub fn redirect_logs_to_file_for_test(&mut self, target: &Path) -> io::Result<()> {
        for t in &mut self.tiers {
            for w in t.wins.values_mut() {
                for l in &mut w.logs {
                    l.file = OpenOptions::new().read(true).write(true).open(target)?;
                }
            }
        }
        Ok(())
    }

    pub fn stats(&self) -> &SegStats {
        &self.stats
    }

    pub fn spec(&self, tier: usize) -> &TierSpec {
        &self.tiers[tier].spec
    }

    pub fn tier_named(&self, name: &str) -> Option<usize> {
        self.tiers.iter().position(|t| t.spec.name == name)
    }

    pub fn append(&mut self, tier: usize, obj: u64, row_size: usize, rows: &[u8], now: u32) -> io::Result<()> {
        if row_size < 4 || rows.len() % row_size != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad row size"));
        }
        let max_wbuf = self.max_wbuf;
        let max_total = self.max_total_wbuf;
        let mut cur_total = self.total_wbuf_bytes();
        let n = rows.len() / row_size;
        let mut i = 0;
        while i < n {
            let ts = u32_at(rows, i * row_size);
            let window = self.tiers[tier].spec.window;
            let start = ts - ts % window;
            let mut j = i + 1;
            while j < n {
                let tj = u32_at(rows, j * row_size);
                if tj - tj % window != start {
                    break;
                }
                j += 1;
            }
            let chunk = &rows[i * row_size..j * row_size];
            let need = BLK_HDR + pad8(chunk.len());
            if cur_total.saturating_add(need) > max_total {
                let _ = self.flush_writes();
                cur_total = self.total_wbuf_bytes();
                if cur_total.saturating_add(need) > max_total {
                    return Err(io::Error::other("store total wbuf budget reached; dropping block"));
                }
            }
            let avail_total = max_total.saturating_sub(cur_total);
            let usage = self.usage.clone();
            let t = &mut self.tiers[tier];
            let key = (start, window);
            let win = t.wins.entry(key).or_default();
            if win.logs.last().map(|l| l.sealing).unwrap_or(true) {
                let gen = self.next_gen;
                let log = ActiveLog::create(log_path(&t.dir, key, gen), now)?;
                self.next_gen += 1;
                win.logs.push(log);
            }
            let last = win.logs.len() - 1;
            let before = win.logs[last].wbuf.len();
            let len = win.logs[last].append_block(obj, row_size, chunk, max_wbuf, avail_total, &usage)?;
            let after = win.logs[last].wbuf.len();
            cur_total = cur_total.saturating_sub(before).saturating_add(after);
            self.stats.blocks += 1;
            self.stats.bytes_appended += len as u64;
            i = j;
        }
        Ok(())
    }

    pub fn flush_writes(&mut self) -> io::Result<()> {
        let mut first: Option<io::Error> = None;
        let usage = self.usage.clone();
        for t in &mut self.tiers {
            for win in t.wins.values_mut() {
                for log in &mut win.logs {
                    if let Err(e) = log.write_out(&usage) {
                        if first.is_none() {
                            first = Some(e);
                        }
                    }
                }
            }
        }
        match first {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn read(&self, tier: usize, obj: u64, row_size: Option<usize>, from: u32, to: u32) -> io::Result<(usize, Vec<u8>)> {
        self.plan_read(tier, obj, row_size, from, to)?.run()
    }

    pub fn plan_read(&self, tier: usize, obj: u64, row_size: Option<usize>, from: u32, to: u32) -> io::Result<ReadPlan> {
        let t = &self.tiers[tier];
        let mut parts = Vec::new();
        if to >= from {
            for (key, win) in t.wins.range(..=(to, u32::MAX)) {
                if key.0 as u64 + key.1 as u64 <= from as u64 {
                    continue;
                }
                if win.has_seg {
                    parts.push(ReadPart::Seg(seg_path(&t.dir, *key)));
                } else if win.seal_quarantined {
                    parts.push(ReadPart::Seg(seg_corrupt_path(&t.dir, *key)));
                }
                for log in &win.logs {
                    let refs = match log.index.get(&obj) {
                        Some(r) => r,
                        None => continue,
                    };
                    let on_disk = refs.iter().take_while(|r| (r.off8 as u64 * 8) < log.disk_len).count();
                    if on_disk > 0 {
                        parts.push(ReadPart::Log(log.file.try_clone()?, refs[..on_disk].to_vec()));
                    }
                    for r in &refs[on_disk..] {
                        let p = (r.off8 as u64 * 8 - log.disk_len) as usize;
                        if let Some(b) = log.wbuf.get(p..p + r.len as usize) {
                            parts.push(ReadPart::Mem(b.to_vec()));
                        }
                    }
                }
            }
        }
        Ok(ReadPlan { obj, from, to, want: row_size, parts })
    }

    pub fn last_row(&self, tier: usize, obj: u64, upto: u32) -> io::Result<Option<Vec<u8>>> {
        let t = &self.tiers[tier];
        let mut best: Option<Vec<u8>> = None;
        let mut best_start = 0u32;
        for (key, win) in t.wins.range(..=(upto, u32::MAX)).rev() {
            if best.is_some() && key.0 as u64 + key.1 as u64 <= best_start as u64 {
                break;
            }
            let mut rows = Rows::new();
            collect_win(&t.dir, *key, win, obj, 0, upto, &mut rows)?;
            let (rs, bytes) = rows.finish(None);
            if rs == 0 || bytes.is_empty() {
                continue;
            }
            let last = &bytes[bytes.len() - rs..];
            let better = match &best {
                Some(b) => u32_at(last, 0) > u32_at(b, 0),
                None => true,
            };
            if better {
                best = Some(last.to_vec());
                best_start = key.0;
            }
        }
        Ok(best)
    }

    pub fn expire(&mut self, now: u32) -> usize {
        let mut done = 0;
        let mut freed_total = 0u64;
        for t in &mut self.tiers {
            let span = t.spec.span;
            let expired: Vec<(u32, u32)> = t
                .wins
                .iter()
                .filter(|(k, w)| k.0 as u64 + k.1 as u64 + span < now as u64 && !w.logs.iter().any(|l| l.sealing))
                .map(|(k, _)| *k)
                .collect();
            for key in expired {
                if let Some(win) = t.wins.remove(&key) {
                    freed_total = freed_total.saturating_add(remove_window_files(&t.dir, key, win));
                    self.stats.windows_expired += 1;
                    done += 1;
                }
            }
        }
        self.usage.sub(freed_total);
        done
    }

    /// 自身磁盘占用超 `max_disk_bytes` 时按优先级主动淘汰一个已关闭的历史窗口（OT-S01）：
    /// 1. 绝不淘汰任何层的当前活跃/最新打开窗口（`Some(k) == newest` 或包含 `now` 或正在封存/含未刷写缓冲）；
    /// 2. 严格优先淘汰 `raw` 层，其次 `open` 快照层，最后才按步长从细到粗（`1m` → `5m` → `1h` → `1d`）淘汰聚合层。
    pub fn evict_oldest_window(&mut self, now: u32) -> u64 {
        let mut best: Option<((u8, u32, u64), usize, (u32, u32))> = None;
        for (ti, t) in self.tiers.iter().enumerate() {
            let newest = t.wins.keys().next_back().copied();
            let (p_group, p_step) = tier_evict_priority(&t.spec);
            for (k, w) in &t.wins {
                if Some(*k) == newest {
                    continue;
                }
                let end = k.0 as u64 + k.1 as u64;
                if now >= k.0 && (now as u64) < end {
                    continue;
                }
                if w.logs.iter().any(|l| l.sealing || !l.wbuf.is_empty()) {
                    continue;
                }
                let rank = (p_group, p_step, end);
                if best.map(|b| rank < b.0).unwrap_or(true) {
                    best = Some((rank, ti, *k));
                }
            }
        }
        let (_, ti, key) = match best {
            Some(x) => x,
            None => return 0,
        };
        let t = &mut self.tiers[ti];
        if let Some(win) = t.wins.remove(&key) {
            let freed = remove_window_files(&t.dir, key, win);
            self.usage.sub(freed);
            self.stats.windows_expired += 1;
            return freed.max(1);
        }
        0
    }

    fn due_in(&self, ti: usize, now: u32) -> Option<(u32, u32)> {
        let t = &self.tiers[ti];
        if !t.spec.seal {
            return None;
        }
        let delay = self.seal_delay as u64;
        let max_backoff = SEAL_BACKOFF_BASE_SECS.saturating_mul(1u32 << SEAL_BACKOFF_MAX_SHIFT);
        t.wins
            .iter()
            .find(|(k, w)| {
                let backed_off = w.seal_retry_after > now && w.seal_retry_after <= now.saturating_add(max_backoff);
                !w.seal_quarantined
                    && !backed_off
                    && !w.logs.is_empty()
                    && !w.logs.iter().any(|l| l.sealing)
                    && k.0 as u64 + k.1 as u64 + delay <= now as u64
                    && w.logs.iter().all(|l| l.created as u64 + delay <= now as u64)
            })
            .map(|(k, _)| *k)
    }

    pub fn next_seal(&mut self, now: u32) -> io::Result<Option<SealJob>> {
        for ti in 0..self.tiers.len() {
            if let Some(key) = self.due_in(ti, now) {
                return self.start_seal(ti, key, now).map(Some);
            }
        }
        Ok(None)
    }

    fn start_seal(&mut self, ti: usize, key: (u32, u32), now: u32) -> io::Result<SealJob> {
        let usage = self.usage.clone();
        let t = &mut self.tiers[ti];
        let path = seg_path(&t.dir, key);
        let win = match t.wins.get_mut(&key) {
            Some(w) => w,
            None => return Err(io::Error::new(io::ErrorKind::NotFound, "no such window")),
        };
        let mut logs = Vec::with_capacity(win.logs.len());
        for log in &mut win.logs {
            log.write_out(&usage)?;
            logs.push((log.path.clone(), log.file.try_clone()?, log.index.clone()));
        }
        for log in &mut win.logs {
            log.sealing = true;
        }
        Ok(SealJob {
            tier: ti,
            key,
            started_at: now,
            path,
            has_old: win.has_seg,
            logs,
            #[cfg(test)]
            panic_in_write: false,
        })
    }

    pub fn finish_seal(&mut self, done: SealDone) -> io::Result<()> {
        let t = match self.tiers.get_mut(done.tier) {
            Some(t) => t,
            None => return done.result,
        };
        let win = match t.wins.get_mut(&done.key) {
            Some(w) => w,
            None => return done.result,
        };
        match done.result {
            Ok(()) => {
                win.has_seg = true;
                win.seal_quarantined = false;
                win.seal_failures = 0;
                win.seal_retry_after = 0;
                win.logs.retain(|l| !done.logs.contains(&l.path));
                self.superseded.extend(done.logs);
                self.stats.seals += 1;
                self.stats.bytes_sealed += done.bytes;
                self.usage.add(done.bytes);
                self.usage.sub(done.old_seg_bytes);
                Ok(())
            }
            Err(e) => {
                for log in &mut win.logs {
                    if done.logs.contains(&log.path) {
                        log.sealing = false;
                    }
                }
                if done.corrupt_old_seg {
                    // RV-34：隔离损坏的旧段为 .seg.corrupt 并标记跳过，防止卡死其它健康窗口封存。
                    let sp = seg_path(&t.dir, done.key);
                    let cp = seg_corrupt_path(&t.dir, done.key);
                    let renamed = fs::rename(&sp, &cp);
                    win.has_seg = false;
                    win.seal_quarantined = true;
                    win.seal_failures = 0;
                    win.seal_retry_after = 0;
                    match renamed {
                        Ok(()) => crate::diag::emit(crate::diag::Level::Error, format_args!(
                            "quarantined corrupt segment {:?} -> {:?} ({})",
                            sp, cp, e
                        )),
                        Err(re) => crate::diag::emit(crate::diag::Level::Error, format_args!(
                            "corrupt segment {:?} ({}); rename to {:?} failed: {}, skipping it in memory only",
                            sp, e, cp, re
                        )),
                    }
                } else {
                    win.seal_failures = win.seal_failures.saturating_add(1);
                    let backoff = seal_backoff_secs(win.seal_failures);
                    win.seal_retry_after = done.started_at.saturating_add(backoff);
                    crate::diag::emit(crate::diag::Level::Error, format_args!(
                        "seal failed for {}/{}-{} (failures={}, retry_in={}s): {}",
                        t.spec.name,
                        done.key.0,
                        done.key.1,
                        win.seal_failures,
                        backoff,
                        e
                    ));
                }
                Err(e)
            }
        }
    }

    pub fn maintain(&mut self, now: u32) -> io::Result<usize> {
        let mut done = self.expire(now);
        for ti in 0..self.tiers.len() {
            if let Some(key) = self.due_in(ti, now) {
                let job = self.start_seal(ti, key, now)?;
                self.finish_seal(job.run())?;
                done += 1;
            }
        }
        Ok(done)
    }

    pub fn take_superseded(&mut self) -> Vec<PathBuf> {
        std::mem::take(&mut self.superseded)
    }

    pub fn restore_superseded(&mut self, mut paths: Vec<PathBuf>) {
        self.superseded.append(&mut paths);
    }

    pub fn remove_superseded(paths: &[PathBuf]) {
        for p in paths {
            let _ = fs::remove_file(p);
        }
    }

    pub fn delete_superseded(&mut self, paths: &[PathBuf]) {
        let mut freed = 0u64;
        for p in paths {
            if let Ok(md) = fs::metadata(p) {
                if fs::remove_file(p).is_ok() {
                    freed = freed.saturating_add(md.len());
                }
            }
        }
        self.usage.sub(freed);
    }

    pub fn window_counts(&self) -> (usize, usize) {
        let mut all = 0;
        let mut active = 0;
        for t in &self.tiers {
            all += t.wins.len();
            active += t.wins.values().filter(|w| !w.logs.is_empty()).count();
        }
        (all, active)
    }
}

#[cfg(test)]
#[path = "seg_test.rs"]
mod tests;
