//! 段存储（设计 §5.1–§5.4）：多个对象共用的、按时间窗口切分的顺序追加文件。
//!
//! 每一层是一个目录，时间轴按固定长度切成窗口，一个窗口的数据放在：
//!
//! - **日志** `<起点>-<窗口长>.<代号>.log`：所有对象的行按落盘批次顺序追加，一批一个块；
//!   块的位置记在内存索引里（对象 → 块列表），启动时扫一遍日志重建。
//! - **段** `<起点>-<窗口长>.seg`：窗口过期一段时间后把日志「封存」一次——按对象排序重写，
//!   尾部带对象索引。之后读一个对象在这个窗口里的数据是一次二分加一次读。
//!
//! 迟到的数据落到已经封存的窗口时会再开一个日志，下次维护时与原来的段合并重写。
//! 过了保留期的窗口整个删掉。同一时间的行以后写的为准。
//!
//! 封存分三步，中间那步可以放到别的线程做：[`SegStore::next_seal`] 取出一个自带文件句柄和
//! 索引副本的任务 → [`SealJob::run`] 读写文件 → [`SegStore::finish_seal`] 登记结果。
//! 任务进行期间这个窗口照常可读；新来的迟到数据写进另一个日志，不受影响。
//!
//! 读也分两步：[`SegStore::plan_read`] 只看内存里的索引，记下要读哪些文件的哪些位置
//! （还在写缓冲里的块直接拷出来）→ [`ReadPlan::run`] 读文件，可以放到别的线程做。
//! 计划自带日志的文件句柄，所以执行前窗口被封存、旧日志被删、窗口过期都不要紧：
//! 读到的至少是定计划那一刻的数据（整个窗口过期被删时少掉的是本来就该过期的那部分）。
//!
//! 这里只认「前 4 字节是时间的定长行」，不关心行里是什么。不做 `fsync`：
//! 由调用方定期对数据目录 `syncfs`，同步成功后才删被新段取代的旧日志
//! （[`SegStore::take_superseded`] / [`SegStore::remove_superseded`]）。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::crc;

const BLK_MAGIC: u32 = 0x4B4C_424B; // "KBLK"
const BLK_HDR: usize = 24;
const SEG_MAGIC: &[u8; 8] = b"KSTLSEG1";
const ENT: usize = 32;
const TRAILER: usize = 32;
/// 日志的写缓冲攒到这么多就先试着写出去。
const WBUF_MAX: usize = 1 << 20;
/// 单个活动日志写盘持续失败时的内存写缓冲硬上限（4 MiB，OT-S02）。
pub const MAX_WBUF_BYTES: usize = 4 << 20;
/// 整个段存储所有活动日志合计的内存写缓冲硬上限（64 MiB，OT-S02）。
pub const MAX_TOTAL_WBUF_BYTES: usize = 64 << 20;

#[derive(Clone, Debug)]
pub struct TierSpec {
    /// 目录名。
    pub name: String,
    /// 窗口长度（秒）。
    pub window: u32,
    /// 保留时长（秒）：窗口结束超过这么久就删。
    pub span: u64,
    /// 是否封存。不封存的层只有日志。
    pub seal: bool,
}

#[derive(Clone, Copy)]
struct BlockRef {
    /// 块在日志里的偏移 / 8（块都按 8 字节对齐）。
    off8: u32,
    len: u32,
}

struct ActiveLog {
    path: PathBuf,
    file: File,
    /// 已经写进文件的长度。
    disk_len: u64,
    /// 还没写进文件的尾部。
    wbuf: Vec<u8>,
    created: u32,
    index: HashMap<u64, Vec<BlockRef>>,
    /// 正在被一个封存任务合并进段里：不再往里追加。
    sealing: bool,
}

#[derive(Default)]
struct Win {
    has_seg: bool,
    logs: Vec<ActiveLog>,
}

struct Tier {
    spec: TierSpec,
    dir: PathBuf,
    /// 键是 `(窗口起点, 窗口长度)`。窗口长度进键是为了改配置后旧文件仍然找得到。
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

/// 一个封存任务：把一个窗口现有的段和若干日志合并成新段。自带所需的文件句柄和索引副本，
/// 可以送到别的线程执行。
pub struct SealJob {
    tier: usize,
    key: (u32, u32),
    path: PathBuf,
    has_old: bool,
    /// `(日志路径, 句柄, 索引副本)`，按写入先后。
    logs: Vec<(PathBuf, File, HashMap<u64, Vec<BlockRef>>)>,
    #[cfg(test)]
    panic_in_write: bool,
}

/// 封存任务的结果，交回 [`SegStore::finish_seal`]。
pub struct SealDone {
    tier: usize,
    key: (u32, u32),
    logs: Vec<PathBuf>,
    /// 新段的字节数。
    pub bytes: u64,
    pub elapsed_ms: u64,
    pub result: io::Result<()>,
}

/// 读计划里的一项。各项按写入先后排，同一时间的行以后面的为准。
enum ReadPart {
    /// 段文件：执行时才打开、二分。文件没了（窗口过期）就跳过。
    Seg(PathBuf),
    /// 一个日志里已经写进文件的块。
    Log(File, Vec<BlockRef>),
    /// 定计划时还在写缓冲里的一个块（整块拷出来的，含块头）。
    Mem(Vec<u8>),
}

/// 一次读的计划：[`SegStore::plan_read`] 在持有 `SegStore` 的线程里生成，
/// [`ReadPlan::run`] 可以在任何线程执行，不碰 `SegStore`。
pub struct ReadPlan {
    obj: u64,
    from: u32,
    to: u32,
    want: Option<usize>,
    parts: Vec<ReadPart>,
}

impl ReadPlan {
    /// 读文件。返回值同 [`SegStore::read`]。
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

    /// 无法投递到封存线程时立即构造失败结果以便主线程调 `finish_seal` 解冻日志（D-2）。
    pub fn abort(self, err: io::Error) -> SealDone {
        let _ = fs::remove_file(self.path.with_extension("seg.tmp"));
        SealDone {
            tier: self.tier,
            key: self.key,
            logs: self.logs.into_iter().map(|l| l.0).collect(),
            bytes: 0,
            elapsed_ms: 0,
            result: Err(err),
        }
    }

    /// 读旧段和日志，按对象合并、排序，写成新段并改名到位。捕获 panic 避免封存线程退出卡死（D-2）。
    pub fn run(self) -> SealDone {
        let began = Instant::now();
        let mut bytes = 0u64;
        let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut b = 0u64;
            let r = self.write(&mut b);
            (r, b)
        })) {
            Ok((r, b)) => {
                bytes = b;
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
            logs: self.logs.into_iter().map(|l| l.0).collect(),
            bytes,
            elapsed_ms: began.elapsed().as_millis() as u64,
            result,
        }
    }

    fn write(&self, total: &mut u64) -> io::Result<()> {
        let old = if self.has_old {
            match File::open(&self.path) {
                Ok(f) => Some(f),
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        // OT-S11: 重封存合并旧 .seg 时严禁把损坏的段静默当成空索引/空行覆盖历史！
        let old_index = match &old {
            Some(f) => seg_index_strict(f)?,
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
                    let run = seg_run_strict(f, &old_index[oi])?;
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
    /// 窗口结束（以及它最新的日志建立）后过这么久才封存，等迟到的数据。
    seal_delay: u32,
    next_gen: u64,
    /// 已被新段取代、等下一次同步完成后删除的日志。
    superseded: Vec<PathBuf>,
    stats: SegStats,
    /// 单个活动日志 wbuf 上限（默认 4 MiB，测试可调小）。
    max_wbuf: usize,
    /// 整个 SegStore wbuf 总上限（默认 64 MiB）。
    max_total_wbuf: usize,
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

fn log_path(dir: &Path, key: (u32, u32), gen: u64) -> PathBuf {
    dir.join(format!("{}-{}.{}.log", key.0, key.1, gen))
}

/// 攒行、按时间排序、同一时间留后写的。
struct Rows {
    arena: Vec<u8>,
    /// `(时间, 在 arena 里的偏移, 长度)`，按来源先后。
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

    /// 返回 `(行长, 按时间升序拼接的行)`。`want` 给了就只要这个长度的行，否则以最后写入的那行为准。
    fn finish(mut self, want: Option<usize>) -> (usize, Vec<u8>) {
        let rs = match want {
            Some(w) => w,
            None => match self.items.last() {
                Some(it) => it.2 as usize,
                None => 0,
            },
        };
        self.items.retain(|it| it.2 as usize == rs);
        // 稳定排序：同一时间的保持来源先后，后面取最后一个。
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

impl ActiveLog {
    fn create(path: PathBuf, now: u32) -> io::Result<ActiveLog> {
        let file = OpenOptions::new().read(true).append(true).create_new(true).open(&path)?;
        Ok(ActiveLog { path, file, disk_len: 0, wbuf: Vec::new(), created: now, index: HashMap::new(), sealing: false })
    }

    /// 打开已有日志，顺序扫一遍重建索引；残缺的尾巴截掉。
    fn load(path: PathBuf, now: u32) -> io::Result<ActiveLog> {
        let file = OpenOptions::new().read(true).append(true).open(&path)?;
        let total = file.metadata()?.len();
        let mut index: HashMap<u64, Vec<BlockRef>> = HashMap::new();
        let mut r = BufReader::with_capacity(1 << 20, &file);
        let mut pos = 0u64;
        let mut hdr = [0u8; BLK_HDR];
        let mut body = Vec::new();
        while total - pos >= BLK_HDR as u64 {
            if r.read_exact(&mut hdr).is_err() || u32_at(&hdr, 0) != BLK_MAGIC {
                break;
            }
            let rows_len = u32_at(&hdr, 4) as usize;
            let padded = pad8(rows_len);
            if total - pos - (BLK_HDR as u64) < padded as u64 {
                break;
            }
            body.resize(padded, 0);
            if r.read_exact(&mut body).is_err() {
                break;
            }
            if block_crc(&hdr[12..24], &body[..rows_len]) != u32_at(&hdr, 8) {
                break;
            }
            let len = BLK_HDR + padded;
            index.entry(u64_at(&hdr, 16)).or_default().push(BlockRef { off8: (pos / 8) as u32, len: len as u32 });
            pos += len as u64;
        }
        drop(r);
        if pos < total {
            file.set_len(pos)?;
        }
        Ok(ActiveLog { path, file, disk_len: pos, wbuf: Vec::new(), created: now, index, sealing: false })
    }

    fn append_block(&mut self, obj: u64, row_size: usize, rows: &[u8], max_wbuf: usize, avail_total: usize) -> io::Result<usize> {
        let padded = pad8(rows.len());
        let len = BLK_HDR + padded;
        if self.wbuf.len().saturating_add(len) > WBUF_MAX.min(max_wbuf) || len > avail_total {
            // 先尝试把已攒的写缓冲刷入磁盘腾空间。
            let _ = self.write_out();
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
            let _ = self.write_out();
        }
        Ok(len)
    }

    fn write_out(&mut self) -> io::Result<()> {
        if self.wbuf.is_empty() {
            return Ok(());
        }
        if let Err(e) = self.file.write_all(&self.wbuf) {
            // 可能写了一半：截回去，缓冲保留，索引里的偏移才不会错位。
            let _ = self.file.set_len(self.disk_len);
            return Err(e);
        }
        self.disk_len += self.wbuf.len() as u64;
        self.wbuf.clear();
        Ok(())
    }

    /// 读一个块，返回 `(行长, 行)`。块可能还在写缓冲里。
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

/// 从文件里读一个块（封存任务和读计划用：它们只拿已经写进文件的块）。
fn read_block_at(file: &File, r: BlockRef, obj: u64) -> io::Result<Option<(usize, Vec<u8>)>> {
    let mut buf = vec![0u8; r.len as usize];
    file.read_exact_at(&mut buf, r.off8 as u64 * 8)?;
    Ok(parse_block(buf, obj))
}

/// 校验一个块，返回 `(行长, 行)`。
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

/// 段文件尾部：返回 `(索引起点, 条目数)`。文件不完整返回 `None`。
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

/// 在段的索引里二分找一个对象。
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

/// 整个索引（重封存合并时用，OT-S11：任何尾部或 CRC 校验错误一律返回 InvalidData 拒绝覆盖）。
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

/// 一个对象在段里的那一串行（查询路径：校验不过返回 `None`，以便仍有旧日志时从日志兜底读出）。
fn seg_run(f: &File, e: &SegEnt) -> io::Result<Option<Vec<u8>>> {
    let mut buf = vec![0u8; e.len as usize];
    f.read_exact_at(&mut buf, e.off)?;
    if crc::crc32(&buf) != e.crc {
        return Ok(None);
    }
    Ok(Some(buf))
}

/// 一个对象在段里的那一串行（重封存路径，OT-S11：CRC 不匹配直接返回 InvalidData 拒绝抹除历史）。
fn seg_run_strict(f: &File, e: &SegEnt) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; e.len as usize];
    f.read_exact_at(&mut buf, e.off)?;
    if crc::crc32(&buf) != e.crc {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "corrupt segment: object run crc mismatch"));
    }
    Ok(buf)
}

/// 把一个窗口里某个对象的行（段 + 各日志，按写入先后）加进 `rows`。
fn collect_win(dir: &Path, key: (u32, u32), win: &Win, obj: u64, from: u32, to: u32, rows: &mut Rows) -> io::Result<()> {
    if win.has_seg {
        match File::open(seg_path(dir, key)) {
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

impl SegStore {
    /// 打开（或新建）`dir` 下的各层。已有的日志会被扫描以重建索引。
    pub fn open(dir: &Path, specs: Vec<TierSpec>, seal_delay: u32, now: u32) -> io::Result<SegStore> {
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
                    // 封存到一半崩了，留下的半成品。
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
        })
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

    /// 按目录名找层号。
    pub fn tier_named(&self, name: &str) -> Option<usize> {
        self.tiers.iter().position(|t| t.spec.name == name)
    }

    /// 追加一个对象的若干行（定长，按时间升序拼接）。跨窗口的会分到各自窗口的日志里。
    /// 只进写缓冲；写文件在 [`SegStore::flush_writes`]（缓冲大了也会先写一部分）。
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
            let t = &mut self.tiers[tier];
            let key = (start, window);
            let win = t.wins.entry(key).or_default();
            if win.logs.last().map(|l| l.sealing).unwrap_or(true) {
                let gen = self.next_gen;
                self.next_gen += 1;
                win.logs.push(ActiveLog::create(log_path(&t.dir, key, gen), now)?);
            }
            let last = win.logs.len() - 1;
            let before = win.logs[last].wbuf.len();
            let len = win.logs[last].append_block(obj, row_size, chunk, max_wbuf, avail_total)?;
            let after = win.logs[last].wbuf.len();
            cur_total = cur_total.saturating_sub(before).saturating_add(after);
            self.stats.blocks += 1;
            self.stats.bytes_appended += len as u64;
            i = j;
        }
        Ok(())
    }

    /// 把所有日志的写缓冲写进文件（不同步）。按层的顺序写，层内按窗口顺序。
    pub fn flush_writes(&mut self) -> io::Result<()> {
        let mut first: Option<io::Error> = None;
        for t in &mut self.tiers {
            for win in t.wins.values_mut() {
                for log in &mut win.logs {
                    if let Err(e) = log.write_out() {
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

    /// 一个对象在 `[from, to]` 的行：返回 `(行长, 按时间升序拼接的行)`，同一时间留后写的。
    /// `row_size` 给了就只要这个长度的行。
    pub fn read(&self, tier: usize, obj: u64, row_size: Option<usize>, from: u32, to: u32) -> io::Result<(usize, Vec<u8>)> {
        self.plan_read(tier, obj, row_size, from, to)?.run()
    }

    /// [`SegStore::read`] 的前一半：只看内存索引，不读文件（每个有这个对象数据的日志复制一个句柄）。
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
                }
                for log in &win.logs {
                    let refs = match log.index.get(&obj) {
                        Some(r) => r,
                        None => continue,
                    };
                    // 偏移是递增的：前面一截在文件里，后面一截在写缓冲里。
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

    /// 一个对象在这一层里不晚于 `upto` 的最新一行。从最新的窗口往回找。
    pub fn last_row(&self, tier: usize, obj: u64, upto: u32) -> io::Result<Option<Vec<u8>>> {
        let t = &self.tiers[tier];
        let mut best: Option<Vec<u8>> = None;
        let mut best_start = 0u32;
        for (key, win) in t.wins.range(..=(upto, u32::MAX)).rev() {
            // 窗口长度不一（改过配置）时窗口可能交叠，所以找到以后还要看完与它交叠的更早窗口。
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

    /// 删掉过了保留期的窗口，返回删了几个。正在封存的窗口先不动。
    pub fn expire(&mut self, now: u32) -> usize {
        let mut done = 0;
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
                    if win.has_seg {
                        let _ = fs::remove_file(seg_path(&t.dir, key));
                    }
                    for log in win.logs {
                        let _ = fs::remove_file(&log.path);
                    }
                    self.stats.windows_expired += 1;
                    done += 1;
                }
            }
        }
        done
    }

    /// 磁盘预算或空闲空间告警时，主动淘汰所有层里结束时间最早且未在封存中的一个旧窗口（OT-S01）。
    /// 只在某层拥有超过 1 个窗口时优先淘汰历史窗口；若所有层都只有 1 个窗口则淘汰最早的那个窗口。
    pub fn evict_oldest_window(&mut self) -> u64 {
        let mut best_multi: Option<(usize, (u32, u32), u64)> = None;
        let mut best_any: Option<(usize, (u32, u32), u64)> = None;
        for (ti, t) in self.tiers.iter().enumerate() {
            let count = t.wins.len();
            for (k, w) in &t.wins {
                if w.logs.iter().any(|l| l.sealing) {
                    continue;
                }
                let end = k.0 as u64 + k.1 as u64;
                if count > 1 && best_multi.map(|b| end < b.2).unwrap_or(true) {
                    best_multi = Some((ti, *k, end));
                }
                if best_any.map(|b| end < b.2).unwrap_or(true) {
                    best_any = Some((ti, *k, end));
                }
            }
        }
        let (ti, key, _) = match best_multi.or(best_any) {
            Some(x) => x,
            None => return 0,
        };
        let t = &mut self.tiers[ti];
        let mut freed = 0u64;
        if let Some(win) = t.wins.remove(&key) {
            if win.has_seg {
                let sp = seg_path(&t.dir, key);
                freed += fs::metadata(&sp).map(|m| m.len()).unwrap_or(0);
                let _ = fs::remove_file(sp);
            }
            for log in win.logs {
                freed += fs::metadata(&log.path).map(|m| m.len()).unwrap_or(0);
                let _ = fs::remove_file(&log.path);
            }
            self.stats.windows_expired += 1;
        }
        freed.max(1)
    }

    /// 某一层里到期该封存的一个窗口：窗口结束、且它最新的日志建立之后都过了等待期，并且没有正在封存。
    fn due_in(&self, ti: usize, now: u32) -> Option<(u32, u32)> {
        let t = &self.tiers[ti];
        if !t.spec.seal {
            return None;
        }
        let delay = self.seal_delay as u64;
        t.wins
            .iter()
            .find(|(k, w)| {
                !w.logs.is_empty()
                    && !w.logs.iter().any(|l| l.sealing)
                    && k.0 as u64 + k.1 as u64 + delay <= now as u64
                    && w.logs.iter().all(|l| l.created as u64 + delay <= now as u64)
            })
            .map(|(k, _)| *k)
    }

    /// 取一个到期的封存任务（没有就返回 `None`）。取出后这个窗口现有的日志被冻结：
    /// 不再往里追加，直到 [`SegStore::finish_seal`]。
    pub fn next_seal(&mut self, now: u32) -> io::Result<Option<SealJob>> {
        for ti in 0..self.tiers.len() {
            if let Some(key) = self.due_in(ti, now) {
                return self.start_seal(ti, key).map(Some);
            }
        }
        Ok(None)
    }

    fn start_seal(&mut self, ti: usize, key: (u32, u32)) -> io::Result<SealJob> {
        let t = &mut self.tiers[ti];
        let path = seg_path(&t.dir, key);
        let win = match t.wins.get_mut(&key) {
            Some(w) => w,
            None => return Err(io::Error::new(io::ErrorKind::NotFound, "no such window")),
        };
        // 先把句柄都准备好，全部成功了再冻结。
        let mut logs = Vec::with_capacity(win.logs.len());
        for log in &mut win.logs {
            log.write_out()?;
            logs.push((log.path.clone(), log.file.try_clone()?, log.index.clone()));
        }
        for log in &mut win.logs {
            log.sealing = true;
        }
        Ok(SealJob {
            tier: ti,
            key,
            path,
            has_old: win.has_seg,
            logs,
            #[cfg(test)]
            panic_in_write: false,
        })
    }

    /// 登记一个封存任务的结果。成功：这个窗口改用新段，被合并的日志记入待删清单
    /// （等下一次同步完成后删，这样新段还没落盘时崩溃也不丢数据——启动时段与日志会再合并一次，结果相同）。
    /// 失败：解冻，以后重试。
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
                win.logs.retain(|l| !done.logs.contains(&l.path));
                self.superseded.extend(done.logs);
                self.stats.seals += 1;
                self.stats.bytes_sealed += done.bytes;
                Ok(())
            }
            Err(e) => {
                for log in &mut win.logs {
                    if done.logs.contains(&log.path) {
                        log.sealing = false;
                    }
                }
                Err(e)
            }
        }
    }

    /// 同步版的维护：删过期的窗口，并当场封存到期的窗口（每层最多一个）。返回做了几件事。
    /// 测试和离线工具用；服务端用 [`SegStore::expire`] 加后台线程执行的 [`SegStore::next_seal`]。
    pub fn maintain(&mut self, now: u32) -> io::Result<usize> {
        let mut done = self.expire(now);
        for ti in 0..self.tiers.len() {
            if let Some(key) = self.due_in(ti, now) {
                let job = self.start_seal(ti, key)?;
                self.finish_seal(job.run())?;
                done += 1;
            }
        }
        Ok(done)
    }

    /// 取出「已被新段取代、可以在下一次同步完成后删掉」的日志清单。
    /// 调用方在发起同步**之前**取走，同步成功后交给 [`SegStore::remove_superseded`]。
    pub fn take_superseded(&mut self) -> Vec<PathBuf> {
        std::mem::take(&mut self.superseded)
    }

    /// 同步没成功：把清单放回去，下次再说。
    pub fn restore_superseded(&mut self, mut paths: Vec<PathBuf>) {
        self.superseded.append(&mut paths);
    }

    pub fn remove_superseded(paths: &[PathBuf]) {
        for p in paths {
            let _ = fs::remove_file(p);
        }
    }

    /// 现有窗口数（各层合计）与其中有日志的窗口数。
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
mod tests {
    use super::*;
    use crate::testutil::tmpdir;

    const T0: u32 = 1_700_000_100; // 100 的倍数
    const RS: usize = 16;

    fn specs() -> Vec<TierSpec> {
        vec![
            TierSpec { name: "raw".into(), window: 100, span: 1000, seal: true },
            TierSpec { name: "open".into(), window: 100, span: 200, seal: false },
        ]
    }

    /// 一行：时间 + 一个标记值。
    fn row(ts: u32, v: u64) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&ts.to_le_bytes());
        r.extend_from_slice(&[0u8; 4]);
        r.extend_from_slice(&v.to_le_bytes());
        r
    }

    fn rows(items: &[(u32, u64)]) -> Vec<u8> {
        items.iter().flat_map(|(t, v)| row(*t, *v)).collect()
    }

    fn decode(bytes: &[u8]) -> Vec<(u32, u64)> {
        bytes.chunks_exact(RS).map(|r| (u32_at(r, 0), u64_at(r, 8))).collect()
    }

    fn read(s: &SegStore, obj: u64, from: u32, to: u32) -> Vec<(u32, u64)> {
        decode(&s.read(0, obj, Some(RS), from, to).unwrap().1)
    }

    #[test]
    fn append_read_across_windows_and_objects() {
        let dir = tmpdir("seg-basic");
        let mut s = SegStore::open(&dir, specs(), 30, T0).unwrap();
        // 跨两个窗口的一批
        s.append(0, 7, RS, &rows(&[(T0 + 80, 1), (T0 + 90, 2), (T0 + 100, 3), (T0 + 110, 4)]), T0).unwrap();
        s.append(0, 9, RS, &rows(&[(T0 + 90, 100)]), T0).unwrap();
        s.append(0, 7, RS, &rows(&[(T0 + 120, 5)]), T0).unwrap();
        // 还在写缓冲里也读得到
        assert_eq!(read(&s, 7, 0, u32::MAX), vec![(T0 + 80, 1), (T0 + 90, 2), (T0 + 100, 3), (T0 + 110, 4), (T0 + 120, 5)]);
        assert_eq!(read(&s, 7, T0 + 90, T0 + 110), vec![(T0 + 90, 2), (T0 + 100, 3), (T0 + 110, 4)]);
        assert_eq!(read(&s, 9, 0, u32::MAX), vec![(T0 + 90, 100)]);
        assert!(read(&s, 8, 0, u32::MAX).is_empty());
        s.flush_writes().unwrap();
        assert_eq!(read(&s, 7, T0 + 100, T0 + 100), vec![(T0 + 100, 3)]);
        assert_eq!(decode(&s.last_row(0, 7, u32::MAX).unwrap().unwrap()), vec![(T0 + 120, 5)]);
        assert_eq!(decode(&s.last_row(0, 7, T0 + 95).unwrap().unwrap()), vec![(T0 + 90, 2)]);
        assert!(s.last_row(0, 8, u32::MAX).unwrap().is_none());
        assert_eq!(s.window_counts(), (2, 2));
    }

    #[test]
    fn later_write_wins_for_the_same_time() {
        let dir = tmpdir("seg-dedup");
        let mut s = SegStore::open(&dir, specs(), 30, T0).unwrap();
        s.append(0, 1, RS, &rows(&[(T0, 1), (T0 + 10, 2)]), T0).unwrap();
        s.append(0, 1, RS, &rows(&[(T0 + 10, 22)]), T0).unwrap();
        assert_eq!(read(&s, 1, 0, u32::MAX), vec![(T0, 1), (T0 + 10, 22)]);
    }

    #[test]
    fn reopen_rebuilds_index_and_drops_torn_tail() {
        let dir = tmpdir("seg-reopen");
        {
            let mut s = SegStore::open(&dir, specs(), 30, T0).unwrap();
            s.append(0, 1, RS, &rows(&[(T0, 1)]), T0).unwrap();
            s.append(0, 2, RS, &rows(&[(T0 + 10, 2)]), T0).unwrap();
            s.flush_writes().unwrap();
            // 这一块只在写缓冲里，随进程丢掉
            s.append(0, 1, RS, &rows(&[(T0 + 20, 3)]), T0).unwrap();
        }
        // 再在文件尾巴上加半个块
        let logp = std::fs::read_dir(dir.join("raw")).unwrap().next().unwrap().unwrap().path();
        let mut f = OpenOptions::new().append(true).open(&logp).unwrap();
        f.write_all(&BLK_MAGIC.to_le_bytes()).unwrap();
        f.write_all(&[1, 2, 3]).unwrap();
        drop(f);
        let good = 2 * (BLK_HDR + RS) as u64;
        assert_eq!(std::fs::metadata(&logp).unwrap().len(), good + 7);

        let mut s = SegStore::open(&dir, specs(), 30, T0).unwrap();
        assert_eq!(std::fs::metadata(&logp).unwrap().len(), good);
        assert_eq!(read(&s, 1, 0, u32::MAX), vec![(T0, 1)]);
        assert_eq!(read(&s, 2, 0, u32::MAX), vec![(T0 + 10, 2)]);
        // 接着往同一个日志追加
        s.append(0, 1, RS, &rows(&[(T0 + 20, 3)]), T0).unwrap();
        s.flush_writes().unwrap();
        drop(s);
        let s = SegStore::open(&dir, specs(), 30, T0).unwrap();
        assert_eq!(read(&s, 1, 0, u32::MAX), vec![(T0, 1), (T0 + 20, 3)]);
    }

    #[test]
    fn seal_then_late_data_then_reseal() {
        let dir = tmpdir("seg-seal");
        let mut s = SegStore::open(&dir, specs(), 30, T0).unwrap();
        for obj in [5u64, 3, 9] {
            s.append(0, obj, RS, &rows(&[(T0 + 10, obj), (T0 + 20, obj * 10)]), T0).unwrap();
            s.append(0, obj, RS, &rows(&[(T0 + 30, obj * 100)]), T0).unwrap();
        }
        // 窗口结束后还没过等待期：不封
        assert_eq!(s.maintain(T0 + 120).unwrap(), 0);
        assert_eq!(s.maintain(T0 + 130).unwrap(), 1);
        assert_eq!(s.stats().seals, 1);
        assert_eq!(s.window_counts(), (1, 0));
        let seg = dir.join("raw").join(format!("{}-100.seg", T0));
        assert!(seg.exists());
        assert_eq!(read(&s, 3, 0, u32::MAX), vec![(T0 + 10, 3), (T0 + 20, 30), (T0 + 30, 300)]);
        assert_eq!(read(&s, 9, T0 + 20, T0 + 20), vec![(T0 + 20, 90)]);
        assert!(read(&s, 4, 0, u32::MAX).is_empty());
        assert_eq!(decode(&s.last_row(0, 5, u32::MAX).unwrap().unwrap()), vec![(T0 + 30, 500)]);

        // 旧日志要等同步完成才删
        let old = s.take_superseded();
        assert_eq!(old.len(), 1);
        assert!(old[0].exists());
        SegStore::remove_superseded(&old);
        assert!(!old[0].exists());

        // 迟到的数据：落进新日志，读的时候与段合并；同一时间以后写的为准
        s.append(0, 3, RS, &rows(&[(T0 + 20, 31), (T0 + 40, 3000)]), T0 + 140).unwrap();
        s.append(0, 4, RS, &rows(&[(T0 + 50, 4)]), T0 + 140).unwrap();
        assert_eq!(read(&s, 3, 0, u32::MAX), vec![(T0 + 10, 3), (T0 + 20, 31), (T0 + 30, 300), (T0 + 40, 3000)]);
        // 新日志也要等够时间才并进段
        assert_eq!(s.maintain(T0 + 150).unwrap(), 0);
        assert_eq!(s.maintain(T0 + 170).unwrap(), 1);
        assert_eq!(read(&s, 3, 0, u32::MAX), vec![(T0 + 10, 3), (T0 + 20, 31), (T0 + 30, 300), (T0 + 40, 3000)]);
        assert_eq!(read(&s, 4, 0, u32::MAX), vec![(T0 + 50, 4)]);
        assert_eq!(read(&s, 5, 0, u32::MAX).len(), 3);
        SegStore::remove_superseded(&s.take_superseded());
        drop(s);

        // 重开：只有段
        let s = SegStore::open(&dir, specs(), 30, T0 + 200).unwrap();
        assert_eq!(s.window_counts(), (1, 0));
        assert_eq!(read(&s, 3, 0, u32::MAX).len(), 4);
        assert_eq!(read(&s, 9, 0, u32::MAX).len(), 3);
    }

    #[test]
    fn reads_and_late_writes_work_while_a_seal_is_in_flight() {
        let dir = tmpdir("seg-bg");
        let mut s = SegStore::open(&dir, specs(), 30, T0).unwrap();
        s.append(0, 1, RS, &rows(&[(T0 + 10, 1), (T0 + 20, 2)]), T0).unwrap();
        s.append(0, 2, RS, &rows(&[(T0 + 10, 7)]), T0).unwrap();
        assert!(s.next_seal(T0 + 120).unwrap().is_none());
        let job = s.next_seal(T0 + 130).unwrap().unwrap();
        // 任务已取出但还没执行：同一个窗口不会再取出第二个任务，读照常
        assert!(s.next_seal(T0 + 130).unwrap().is_none());
        assert_eq!(read(&s, 1, 0, u32::MAX), vec![(T0 + 10, 1), (T0 + 20, 2)]);
        // 期间来了迟到的数据：写进另一个日志
        s.append(0, 1, RS, &rows(&[(T0 + 20, 22), (T0 + 30, 3)]), T0 + 131).unwrap();
        assert_eq!(s.window_counts(), (1, 1));
        assert_eq!(read(&s, 1, 0, u32::MAX), vec![(T0 + 10, 1), (T0 + 20, 22), (T0 + 30, 3)]);
        // 在别的线程里执行
        let done = std::thread::spawn(move || job.run()).join().unwrap();
        assert!(done.result.is_ok());
        // 文件已经换成新段，但结果还没登记：读到的仍然一致
        assert_eq!(read(&s, 1, 0, u32::MAX), vec![(T0 + 10, 1), (T0 + 20, 22), (T0 + 30, 3)]);
        s.finish_seal(done).unwrap();
        assert_eq!(s.stats().seals, 1);
        assert_eq!(s.take_superseded().len(), 1);
        // 迟到的那个日志还在，以后再并进段
        assert_eq!(s.window_counts(), (1, 1));
        assert_eq!(read(&s, 1, 0, u32::MAX), vec![(T0 + 10, 1), (T0 + 20, 22), (T0 + 30, 3)]);
        assert_eq!(read(&s, 2, 0, u32::MAX), vec![(T0 + 10, 7)]);
        assert_eq!(s.maintain(T0 + 200).unwrap(), 1);
        assert_eq!(s.window_counts(), (1, 0));
        assert_eq!(read(&s, 1, 0, u32::MAX), vec![(T0 + 10, 1), (T0 + 20, 22), (T0 + 30, 3)]);
    }

    #[test]
    fn a_read_plan_survives_sealing_log_removal_and_expiry() {
        let dir = tmpdir("seg-plan");
        let mut s = SegStore::open(&dir, specs(), 30, T0).unwrap();
        s.append(0, 1, RS, &rows(&[(T0 + 10, 1), (T0 + 20, 2)]), T0).unwrap();
        s.flush_writes().unwrap();
        // 一块在文件里，一块还在写缓冲里
        s.append(0, 1, RS, &rows(&[(T0 + 30, 3)]), T0).unwrap();
        s.append(0, 2, RS, &rows(&[(T0 + 10, 7)]), T0).unwrap();
        let want = vec![(T0 + 10, 1), (T0 + 20, 2), (T0 + 30, 3)];
        let p1 = s.plan_read(0, 1, Some(RS), 0, u32::MAX).unwrap();
        let p2 = s.plan_read(0, 1, Some(RS), 0, u32::MAX).unwrap();
        let p3 = s.plan_read(0, 1, Some(RS), T0 + 20, T0 + 30).unwrap();
        let p4 = s.plan_read(0, 1, Some(RS), 0, u32::MAX).unwrap();
        // 定完计划之后才写进来的不在计划里
        s.append(0, 1, RS, &rows(&[(T0 + 40, 4)]), T0).unwrap();
        assert_eq!(decode(&p1.run().unwrap().1), want);
        // 封存、删掉被取代的日志之后，旧计划靠手里的句柄照样读得出定计划那一刻的数据
        assert_eq!(s.maintain(T0 + 200).unwrap(), 1);
        SegStore::remove_superseded(&s.take_superseded());
        assert_eq!(s.window_counts(), (1, 0));
        let got = std::thread::spawn(move || p2.run().unwrap().1).join().unwrap();
        assert_eq!(decode(&got), want);
        assert_eq!(decode(&p3.run().unwrap().1), vec![(T0 + 20, 2), (T0 + 30, 3)]);
        // 段 + 迟到数据的计划：执行前又封存了一次，新段里已经含迟到的那块，重复的不影响结果
        s.append(0, 1, RS, &rows(&[(T0 + 50, 5)]), T0 + 201).unwrap();
        let p6 = s.plan_read(0, 1, Some(RS), 0, u32::MAX).unwrap();
        assert_eq!(s.maintain(T0 + 300).unwrap(), 1);
        SegStore::remove_superseded(&s.take_superseded());
        assert_eq!(
            decode(&p6.run().unwrap().1),
            vec![(T0 + 10, 1), (T0 + 20, 2), (T0 + 30, 3), (T0 + 40, 4), (T0 + 50, 5)]
        );
        // 封存之后定的计划只有段这一项；窗口过期删掉后读到空，不报错
        let p5 = s.plan_read(0, 1, Some(RS), 0, u32::MAX).unwrap();
        assert_eq!(s.expire(T0 + 5000), 1);
        assert!(p5.run().unwrap().1.is_empty());
        // 更早的计划手里还有日志的句柄，读到的是定计划那一刻的数据
        assert_eq!(decode(&p4.run().unwrap().1), want);
    }

    #[test]
    fn crash_after_seal_before_sync_loses_nothing() {
        let dir = tmpdir("seg-crash");
        let mut s = SegStore::open(&dir, specs(), 30, T0).unwrap();
        s.append(0, 1, RS, &rows(&[(T0 + 10, 1), (T0 + 20, 2)]), T0).unwrap();
        s.append(0, 2, RS, &rows(&[(T0 + 10, 7)]), T0).unwrap();
        assert_eq!(s.maintain(T0 + 130).unwrap(), 1);
        // 段已经损坏但旧日志尚未删除：读路径靠日志兜底不丢数据；重封存遇到损坏旧段必须报 InvalidData 而绝不静默擦除历史（OT-S11）。
        drop(s);
        let seg = dir.join("raw").join(format!("{}-100.seg", T0));
        let f = OpenOptions::new().write(true).open(&seg).unwrap();
        f.write_all_at(&[0xff; 8], 4).unwrap();
        drop(f);
        let mut s = SegStore::open(&dir, specs(), 30, T0 + 200).unwrap();
        assert_eq!(read(&s, 1, 0, u32::MAX), vec![(T0 + 10, 1), (T0 + 20, 2)]);
        assert_eq!(read(&s, 2, 0, u32::MAX), vec![(T0 + 10, 7)]);
        let err = s.maintain(T0 + 300).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(s.take_superseded().is_empty(), "corrupt reseal must not mark log superseded");
        assert_eq!(read(&s, 1, 0, u32::MAX), vec![(T0 + 10, 1), (T0 + 20, 2)]);
        assert_eq!(read(&s, 2, 0, u32::MAX), vec![(T0 + 10, 7)]);
    }

    #[test]
    fn seal_job_catches_panic_cleans_tmp_and_unfreezes_logs() {
        let dir = tmpdir("seg-panic");
        let mut s = SegStore::open(&dir, specs(), 30, T0).unwrap();
        s.append(0, 1, RS, &rows(&[(T0 + 10, 11)]), T0).unwrap();
        let mut job = s.next_seal(T0 + 130).unwrap().unwrap();
        job.force_panic_for_test();
        let done = job.run();
        assert!(done.result.is_err());
        assert!(!dir.join("raw").join(format!("{}-100.seg.tmp", T0)).exists());
        assert!(s.finish_seal(done).is_err());
        // 日志已解冻：下一轮可以正常重试封存成功
        let job2 = s.next_seal(T0 + 140).unwrap().unwrap();
        let done2 = job2.run();
        assert!(done2.result.is_ok());
        s.finish_seal(done2).unwrap();
        assert_eq!(read(&s, 1, 0, u32::MAX), vec![(T0 + 10, 11)]);
    }

    #[test]
    fn wbuf_cap_drops_blocks_under_enospc_without_unbounded_growth() {
        let dir = tmpdir("seg-wbuf-cap");
        let mut s = SegStore::open(&dir, specs(), 30, T0).unwrap();
        s.set_wbuf_caps(256, 512);
        // Create initial log file, then point its fd at /dev/full so write_out fails with ENOSPC even as root!
        s.append(0, 1, RS, &rows(&[(T0 + 10, 1)]), T0).unwrap();
        s.redirect_logs_to_file_for_test(Path::new("/dev/full")).unwrap();

        let mut errs = 0;
        for i in 1..50u32 {
            if s.append(0, 1, RS, &rows(&[(T0 + 10 + i, i as u64)]), T0).is_err() {
                errs += 1;
            }
        }
        assert!(errs > 0, "expected wbuf cap to drop blocks once /dev/full blocks flushing");
        assert!(s.total_wbuf_bytes() <= 256, "wbuf exceeded cap: {}", s.total_wbuf_bytes());
        assert!(s.flush_writes().is_err(), "flush_writes must report ENOSPC so durable ACK does not advance");
    }

    #[test]
    fn expired_windows_are_deleted_and_unsealed_tier_stays_as_log() {
        let dir = tmpdir("seg-expire");
        let mut s = SegStore::open(&dir, specs(), 30, T0).unwrap();
        s.append(0, 1, RS, &rows(&[(T0 + 10, 1)]), T0).unwrap();
        s.append(1, 1, RS, &rows(&[(T0 + 10, 1)]), T0).unwrap();
        s.append(1, 1, RS, &rows(&[(T0 + 20, 2)]), T0).unwrap();
        s.maintain(T0 + 200).unwrap();
        // 不封存的层：还是日志，取最新一行
        assert_eq!(s.stats().seals, 1);
        assert_eq!(decode(&s.last_row(1, 1, u32::MAX).unwrap().unwrap()), vec![(T0 + 20, 2)]);
        // open 层保留 200 秒：窗口结束于 T0+100，T0+301 时过期
        s.maintain(T0 + 301).unwrap();
        assert!(s.last_row(1, 1, u32::MAX).unwrap().is_none());
        assert_eq!(read(&s, 1, 0, u32::MAX).len(), 1);
        // raw 层保留 1000 秒
        s.maintain(T0 + 1101).unwrap();
        assert!(read(&s, 1, 0, u32::MAX).is_empty());
        assert_eq!(s.window_counts(), (0, 0));
        assert_eq!(std::fs::read_dir(dir.join("raw")).unwrap().filter(|e| {
            !e.as_ref().unwrap().file_name().to_str().unwrap().ends_with(".log")
        }).count(), 0);
    }
}
