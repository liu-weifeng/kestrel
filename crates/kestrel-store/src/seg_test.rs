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
    assert_eq!(
        read(&s, 7, 0, u32::MAX),
        vec![(T0 + 80, 1), (T0 + 90, 2), (T0 + 100, 3), (T0 + 110, 4), (T0 + 120, 5)]
    );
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
    assert_eq!(
        std::fs::read_dir(dir.join("raw"))
            .unwrap()
            .filter(|e| !e.as_ref().unwrap().file_name().to_str().unwrap().ends_with(".log"))
            .count(),
        0
    );
}

#[test]
fn corrupt_old_seg_is_quarantined_and_does_not_block_other_windows() {
    // RV-34: A corrupt old `.seg` with a late `.log` must be quarantined to `.seg.corrupt`
    // and marked skipped so `next_seal` / `maintain` immediately proceeds to seal healthy windows!
    let dir = tmpdir("seg-quarantine-rv34");
    let mut s = SegStore::open(&dir, specs(), 30, T0).unwrap();
    s.append(0, 1, RS, &rows(&[(T0 + 10, 10)]), T0).unwrap();
    s.append(0, 2, RS, &rows(&[(T0 + 20, 20)]), T0).unwrap();
    assert_eq!(s.maintain(T0 + 130).unwrap(), 1);
    SegStore::remove_superseded(&s.take_superseded());

    // Corrupt obj 1's run inside window 1's `.seg` (keeping trailer & obj 2 intact)
    let seg1 = dir.join("raw").join(format!("{}-100.seg", T0));
    let f = OpenOptions::new().write(true).open(&seg1).unwrap();
    f.write_all_at(&[0xaa; 4], 8).unwrap();
    drop(f);

    // Late write arrives for window 1, and healthy data arrives for window 2 (`T0 + 100`)
    s.append(0, 1, RS, &rows(&[(T0 + 30, 30)]), T0 + 140).unwrap();
    s.append(0, 2, RS, &rows(&[(T0 + 110, 200)]), T0 + 140).unwrap();

    // First seal attempt hits window 1, reports InvalidData, and quarantines `{T0}-100.seg` -> `.seg.corrupt`
    let job1 = s.next_seal(T0 + 250).unwrap().unwrap();
    assert!(s.finish_seal(job1.run()).is_err());
    assert!(!seg1.exists());
    let corrupt1 = dir.join("raw").join(format!("{}-100.seg.corrupt", T0));
    assert!(corrupt1.exists(), "corrupt old segment must be renamed to .seg.corrupt");

    // Next seal attempt MUST NOT get stuck on window 1 — it seals window 2 cleanly!
    let job2 = s.next_seal(T0 + 250).unwrap().expect("healthy window 2 must be selected next");
    s.finish_seal(job2.run()).unwrap();
    SegStore::remove_superseded(&s.take_superseded());
    let seg2 = dir.join("raw").join(format!("{}-100.seg", T0 + 100));
    assert!(seg2.exists(), "healthy window 2 must be sealed");
    assert!(s.next_seal(T0 + 250).unwrap().is_none(), "no infinite reseal loop on quarantined window");

    // Surviving runs in `.seg.corrupt` (obj 2) + late `.log` (obj 1 @ T0+30) + sealed window 2 remain readable,
    // including across SegStore reopen!
    drop(s);
    let mut s = SegStore::open(&dir, specs(), 30, T0 + 260).unwrap();
    assert!(s.next_seal(T0 + 300).unwrap().is_none(), "reopened store must keep window 1 quarantined");
    assert_eq!(read(&s, 2, 0, u32::MAX), vec![(T0 + 20, 20), (T0 + 110, 200)]);
    assert_eq!(read(&s, 1, 0, u32::MAX), vec![(T0 + 30, 30)]);
}

#[test]
fn eviction_never_touches_active_window_and_evicts_raw_before_agg() {
    // OT-S01: Quota eviction must NEVER evict any tier's active/newest window,
    // and must evict closed `raw` windows before `open` and before aggregated (`a300`, `a3600`) windows!
    let dir = tmpdir("seg-evict-priority");
    let base = 1_700_006_400; // divisible by 3600, 300, 100
    let multi_specs = vec![
        TierSpec { name: "raw".into(), window: 100, span: 10_000, seal: true },
        TierSpec { name: "a300".into(), window: 300, span: 100_000, seal: true },
        TierSpec { name: "a3600".into(), window: 3600, span: 1_000_000, seal: true },
        TierSpec { name: "open".into(), window: 100, span: 10_000, seal: false },
    ];
    let mut s = SegStore::open(&dir, multi_specs, 30, base).unwrap();

    // Single active window in each tier: eviction must refuse to delete any of them!
    s.append(0, 1, RS, &rows(&[(base + 10, 1)]), base).unwrap();
    s.append(1, 1, RS, &rows(&[(base, 10)]), base).unwrap();
    s.append(2, 1, RS, &rows(&[(base, 100)]), base).unwrap();
    s.append(3, 1, RS, &rows(&[(base + 10, 1000)]), base).unwrap();
    s.flush_writes().unwrap();
    assert_eq!(s.evict_oldest_window(base + 50), 0, "must never evict active/sole window of any tier");

    // Advance into a second window on every tier and flush/seal the historical windows
    let now = base + 4000;
    s.append(0, 1, RS, &rows(&[(now + 10, 2)]), now).unwrap();
    s.append(1, 1, RS, &rows(&[(base + 3900, 20)]), now).unwrap();
    s.append(2, 1, RS, &rows(&[(base + 3600, 200)]), now).unwrap();
    s.append(3, 1, RS, &rows(&[(now + 10, 2000)]), now).unwrap();
    s.flush_writes().unwrap();
    while let Some(job) = s.next_seal(now).unwrap() {
        s.finish_seal(job.run()).unwrap();
    }
    SegStore::remove_superseded(&s.take_superseded());

    // 1st eviction: closed `raw` window (`base`) goes first; agg tiers stay intact!
    assert!(s.evict_oldest_window(now + 15) > 0);
    assert_eq!(decode(&s.read(0, 1, Some(RS), 0, u32::MAX).unwrap().1), vec![(now + 10, 2)]);
    assert_eq!(decode(&s.read(1, 1, Some(RS), 0, u32::MAX).unwrap().1).len(), 2);
    assert_eq!(decode(&s.read(2, 1, Some(RS), 0, u32::MAX).unwrap().1).len(), 2);
    assert_eq!(decode(&s.read(3, 1, Some(RS), 0, u32::MAX).unwrap().1).len(), 2);

    // 2nd eviction: closed `open` window goes next; agg tiers still intact!
    assert!(s.evict_oldest_window(now + 15) > 0);
    assert_eq!(decode(&s.read(1, 1, Some(RS), 0, u32::MAX).unwrap().1).len(), 2);
    assert_eq!(decode(&s.read(2, 1, Some(RS), 0, u32::MAX).unwrap().1).len(), 2);

    // 3rd eviction: finer agg `a300` goes before coarser `a3600`!
    assert!(s.evict_oldest_window(now + 15) > 0);
    assert_eq!(decode(&s.read(1, 1, Some(RS), 0, u32::MAX).unwrap().1), vec![(base + 3900, 20)]);
    assert_eq!(decode(&s.read(2, 1, Some(RS), 0, u32::MAX).unwrap().1).len(), 2);

    // 4th eviction: closed `a3600` window; 5th eviction: 0 (all active windows protected!)
    assert!(s.evict_oldest_window(now + 15) > 0);
    assert_eq!(decode(&s.read(2, 1, Some(RS), 0, u32::MAX).unwrap().1), vec![(base + 3600, 200)]);
    assert_eq!(s.evict_oldest_window(now + 15), 0, "active windows in all tiers must remain untouched");
}

#[test]
fn reopen_skips_corrupt_mid_log_block_and_recovers_trailing_blocks() {
    // OT-S12: A corrupt block in the middle of an active `.log` must NOT truncate all subsequent valid blocks;
    // `ActiveLog::load` scans forward on 8-byte alignment, recovers subsequent valid blocks, and only trims a torn tail.
    let dir = tmpdir("seg-mid-corrupt-ots12");
    {
        let mut s = SegStore::open(&dir, specs(), 30, T0).unwrap();
        s.append(0, 1, RS, &rows(&[(T0 + 10, 10)]), T0).unwrap();
        s.flush_writes().unwrap();
        s.append(0, 2, RS, &rows(&[(T0 + 20, 20)]), T0).unwrap();
        s.flush_writes().unwrap();
        s.append(0, 1, RS, &rows(&[(T0 + 30, 30)]), T0).unwrap();
        s.flush_writes().unwrap();
        s.append(0, 3, RS, &rows(&[(T0 + 40, 40)]), T0).unwrap();
        s.flush_writes().unwrap();
    }

    let logp = std::fs::read_dir(dir.join("raw")).unwrap().next().unwrap().unwrap().path();
    let blk_len = (BLK_HDR + RS) as u64;
    assert_eq!(std::fs::metadata(&logp).unwrap().len(), 4 * blk_len);

    // Corrupt block #2 (at offset `blk_len`) AND append a 5-byte torn tail after block #4
    let mut f = OpenOptions::new().read(true).write(true).open(&logp).unwrap();
    f.write_all_at(&[0xde, 0xad, 0xbe, 0xef, 0x00, 0xff, 0x11, 0x22], blk_len + 4).unwrap();
    f.seek(SeekFrom::End(0)).unwrap();
    f.write_all(&[0x4b, 0x42, 0x4c, 0x4b, 0x99]).unwrap();
    drop(f);

    let mut s = SegStore::open(&dir, specs(), 30, T0 + 50).unwrap();
    assert_eq!(
        std::fs::metadata(&logp).unwrap().len(),
        4 * blk_len,
        "only the 5-byte torn tail after block #4 should be truncated"
    );
    assert_eq!(read(&s, 1, 0, u32::MAX), vec![(T0 + 10, 10), (T0 + 30, 30)]);
    assert!(read(&s, 2, 0, u32::MAX).is_empty(), "corrupt middle block #2 is skipped");
    assert_eq!(read(&s, 3, 0, u32::MAX), vec![(T0 + 40, 40)], "trailing valid block #4 must survive");

    // Sealing the recovered window also succeeds and preserves blocks #1, #3, #4
    s.append(0, 1, RS, &rows(&[(T0 + 50, 50)]), T0 + 50).unwrap();
    assert_eq!(s.maintain(T0 + 200).unwrap(), 1);
    assert_eq!(read(&s, 1, 0, u32::MAX), vec![(T0 + 10, 10), (T0 + 30, 30), (T0 + 50, 50)]);
    assert_eq!(read(&s, 3, 0, u32::MAX), vec![(T0 + 40, 40)]);
}

#[test]
fn failing_head_window_backs_off_so_newer_windows_and_tiers_seal() {
    // OT-S16: Repeatedly failing to seal window 1 must apply per-window exponential backoff
    // so `next_seal` skips it during backoff and seals healthy newer windows and other tiers!
    let dir = tmpdir("seg-backoff-ots16");
    let two_tiers = vec![
        TierSpec { name: "raw".into(), window: 100, span: 5000, seal: true },
        TierSpec { name: "a300".into(), window: 300, span: 50_000, seal: true },
    ];
    let mut s = SegStore::open(&dir, two_tiers, 30, T0).unwrap();
    let b300 = T0 - T0 % 300;
    s.append(0, 1, RS, &rows(&[(T0 + 10, 1)]), T0).unwrap();
    s.append(0, 1, RS, &rows(&[(T0 + 110, 2)]), T0).unwrap();
    s.append(1, 1, RS, &rows(&[(b300 + 10, 3)]), T0).unwrap();
    s.flush_writes().unwrap();

    // At T0 + 400 all three windows are due. Simulate head-of-line window (raw T0) failing twice!
    let t_fail1 = T0 + 400;
    let mut job1 = s.next_seal(t_fail1).unwrap().unwrap();
    assert_eq!(job1.key, (T0, 100));
    job1.force_panic_for_test();
    assert!(s.finish_seal(job1.run()).is_err());

    // 5 seconds later (t_fail1 + 5, within 1st 10s backoff): `next_seal` MUST skip raw(T0)
    // and seal healthy raw(T0+100) and a300(b300)!
    let job_w2 = s.next_seal(t_fail1 + 5).unwrap().expect("healthy window 2 must not be head-of-line blocked");
    assert_eq!((job_w2.tier, job_w2.key), (0, (T0 + 100, 100)));
    s.finish_seal(job_w2.run()).unwrap();

    let job_t2 = s.next_seal(t_fail1 + 5).unwrap().expect("healthy tier 2 must not be head-of-line blocked");
    assert_eq!((job_t2.tier, job_t2.key), (1, (b300, 300)));
    s.finish_seal(job_t2.run()).unwrap();
    assert!(s.next_seal(t_fail1 + 5).unwrap().is_none(), "backed-off window 1 must stay skipped until retry_after");

    // At t_fail1 + 10, 1st backoff expires -> fail a 2nd time -> exponential backoff increases to 60s!
    let mut job_retry1 = s.next_seal(t_fail1 + 10).unwrap().expect("window 1 eligible after 1st backoff");
    assert_eq!(job_retry1.key, (T0, 100));
    job_retry1.force_panic_for_test();
    assert!(s.finish_seal(job_retry1.run()).is_err());
    assert!(s.next_seal(t_fail1 + 50).unwrap().is_none(), "2nd failure must apply 60s exponential backoff");

    // At t_fail1 + 70, 2nd backoff expires and window 1 finally seals cleanly
    let job_ok = s.next_seal(t_fail1 + 70).unwrap().expect("window 1 eligible after 60s backoff");
    s.finish_seal(job_ok.run()).unwrap();
    assert_eq!(s.stats().seals, 3);
}
