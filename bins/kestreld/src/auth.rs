//! 接入认证、每主机令牌热重载与吊销（SYS-35b / OT-S26）。
//!
//! - 恒定时间字节比较 [`ct_eq`]，避免令牌比对时序侧信道；
//! - 支持 `tokens_dir`（如 `/etc/kestrel/tokens.d/*.conf`）每主机独立令牌与权限标记；
//! - 支持遗留全局 `token` 兼容回退（每连接记录一次 WARN，便于平滑滚动升级）；
//! - 支持 `Server::timers` 周期检测与 `SIGHUP` 立即重载，令牌删除或轮换后立即断开原连接。

use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::config::Config;

/// 纯 Rust 恒定时间字节切片比较（不因长度或首字节不同而提前返回）。
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff: usize = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let x = *a.get(i).unwrap_or(&0) as usize;
        let y = *b.get(i).unwrap_or(&0) as usize;
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// 通过 `HELLO` 认证后的调用主体（所有对象前缀与归属鉴权只认此字段，绝不信任 `Frame::Hello.host`）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Principal {
    Host {
        host_id: String,
        allow_vm: bool,
        allow_petrel: bool,
    },
    LegacyGlobal,
    Insecure,
}

impl Principal {
    /// 用于会话去重键 `(principal_id, session_id)` 的稳定标识。
    pub fn id(&self) -> &str {
        match self {
            Principal::Host { host_id, .. } => host_id.as_str(),
            Principal::LegacyGlobal => "__legacy__",
            Principal::Insecure => "__insecure__",
        }
    }

    /// 传入存储层 `ObjMeta.owner` 的归属者标识（兼容/无鉴权模式为空串）。
    pub fn owner(&self) -> &str {
        match self {
            Principal::Host { host_id, .. } => host_id.as_str(),
            Principal::LegacyGlobal | Principal::Insecure => "",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedHostToken {
    pub host_id: String,
    pub token: String,
    pub allow_vm: bool,
    pub allow_petrel: bool,
}

#[derive(Clone, Debug)]
struct HostToken {
    host_id: String,
    token: String,
    allow_vm: bool,
    allow_petrel: bool,
    gen: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DirSnapshot {
    dir_mtime: Option<SystemTime>,
    files: Vec<(String, Option<SystemTime>, u64, u64)>,
}

fn parse_bool(key: &str, v: &str) -> Result<bool, String> {
    match v.to_ascii_lowercase().as_str() {
        "true" | "1" | "on" | "yes" => Ok(true),
        "false" | "0" | "off" | "no" => Ok(false),
        _ => Err(format!("{}: bad boolean '{}'", key, v)),
    }
}

fn valid_host_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.contains('/')
        && !s.contains('#')
        && !s.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn is_token_conf_name(name: &str) -> bool {
    !name.starts_with('.') && !name.ends_with(".tmp") && name.ends_with(".conf")
}

fn parse_token_file(path: &Path) -> Result<ParsedHostToken, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let mut host_id: Option<String> = None;
    let mut token: Option<String> = None;
    let mut allow_vm = false;
    let mut allow_petrel = false;
    for (n, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("{}:{}: expected key = value", path.display(), n + 1))?;
        let k = k.trim();
        let v = v.trim();
        match k {
            "host_id" => host_id = Some(v.to_string()),
            "token" => token = Some(v.to_string()),
            "allow_vm" => allow_vm = parse_bool(k, v).map_err(|e| format!("{}:{}: {}", path.display(), n + 1, e))?,
            "allow_petrel" => {
                allow_petrel = parse_bool(k, v).map_err(|e| format!("{}:{}: {}", path.display(), n + 1, e))?;
            }
            other => {
                log_warn!("{}:{}: ignoring unknown key '{}'", path.display(), n + 1, other);
            }
        }
    }
    let host_id = host_id.ok_or_else(|| format!("{}: missing host_id", path.display()))?;
    if !valid_host_id(&host_id) {
        return Err(format!("{}: invalid host_id '{}'", path.display(), host_id));
    }
    let token = token.ok_or_else(|| format!("{}: missing token", path.display()))?;
    if token.is_empty() {
        return Err(format!("{}: token must not be empty", path.display()));
    }
    Ok(ParsedHostToken { host_id, token, allow_vm, allow_petrel })
}

/// 读取 `tokens_dir/*.conf`（忽略隐藏文件、`.tmp` 及非 `.conf` 文件）。
pub fn load_tokens_dir(dir: &Path) -> io::Result<Vec<ParsedHostToken>> {
    let mut paths: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let fname = match entry.file_name().into_string() {
            Ok(n) => n,
            Err(_) => continue,
        };
        if !is_token_conf_name(&fname) {
            continue;
        }
        let p = entry.path();
        if p.is_file() {
            paths.push((fname, p));
        }
    }
    paths.sort_by(|a, b| a.0.cmp(&b.0));

    let mut by_host: HashMap<String, usize> = HashMap::new();
    let mut out: Vec<ParsedHostToken> = Vec::new();
    for (_, p) in paths {
        match parse_token_file(&p) {
            Ok(parsed) => {
                if let Some(&pos) = by_host.get(&parsed.host_id) {
                    log_warn!("tokens_dir: duplicate host_id '{}' in {}, overriding", parsed.host_id, p.display());
                    out[pos] = parsed;
                } else {
                    by_host.insert(parsed.host_id.clone(), out.len());
                    out.push(parsed);
                }
            }
            Err(e) => {
                log_warn!("tokens_dir: skipping invalid token file: {}", e);
            }
        }
    }
    Ok(out)
}

/// 返回目录中可解析出的有效主机令牌数量（目录不存在或不可读返回 0）。
pub fn count_valid_tokens_in_dir(dir: &Path) -> usize {
    load_tokens_dir(dir).map(|v| v.len()).unwrap_or(0)
}

fn snapshot_dir(dir: &Path) -> io::Result<DirSnapshot> {
    let dir_mtime = fs::metadata(dir)?.modified().ok();
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let fname = match entry.file_name().into_string() {
            Ok(n) => n,
            Err(_) => continue,
        };
        if !is_token_conf_name(&fname) {
            continue;
        }
        if let Ok(md) = fs::metadata(entry.path()) {
            if md.is_file() {
                files.push((fname, md.modified().ok(), md.len(), md.ino()));
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(DirSnapshot { dir_mtime, files })
}

pub struct AuthStore {
    legacy_token: String,
    allow_insecure_no_auth: bool,
    tokens_dir: Option<PathBuf>,
    snapshot: Option<DirSnapshot>,
    hosts: Vec<HostToken>,
    next_gen: u64,
}

impl AuthStore {
    pub fn from_config(cfg: &Config) -> AuthStore {
        let mut store = AuthStore {
            legacy_token: cfg.token.clone(),
            allow_insecure_no_auth: cfg.allow_insecure_no_auth,
            tokens_dir: cfg.tokens_dir.clone(),
            snapshot: None,
            hosts: Vec::new(),
            next_gen: 1,
        };
        if cfg.tokens_dir.is_some() {
            let _reloaded = store.reload_if_changed(true);
        }
        store
    }

    fn alloc_gen(&mut self) -> u64 {
        let g = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        g
    }

    pub fn has_any_tokens(&self) -> bool {
        !self.legacy_token.is_empty() || !self.hosts.is_empty()
    }

    #[cfg(test)]
    pub fn host_count(&self) -> usize {
        self.hosts.len()
    }

    /// 恒定时间扫描所有已加载的主机令牌与遗留全局令牌（绝不提前退出），返回 `(Principal, auth_gen)`。
    pub fn authenticate(&self, candidate: &str) -> Option<(Principal, u64)> {
        if !self.has_any_tokens() {
            if self.allow_insecure_no_auth {
                return Some((Principal::Insecure, 0));
            }
            return None;
        }

        let cand = candidate.as_bytes();
        let non_empty = !cand.is_empty();

        // 完整遍历所有已加载条目，避免通过扫描耗时泄露命中索引或条目位置。
        let mut matched_idx: Option<usize> = None;
        for (i, h) in self.hosts.iter().enumerate() {
            let eq = ct_eq(cand, h.token.as_bytes());
            if non_empty && eq && matched_idx.is_none() {
                matched_idx = Some(i);
            }
        }

        let legacy_eq = !self.legacy_token.is_empty() && ct_eq(cand, self.legacy_token.as_bytes());

        if let Some(i) = matched_idx {
            let h = &self.hosts[i];
            return Some((
                Principal::Host {
                    host_id: h.host_id.clone(),
                    allow_vm: h.allow_vm,
                    allow_petrel: h.allow_petrel,
                },
                h.gen,
            ));
        }
        if non_empty && legacy_eq {
            return Some((Principal::LegacyGlobal, 0));
        }
        None
    }

    /// 判断一条已认证连接对应的主体与令牌代号当前是否仍有效（用于吊销检查）。
    pub fn is_active(&self, principal: &Principal, auth_gen: u64) -> bool {
        match principal {
            Principal::Host { host_id, .. } => self
                .hosts
                .iter()
                .find(|h| h.host_id == *host_id)
                .map(|h| h.gen == auth_gen)
                .unwrap_or(false),
            Principal::LegacyGlobal => !self.legacy_token.is_empty(),
            Principal::Insecure => self.allow_insecure_no_auth,
        }
    }

    /// 检查 `tokens_dir` 是否有变化（或 `force == true` 时强制重载）。
    /// 返回 `true` 表示令牌集已重新加载，调用方应检查并立即断开被吊销的连接。
    pub fn reload_if_changed(&mut self, force: bool) -> bool {
        let dir = match self.tokens_dir.clone() {
            Some(d) => d,
            None => return false,
        };
        let snap = match snapshot_dir(&dir) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !self.hosts.is_empty() || self.snapshot.is_some() {
                    log_warn!("tokens_dir {} not found; clearing {} loaded host tokens", dir.display(), self.hosts.len());
                    self.hosts.clear();
                    self.snapshot = None;
                    return true;
                }
                return false;
            }
            Err(e) => {
                log_warn!("tokens_dir {} stat failed: {}", dir.display(), e);
                return false;
            }
        };
        if !force && self.snapshot.as_ref() == Some(&snap) {
            return false;
        }
        let parsed = match load_tokens_dir(&dir) {
            Ok(p) => p,
            Err(e) => {
                log_warn!("tokens_dir {} reload failed: {}", dir.display(), e);
                return false;
            }
        };
        let mut new_hosts = Vec::with_capacity(parsed.len());
        for p in parsed {
            let kept_gen = self.hosts.iter().find_map(|old| {
                if old.host_id == p.host_id
                    && ct_eq(old.token.as_bytes(), p.token.as_bytes())
                    && old.allow_vm == p.allow_vm
                    && old.allow_petrel == p.allow_petrel
                {
                    Some(old.gen)
                } else {
                    None
                }
            });
            let gen = match kept_gen {
                Some(g) => g,
                None => self.alloc_gen(),
            };
            new_hosts.push(HostToken {
                host_id: p.host_id,
                token: p.token,
                allow_vm: p.allow_vm,
                allow_petrel: p.allow_petrel,
                gen,
            });
        }
        log_info!("tokens_dir {} loaded: {} host tokens", dir.display(), new_hosts.len());
        self.hosts = new_hosts;
        self.snapshot = Some(snap);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kestreld-auth-{}-{}", std::process::id(), name));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ct_eq_checks_content_and_length() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(b"abcdef012345", b"abcdef012345"));
        assert!(!ct_eq(b"abcdef012345", b"abcdef012346"));
        assert!(!ct_eq(b"abcdef", b"abcdef0"));
        assert!(!ct_eq(b"abcdef0", b"abcdef"));
        assert!(!ct_eq(b"", b"a"));
    }

    #[test]
    fn loads_tokens_dir_ignores_hidden_and_tmp_and_reloads_revocation() {
        let dir = tmpdir("reload");
        fs::write(
            dir.join("host-a.conf"),
            "# comment\nhost_id = mid-a\ntoken = tok-a-1\nallow_vm = true\nallow_petrel = false\n",
        )
        .unwrap();
        fs::write(
            dir.join("host-b.conf"),
            "host_id = mid-b\ntoken = tok-b-1\nallow_vm = false\nallow_petrel = true\n",
        )
        .unwrap();
        // Hidden & temp files must be ignored
        fs::write(dir.join(".hidden.conf"), "host_id = hid\ntoken = tok-h\n").unwrap();
        fs::write(dir.join("host-c.conf.tmp"), "host_id = tmp\ntoken = tok-t\n").unwrap();
        fs::write(dir.join("notes.txt"), "host_id = txt\ntoken = tok-x\n").unwrap();

        let mut cfg = Config::default();
        cfg.tokens_dir = Some(dir.clone());
        cfg.token = "legacy-secret".into();
        let mut store = AuthStore::from_config(&cfg);
        assert_eq!(store.host_count(), 2);

        let (pa, gen_a) = store.authenticate("tok-a-1").unwrap();
        assert_eq!(
            pa,
            Principal::Host { host_id: "mid-a".into(), allow_vm: true, allow_petrel: false }
        );
        let (pb, gen_b) = store.authenticate("tok-b-1").unwrap();
        assert_eq!(
            pb,
            Principal::Host { host_id: "mid-b".into(), allow_vm: false, allow_petrel: true }
        );
        assert_eq!(store.authenticate("legacy-secret"), Some((Principal::LegacyGlobal, 0)));
        assert!(store.authenticate("tok-h").is_none());
        assert!(store.authenticate("tok-t").is_none());
        assert!(store.authenticate("wrong").is_none());
        assert!(store.authenticate("").is_none());

        assert!(store.is_active(&pa, gen_a));
        assert!(store.is_active(&pb, gen_b));

        // Rotate host-a's token and remove host-b
        fs::write(
            dir.join("host-a.conf"),
            "host_id = mid-a\ntoken = tok-a-2\nallow_vm = true\nallow_petrel = false\n",
        )
        .unwrap();
        fs::remove_file(dir.join("host-b.conf")).unwrap();
        assert!(store.reload_if_changed(true));

        // Old host-a session and removed host-b session must now be inactive!
        assert!(!store.is_active(&pa, gen_a));
        assert!(!store.is_active(&pb, gen_b));
        let (pa2, gen_a2) = store.authenticate("tok-a-2").unwrap();
        assert_ne!(gen_a2, gen_a);
        assert!(store.is_active(&pa2, gen_a2));
        assert!(store.authenticate("tok-a-1").is_none());
        assert!(store.authenticate("tok-b-1").is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_store_refuses_auth_unless_allow_insecure() {
        let cfg = Config::default();
        let store = AuthStore::from_config(&cfg);
        assert!(!store.has_any_tokens());
        assert!(store.authenticate("").is_none());
        assert!(store.authenticate("anything").is_none());

        let mut insecure = Config::default();
        insecure.allow_insecure_no_auth = true;
        let store2 = AuthStore::from_config(&insecure);
        assert_eq!(store2.authenticate(""), Some((Principal::Insecure, 0)));
    }
}
