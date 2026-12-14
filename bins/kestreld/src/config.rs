//! 配置：命令行 `--config 文件`、`--data 目录`、`--listen 地址`、`--http 地址`，
//! 以及任意个 `键=值`；配置文件里也是一行一个 `键 = 值`，`#` 开头是注释。
//! 命令行里的覆盖配置文件里的。

use std::fs;
use std::path::PathBuf;

use kestrel_proto::{DEFAULT_HTTP_PORT, DEFAULT_PORT};
use kestrel_store::{ClassCfg, StoreCfg, TierCfg};

/// 接入端口 `:7410` 的 TLS 模式（OT-S26）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsMode {
    Off,
    Optional,
    Required,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub data: String,
    pub listen: String,
    pub http: String,
    /// 遗留全局预共享口令（§3.5；空且无有效 tokens_dir 时默认拒绝启动，SYS-35b）。
    pub token: String,
    /// 显式允许无认证启动（仅限本地测试，默认 false，SYS-35b）。
    pub allow_insecure_no_auth: bool,
    /// 每主机令牌目录（如 `/etc/kestrel/tokens.d`，OT-S26）。
    pub tokens_dir: Option<PathBuf>,
    /// 接入端口 TLS 模式：无证书时默认 Off，同时配置了 tls_cert 与 tls_key 且未显式指定时默认 Required。
    pub tls_mode: TlsMode,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub(crate) tls_mode_explicit: bool,
    /// 接入连接多久没有任何收发就断开（秒），0 = 不断。
    pub idle_timeout: u32,
    pub max_conns: usize,
    /// 读文件的查询（series / bursts / events）由几个线程执行。
    pub query_threads: usize,
    pub store: StoreCfg,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            data: "/var/lib/kestrel".to_string(),
            listen: format!("0.0.0.0:{}", DEFAULT_PORT),
            http: format!("0.0.0.0:{}", DEFAULT_HTTP_PORT),
            token: String::new(),
            allow_insecure_no_auth: false,
            tokens_dir: None,
            tls_mode: TlsMode::Off,
            tls_cert: None,
            tls_key: None,
            tls_mode_explicit: false,
            idle_timeout: 300,
            max_conns: 8192,
            query_threads: 2,
            store: StoreCfg::default(),
        }
    }
}

pub const USAGE: &str = "\
用法：kestreld [--config 文件] [--data 目录] [--listen 地址:端口] [--http 地址:端口] [键=值 ...]

键（括号里是默认值）：
  data(/var/lib/kestrel) listen(0.0.0.0:7410) http(0.0.0.0:7411)
  token() tokens_dir() allow_insecure_no_auth(false)
  tls_mode(off|optional|required) tls_cert() tls_key()
  idle_timeout(300) max_conns(8192) query_threads(2)
  raw_span(7200) tiers(60:1440,300:2016,3600:2160,86400:730) seg_rows(32)
  flush_interval(120) partial_every(10) max_skew(120) min_ttl(30) startup_grace(120)
  retire_after(86400) purge_after(2592000) events_keep_days(90) events_max_day_bytes(67108864)
  max_objects(50000) max_disk_bytes(8589934592) min_free_bytes(1073741824)
  burst(on) burst_k(8) burst_window(60) burst_rel_floor(0.02) burst_quiet(6) burst_pre(12) burst_max_len(360)
  burst_file_max(262144) burst_keep_days(365) burst_half_life_days(30)
    burst_file_max=0 不设上限；burst_keep_days=0 永久保留（有片段的对象退役后也不删）

按类别（对象键里 / 之前的部分）覆盖保留设置，没写的项沿用全局的：
  class.<类别>.raw_span  class.<类别>.tiers  class.<类别>.burst_file_max  class.<类别>.burst_keep_days
  例：class.vmcpu.raw_span=21600  class.vmcpu.burst_keep_days=0
";

fn num<T: std::str::FromStr>(key: &str, v: &str) -> Result<T, String> {
    v.parse::<T>().map_err(|_| format!("{}: bad value '{}'", key, v))
}

fn parse_tiers(v: &str) -> Result<Vec<TierCfg>, String> {
    let mut out = Vec::new();
    for part in v.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let mut it = part.split(':');
        let step = it.next().unwrap_or("");
        let slots = it.next().unwrap_or("");
        if it.next().is_some() {
            return Err(format!("tiers: bad entry '{}'", part));
        }
        out.push(TierCfg { step: num("tiers", step)?, slots: num("tiers", slots)? });
    }
    Ok(out)
}

impl Config {
    pub fn set(&mut self, key: &str, v: &str) -> Result<(), String> {
        if let Some(rest) = key.strip_prefix("class.") {
            return self.set_class(rest, key, v);
        }
        let s = &mut self.store;
        match key {
            "data" => self.data = v.to_string(),
            "listen" => self.listen = v.to_string(),
            "http" => self.http = v.to_string(),
            "token" => self.token = v.to_string(),
            "allow_insecure_no_auth" => {
                self.allow_insecure_no_auth = match v.to_ascii_lowercase().as_str() {
                    "on" | "1" | "true" | "yes" => true,
                    "off" | "0" | "false" | "no" => false,
                    _ => return Err(format!("allow_insecure_no_auth: bad value '{}'", v)),
                };
            }
            "tokens_dir" => {
                self.tokens_dir = if v.is_empty() { None } else { Some(PathBuf::from(v)) };
            }
            "tls_mode" => {
                self.tls_mode = match v.to_ascii_lowercase().as_str() {
                    "off" => TlsMode::Off,
                    "optional" => TlsMode::Optional,
                    "required" => TlsMode::Required,
                    _ => return Err(format!("tls_mode: expected off|optional|required, got '{}'", v)),
                };
                self.tls_mode_explicit = true;
            }
            "tls_cert" => {
                self.tls_cert = if v.is_empty() { None } else { Some(PathBuf::from(v)) };
                if !self.tls_mode_explicit {
                    self.tls_mode = if self.tls_cert.is_some() && self.tls_key.is_some() {
                        TlsMode::Required
                    } else {
                        TlsMode::Off
                    };
                }
            }
            "tls_key" => {
                self.tls_key = if v.is_empty() { None } else { Some(PathBuf::from(v)) };
                if !self.tls_mode_explicit {
                    self.tls_mode = if self.tls_cert.is_some() && self.tls_key.is_some() {
                        TlsMode::Required
                    } else {
                        TlsMode::Off
                    };
                }
            }
            "idle_timeout" => self.idle_timeout = num(key, v)?,
            "max_conns" => self.max_conns = num(key, v)?,
            "query_threads" => {
                self.query_threads = num(key, v)?;
                if self.query_threads == 0 || self.query_threads > 64 {
                    return Err("query_threads must be 1..64".to_string());
                }
            }
            "raw_span" => s.raw_span = num(key, v)?,
            "seg_rows" => s.seg_rows = num(key, v)?,
            "tiers" => s.tiers = parse_tiers(v)?,
            "flush_interval" => s.flush_interval = num(key, v)?,
            "partial_every" => s.partial_every = num(key, v)?,
            "max_skew" => s.max_skew = num(key, v)?,
            "min_ttl" => s.min_ttl = num(key, v)?,
            "startup_grace" => s.startup_grace = num(key, v)?,
            "retire_after" => s.retire_after = num(key, v)?,
            "purge_after" => s.purge_after = num(key, v)?,
            "events_keep_days" => s.events_keep_days = num(key, v)?,
            "events_max_day_bytes" => s.events_max_day_bytes = num(key, v)?,
            "max_objects" => s.max_objects = num(key, v)?,
            "max_disk_bytes" => s.max_disk_bytes = num(key, v)?,
            "min_free_bytes" => s.min_free_bytes = num(key, v)?,
            "burst" => {
                s.burst_enabled = match v {
                    "on" | "1" | "true" | "yes" => true,
                    "off" | "0" | "false" | "no" => false,
                    _ => return Err(format!("burst: bad value '{}'", v)),
                }
            }
            "burst_k" => s.detect.k = num(key, v)?,
            "burst_window" => s.detect.window = num(key, v)?,
            "burst_rel_floor" => s.detect.rel_floor = num(key, v)?,
            "burst_quiet" => s.detect.quiet = num(key, v)?,
            "burst_pre" => s.detect.pre = num(key, v)?,
            "burst_max_len" => s.detect.max_len = num(key, v)?,
            "burst_file_max" => s.burst_file_max = num(key, v)?,
            "burst_keep_days" => s.burst_keep = num::<u32>(key, v)?.saturating_mul(86400),
            "burst_half_life_days" => s.burst_half_life = num::<u32>(key, v)?.saturating_mul(86400),
            _ => return Err(format!("unknown key '{}'", key)),
        }
        Ok(())
    }

    /// `class.<类别>.<项>`：按类别覆盖保留设置（§5.6）。类别名里可以有点，所以从右边拆。
    fn set_class(&mut self, rest: &str, key: &str, v: &str) -> Result<(), String> {
        let (class, item) = rest.rsplit_once('.').ok_or_else(|| format!("unknown key '{}'", key))?;
        let pos = match self.store.classes.iter().position(|c| c.class == class) {
            Some(p) => p,
            None => {
                self.store.classes.push(ClassCfg { class: class.to_string(), ..ClassCfg::default() });
                self.store.classes.len() - 1
            }
        };
        let c = &mut self.store.classes[pos];
        match item {
            "raw_span" => c.raw_span = Some(num(key, v)?),
            "tiers" => c.tiers = Some(parse_tiers(v)?),
            "burst_file_max" => c.burst_file_max = Some(num(key, v)?),
            "burst_keep_days" => c.burst_keep = Some(num::<u32>(key, v)?.saturating_mul(86400)),
            _ => return Err(format!("unknown key '{}' (class.<name>.raw_span|tiers|burst_file_max|burst_keep_days)", key)),
        }
        Ok(())
    }

    fn load_file(&mut self, path: &str) -> Result<(), String> {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {}", path, e))?;
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (k, v) = match line.split_once('=') {
                Some(kv) => kv,
                None => return Err(format!("{}:{}: expected key = value", path, n + 1)),
            };
            self.set(k.trim(), v.trim()).map_err(|e| format!("{}:{}: {}", path, n + 1, e))?;
        }
        Ok(())
    }

    /// 解析命令行（不含程序名）。返回 `Ok(None)` 表示只是要看用法。
    pub fn from_args(args: &[String]) -> Result<Option<Config>, String> {
        let mut cfg = Config::default();
        // 先找 --config，让命令行上的其余项覆盖文件里的。
        let mut i = 0;
        while i < args.len() {
            if args[i] == "--config" {
                let path = args.get(i + 1).ok_or("--config needs a file")?;
                cfg.load_file(path)?;
            }
            i += 1;
        }
        let mut i = 0;
        while i < args.len() {
            let a = args[i].as_str();
            match a {
                "-h" | "--help" => return Ok(None),
                "--config" => i += 1,
                "--data" | "--listen" | "--http" | "--tokens-dir" | "--tls-mode" | "--tls-cert" | "--tls-key" => {
                    let v = args.get(i + 1).ok_or_else(|| format!("{} needs a value", a))?;
                    let key = a[2..].replace('-', "_");
                    cfg.set(&key, v)?;
                    i += 1;
                }
                _ => match a.split_once('=') {
                    Some((k, v)) => cfg.set(k.trim_start_matches("--"), v)?,
                    None => return Err(format!("unexpected argument '{}'", a)),
                },
            }
            i += 1;
        }
        cfg.validate()?;
        Ok(Some(cfg))
    }

    /// 启动前完整配置校验（SYS-35b：默认禁止空令牌启动；OT-S26：校验证书/密钥配对）。
    pub fn validate(&self) -> Result<(), String> {
        self.store.validate()?;
        if self.tls_cert.is_some() != self.tls_key.is_some() {
            return Err("tls_cert and tls_key must both be configured".to_string());
        }
        if self.tls_mode != TlsMode::Off && (self.tls_cert.is_none() || self.tls_key.is_none()) {
            return Err(format!("tls_mode={:?} requires both tls_cert and tls_key", self.tls_mode));
        }
        let dir_tokens = self
            .tokens_dir
            .as_deref()
            .map(crate::auth::count_valid_tokens_in_dir)
            .unwrap_or(0);
        if self.token.is_empty() && dir_tokens == 0 && !self.allow_insecure_no_auth {
            return Err(
                "refusing to start without authentication: configure 'token', populate 'tokens_dir' with at least one valid host token, or explicitly set 'allow_insecure_no_auth=true' (SYS-35b)"
                    .to_string(),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn rejects_empty_token_by_default_sys35b() {
        let err = Config::from_args(&args(&[])).unwrap_err();
        assert!(err.contains("SYS-35b"), "unexpected err: {}", err);

        // Empty tokens_dir with no legacy token must also be rejected
        let dir = std::env::temp_dir().join(format!("kestreld-cfg-empty-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(Config::from_args(&args(&[&format!("tokens_dir={}", dir.display())])).is_err());

        // Explicit allow_insecure_no_auth=true permits startup
        let c = Config::from_args(&args(&["allow_insecure_no_auth=true"])).unwrap().unwrap();
        assert!(c.allow_insecure_no_auth);

        // Adding a valid host token to tokens_dir permits startup without legacy token
        fs::write(dir.join("n1.conf"), "host_id = mid-1\ntoken = deadbeef\nallow_vm = true\n").unwrap();
        let c = Config::from_args(&args(&[&format!("tokens_dir={}", dir.display())])).unwrap().unwrap();
        assert!(!c.allow_insecure_no_auth);
        assert!(c.token.is_empty());
        assert_eq!(c.tokens_dir, Some(dir.clone()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tls_mode_defaults_and_validation() {
        // No cert/key => Off
        let c = Config::from_args(&args(&["token=s"])).unwrap().unwrap();
        assert_eq!(c.tls_mode, TlsMode::Off);

        // Both cert and key without explicit tls_mode => Required
        let c = Config::from_args(&args(&["token=s", "tls_cert=/a.crt", "tls_key=/a.key"]))
            .unwrap()
            .unwrap();
        assert_eq!(c.tls_mode, TlsMode::Required);

        // Explicit optional / off overrides auto Required
        let c = Config::from_args(&args(&["token=s", "tls_cert=/a.crt", "tls_key=/a.key", "tls_mode=optional"]))
            .unwrap()
            .unwrap();
        assert_eq!(c.tls_mode, TlsMode::Optional);

        let c = Config::from_args(&args(&["token=s", "tls_mode=off", "tls_cert=/a.crt", "tls_key=/a.key"]))
            .unwrap()
            .unwrap();
        assert_eq!(c.tls_mode, TlsMode::Off);

        // Reject missing key or cert, and reject required/optional without cert+key
        assert!(Config::from_args(&args(&["token=s", "tls_cert=/a.crt"])).is_err());
        assert!(Config::from_args(&args(&["token=s", "tls_mode=required"])).is_err());
        assert!(Config::from_args(&args(&["token=s", "tls_mode=optional"])).is_err());
        assert!(Config::from_args(&args(&["token=s", "tls_mode=bogus"])).is_err());
    }

    #[test]
    fn defaults_and_overrides() {
        let c = Config::from_args(&args(&["token=test-secret"])).unwrap().unwrap();
        assert_eq!(c.listen, "0.0.0.0:7410");
        let c = Config::from_args(&args(&[
            "token=test-secret",
            "--data",
            "/tmp/k",
            "flush_interval=10",
            "--burst=off",
            "tiers=60:10,600:20",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(c.data, "/tmp/k");
        assert_eq!(c.store.flush_interval, 10);
        assert!(!c.store.burst_enabled);
        assert_eq!(c.store.tiers, vec![TierCfg { step: 60, slots: 10 }, TierCfg { step: 600, slots: 20 }]);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(Config::from_args(&args(&["token=s", "nope=1"])).is_err());
        assert!(Config::from_args(&args(&["token=s", "flush_interval=x"])).is_err());
        assert!(Config::from_args(&args(&["token=s", "tiers=60:10,90:20"])).is_err());
        assert!(Config::from_args(&args(&["token=s", "--data"])).is_err());
        assert!(Config::from_args(&args(&["--help"])).unwrap().is_none());
    }

    #[test]
    fn class_overrides() {
        let c = Config::from_args(&args(&[
            "token=s",
            "class.vm.cpu.raw_span=21600",
            "class.vm.cpu.burst_keep_days=0",
            "class.disk.tiers=60:10",
            "class.disk.burst_file_max=0",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(c.store.classes.len(), 2);
        assert_eq!(
            c.store.classes[0],
            ClassCfg { class: "vm.cpu".into(), raw_span: Some(21600), burst_keep: Some(0), ..ClassCfg::default() }
        );
        assert_eq!(c.store.classes[1].tiers, Some(vec![TierCfg { step: 60, slots: 10 }]));
        assert_eq!(c.store.classes[1].burst_file_max, Some(0));
        // 不认识的项、不合法的类别名、比恢复窗口还短的原始层保留期
        assert!(Config::from_args(&args(&["token=s", "class.vm.nope=1"])).is_err());
        assert!(Config::from_args(&args(&["token=s", "class.raw_span=7200"])).is_err());
        assert!(Config::from_args(&args(&["token=s", "class.a/b.raw_span=7200"])).is_err());
        assert!(Config::from_args(&args(&["token=s", "class.vm.raw_span=100"])).is_err());
    }
}
