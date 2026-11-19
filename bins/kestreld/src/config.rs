//! 配置：命令行 `--config 文件`、`--data 目录`、`--listen 地址`、`--http 地址`，
//! 以及任意个 `键=值`；配置文件里也是一行一个 `键 = 值`，`#` 开头是注释。
//! 命令行里的覆盖配置文件里的。

use std::fs;

use kestrel_proto::{DEFAULT_HTTP_PORT, DEFAULT_PORT};
use kestrel_store::{StoreCfg, TierCfg};

#[derive(Clone, Debug)]
pub struct Config {
    pub data: String,
    pub listen: String,
    pub http: String,
    /// 预共享口令；空 = 不校验（§3.5）。
    pub token: String,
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
  data(/var/lib/kestrel) listen(0.0.0.0:7410) http(0.0.0.0:7411) token() idle_timeout(300) max_conns(8192)
  query_threads(2)
  raw_span(7200) tiers(60:1440,300:2016,3600:2160,86400:730) seg_rows(32)
  flush_interval(120) partial_every(10) max_skew(120) min_ttl(30) startup_grace(120)
  retire_after(86400) purge_after(2592000) events_keep_days(90)
  burst(on) burst_k(8) burst_window(60) burst_rel_floor(0.02) burst_quiet(6) burst_pre(12) burst_max_len(360)
  burst_file_max(262144) burst_keep_days(365) burst_half_life_days(30)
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
        let s = &mut self.store;
        match key {
            "data" => self.data = v.to_string(),
            "listen" => self.listen = v.to_string(),
            "http" => self.http = v.to_string(),
            "token" => self.token = v.to_string(),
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
                "--data" | "--listen" | "--http" => {
                    let v = args.get(i + 1).ok_or_else(|| format!("{} needs a value", a))?;
                    cfg.set(&a[2..], v)?;
                    i += 1;
                }
                _ => match a.split_once('=') {
                    Some((k, v)) => cfg.set(k.trim_start_matches("--"), v)?,
                    None => return Err(format!("unexpected argument '{}'", a)),
                },
            }
            i += 1;
        }
        cfg.store.validate()?;
        Ok(Some(cfg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn defaults_and_overrides() {
        let c = Config::from_args(&args(&[])).unwrap().unwrap();
        assert_eq!(c.listen, "0.0.0.0:7410");
        let c = Config::from_args(&args(&["--data", "/tmp/k", "flush_interval=10", "--burst=off", "tiers=60:10,600:20"]))
            .unwrap()
            .unwrap();
        assert_eq!(c.data, "/tmp/k");
        assert_eq!(c.store.flush_interval, 10);
        assert!(!c.store.burst_enabled);
        assert_eq!(c.store.tiers, vec![TierCfg { step: 60, slots: 10 }, TierCfg { step: 600, slots: 20 }]);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(Config::from_args(&args(&["nope=1"])).is_err());
        assert!(Config::from_args(&args(&["flush_interval=x"])).is_err());
        assert!(Config::from_args(&args(&["tiers=60:10,90:20"])).is_err());
        assert!(Config::from_args(&args(&["--data"])).is_err());
        assert!(Config::from_args(&args(&["--help"])).unwrap().is_none());
    }
}
