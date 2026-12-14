//! 接入端口 `:7410` 非阻塞 TLS 支持（OT-S26）。
//!
//! - 用 `pem = "3.0"` + `rustls-pki-types` 解析服务端证书链与私钥，零额外 PEM 解析依赖；
//! - 用 `rustls::ServerConnection` 驱动非阻塞握手与密文读写，直接嵌入主线程 epoll 循环；
//! - `TlsMode::Optional` 下在首包可读事件用 `MSG_PEEK` 探查前 3 字节（`0x16 0x03 0x01..=0x03`），
//!   同端口平滑兼容明文与 TLS 接入以支持不停机滚动升级。

use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::Path;
use std::sync::Arc;

use rustls_pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};

/// 判断前 3 字节是否为 TLS Handshake Record (ClientHello) 头：`0x16, 0x03, 0x01..=0x03`。
pub fn is_tls_client_hello_prefix(hdr: &[u8; 3]) -> bool {
    hdr[0] == 0x16 && hdr[1] == 0x03 && (0x01..=0x03).contains(&hdr[2])
}

/// 从 PEM 字节构建 `rustls::ServerConfig`（ring crypto provider）。
pub fn build_server_config(cert_pem: &[u8], key_pem: &[u8]) -> Result<Arc<rustls::ServerConfig>, String> {
    let cert_blocks = pem::parse_many(cert_pem).map_err(|e| format!("parse tls_cert PEM: {}", e))?;
    let certs: Vec<CertificateDer<'static>> = cert_blocks
        .into_iter()
        .filter(|p| p.tag() == "CERTIFICATE")
        .map(|p| CertificateDer::from(p.into_contents()))
        .collect();
    if certs.is_empty() {
        return Err("tls_cert contains no CERTIFICATE blocks".to_string());
    }

    let key_blocks = pem::parse_many(key_pem).map_err(|e| format!("parse tls_key PEM: {}", e))?;
    let mut key: Option<PrivateKeyDer<'static>> = None;
    for p in key_blocks {
        match p.tag() {
            "PRIVATE KEY" => {
                key = Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(p.into_contents())));
                break;
            }
            "RSA PRIVATE KEY" => {
                key = Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(p.into_contents())));
                break;
            }
            "EC PRIVATE KEY" => {
                key = Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(p.into_contents())));
                break;
            }
            _ => {}
        }
    }
    let key = key.ok_or_else(|| {
        "tls_key contains no PRIVATE KEY / RSA PRIVATE KEY / EC PRIVATE KEY block".to_string()
    })?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls protocol versions: {}", e))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("tls server config: {}", e))?;
    Ok(Arc::new(cfg))
}

/// 从文件路径加载服务端 TLS 配置。
pub fn load_server_config(cert_path: &Path, key_path: &Path) -> Result<Arc<rustls::ServerConfig>, String> {
    let cert_pem = fs::read(cert_path).map_err(|e| format!("read tls_cert {}: {}", cert_path.display(), e))?;
    let key_pem = fs::read(key_path).map_err(|e| format!("read tls_key {}: {}", key_path.display(), e))?;
    build_server_config(&cert_pem, &key_pem)
}

pub enum ReadOutcome {
    Ok { eof: bool },
    CloseNow,
}

/// 连接底层流：明文、待探查（`TlsMode::Optional`）、或非阻塞 TLS。
pub enum ConnStream {
    Plain(TcpStream),
    PendingDetect {
        tcp: TcpStream,
        buf: [u8; 3],
        len: u8,
    },
    Tls {
        tcp: TcpStream,
        tls: Box<rustls::ServerConnection>,
        close_sent: bool,
    },
    Closed,
}

impl ConnStream {
    pub fn plain(tcp: TcpStream) -> ConnStream {
        ConnStream::Plain(tcp)
    }

    pub fn pending_detect(tcp: TcpStream) -> ConnStream {
        ConnStream::PendingDetect { tcp, buf: [0u8; 3], len: 0 }
    }

    pub fn tls(tcp: TcpStream, cfg: &Arc<rustls::ServerConfig>) -> Result<ConnStream, String> {
        let conn = rustls::ServerConnection::new(Arc::clone(cfg))
            .map_err(|e| format!("tls ServerConnection: {}", e))?;
        Ok(ConnStream::Tls { tcp, tls: Box::new(conn), close_sent: false })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        match self {
            ConnStream::Plain(tcp) => tcp.as_raw_fd(),
            ConnStream::PendingDetect { tcp, .. } => tcp.as_raw_fd(),
            ConnStream::Tls { tcp, .. } => tcp.as_raw_fd(),
            ConnStream::Closed => -1,
        }
    }

    pub fn wants_write(&self) -> bool {
        match self {
            ConnStream::Tls { tls, .. } => tls.wants_write(),
            _ => false,
        }
    }

    /// 非阻塞读取并解码到 `rbuf`（对 `PendingDetect` 先做 `MSG_PEEK` 自动协议探查）。
    pub fn read_into(
        &mut self,
        rbuf: &mut Vec<u8>,
        pre_hello: bool,
        max_hello_frame: usize,
        tls_cfg: Option<&Arc<rustls::ServerConfig>>,
        peer: &str,
    ) -> ReadOutcome {
        let detect_decision: Option<bool> = if let ConnStream::PendingDetect { tcp, buf, len } = self {
            let mut decision: Option<bool> = None;
            if *len == 0 {
                let mut hdr = [0u8; 3];
                loop {
                    match tcp.peek(&mut hdr) {
                        Ok(0) => return ReadOutcome::CloseNow,
                        Ok(3) => {
                            decision = Some(is_tls_client_hello_prefix(&hdr));
                            break;
                        }
                        Ok(n) => {
                            if hdr[0] != 0x16 || (n >= 2 && hdr[1] != 0x03) {
                                decision = Some(false);
                                break;
                            }
                            match tcp.read(&mut buf[..n]) {
                                Ok(0) => return ReadOutcome::CloseNow,
                                Ok(r) => {
                                    *len = r as u8;
                                    while (*len as usize) < 3 {
                                        let cur = *len as usize;
                                        match tcp.read(&mut buf[cur..3]) {
                                            Ok(0) => return ReadOutcome::CloseNow,
                                            Ok(m) => {
                                                *len += m as u8;
                                                if (*len >= 1 && buf[0] != 0x16) || (*len >= 2 && buf[1] != 0x03) {
                                                    decision = Some(false);
                                                    break;
                                                }
                                            }
                                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                                return ReadOutcome::Ok { eof: false };
                                            }
                                            Err(_) => return ReadOutcome::CloseNow,
                                        }
                                    }
                                    if decision.is_none() && *len == 3 {
                                        decision = Some(is_tls_client_hello_prefix(buf));
                                    }
                                    break;
                                }
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                    return ReadOutcome::Ok { eof: false };
                                }
                                Err(_) => return ReadOutcome::CloseNow,
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => return ReadOutcome::Ok { eof: false },
                        Err(_) => return ReadOutcome::CloseNow,
                    }
                }
            } else {
                while (*len as usize) < 3 {
                    let cur = *len as usize;
                    match tcp.read(&mut buf[cur..3]) {
                        Ok(0) => return ReadOutcome::CloseNow,
                        Ok(m) => {
                            *len += m as u8;
                            if (*len >= 1 && buf[0] != 0x16) || (*len >= 2 && buf[1] != 0x03) {
                                decision = Some(false);
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => return ReadOutcome::Ok { eof: false },
                        Err(_) => return ReadOutcome::CloseNow,
                    }
                }
                if decision.is_none() && *len == 3 {
                    decision = Some(is_tls_client_hello_prefix(buf));
                }
            }
            decision
        } else {
            None
        };

        if let Some(use_tls) = detect_decision {
            let prev = std::mem::replace(self, ConnStream::Closed);
            let (tcp, buf, len) = match prev {
                ConnStream::PendingDetect { tcp, buf, len } => (tcp, buf, len as usize),
                _ => unreachable!(),
            };
            if use_tls {
                let Some(cfg) = tls_cfg else {
                    log_warn!("ingest {}: TLS detected but server has no TLS config", peer);
                    return ReadOutcome::CloseNow;
                };
                let mut tls = match rustls::ServerConnection::new(Arc::clone(cfg)) {
                    Ok(c) => Box::new(c),
                    Err(e) => {
                        log_warn!("ingest {}: tls init failed: {}", peer, e);
                        return ReadOutcome::CloseNow;
                    }
                };
                if len > 0 {
                    let mut slice = &buf[..len];
                    if let Err(e) = tls.read_tls(&mut slice) {
                        log_warn!("ingest {}: tls seed read failed: {}", peer, e);
                        return ReadOutcome::CloseNow;
                    }
                }
                *self = ConnStream::Tls { tcp, tls, close_sent: false };
            } else {
                if len > 0 {
                    rbuf.extend_from_slice(&buf[..len]);
                }
                *self = ConnStream::Plain(tcp);
            }
        } else if matches!(self, ConnStream::PendingDetect { .. }) {
            return ReadOutcome::Ok { eof: false };
        }

        match self {
            ConnStream::Closed => ReadOutcome::CloseNow,
            ConnStream::PendingDetect { .. } => ReadOutcome::Ok { eof: false },
            ConnStream::Plain(tcp) => {
                let mut buf = [0u8; 65536];
                let mut eof = false;
                for _ in 0..16 {
                    let max_chunk = if pre_hello {
                        (max_hello_frame + 5).saturating_sub(rbuf.len()).max(1).min(buf.len())
                    } else {
                        buf.len()
                    };
                    match tcp.read(&mut buf[..max_chunk]) {
                        Ok(0) => {
                            eof = true;
                            break;
                        }
                        Ok(n) => {
                            rbuf.extend_from_slice(&buf[..n]);
                            if pre_hello && rbuf.len() > max_hello_frame + 4 {
                                break;
                            }
                            if n < max_chunk {
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => return ReadOutcome::CloseNow,
                    }
                }
                ReadOutcome::Ok { eof }
            }
            ConnStream::Tls { tcp, tls, .. } => {
                let mut buf = [0u8; 65536];
                let mut eof = false;
                for _ in 0..16 {
                    let mut tcp_eof = false;
                    let mut got_tls_bytes = false;
                    if tls.wants_read() {
                        match tls.read_tls(tcp) {
                            Ok(0) => {
                                tcp_eof = true;
                            }
                            Ok(_) => {
                                got_tls_bytes = true;
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => return ReadOutcome::CloseNow,
                        }
                    }
                    let io_state = match tls.process_new_packets() {
                        Ok(st) => st,
                        Err(e) => {
                            log_rl!(crate::log::Level::Warn, "ingest {} TLS error: {}", peer, e);
                            let _ = tls.write_tls(tcp);
                            return ReadOutcome::CloseNow;
                        }
                    };
                    if io_state.plaintext_bytes_to_read() > 0 {
                        loop {
                            let max_chunk = if pre_hello {
                                (max_hello_frame + 5).saturating_sub(rbuf.len()).max(1).min(buf.len())
                            } else {
                                buf.len()
                            };
                            match tls.reader().read(&mut buf[..max_chunk]) {
                                Ok(0) => {
                                    eof = true;
                                    break;
                                }
                                Ok(n) => {
                                    rbuf.extend_from_slice(&buf[..n]);
                                    if pre_hello && rbuf.len() > max_hello_frame + 4 {
                                        break;
                                    }
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                Err(_) => return ReadOutcome::CloseNow,
                            }
                        }
                    }
                    if io_state.peer_has_closed() || tcp_eof {
                        eof = true;
                        break;
                    }
                    if pre_hello && rbuf.len() > max_hello_frame + 4 {
                        break;
                    }
                    if !got_tls_bytes {
                        break;
                    }
                }
                ReadOutcome::Ok { eof }
            }
        }
    }

    /// 非阻塞写出 `wbuf[wpos..]` 与 TLS 待发密文/握手数据。返回 `Err(())` 表示应立即关闭连接。
    pub fn flush_out(&mut self, wbuf: &[u8], wpos: &mut usize, close_after_write: bool) -> Result<(), ()> {
        match self {
            ConnStream::Closed => Err(()),
            ConnStream::PendingDetect { .. } => Ok(()),
            ConnStream::Plain(tcp) => {
                while *wpos < wbuf.len() {
                    match tcp.write(&wbuf[*wpos..]) {
                        Ok(0) => return Err(()),
                        Ok(n) => *wpos += n,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => return Err(()),
                    }
                }
                Ok(())
            }
            ConnStream::Tls { tcp, tls, close_sent } => {
                let mut blocked = flush_tls_wire(tcp, tls)?;
                while !blocked && *wpos < wbuf.len() {
                    let end = (*wpos + 16384).min(wbuf.len());
                    match tls.writer().write(&wbuf[*wpos..end]) {
                        Ok(0) => break,
                        Ok(n) => *wpos += n,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => return Err(()),
                    }
                    blocked = flush_tls_wire(tcp, tls)?;
                }
                if *wpos >= wbuf.len() && close_after_write && !*close_sent {
                    tls.send_close_notify();
                    *close_sent = true;
                    let _ = flush_tls_wire(tcp, tls)?;
                }
                Ok(())
            }
        }
    }
}

fn flush_tls_wire(tcp: &mut TcpStream, tls: &mut rustls::ServerConnection) -> Result<bool, ()> {
    while tls.wants_write() {
        match tls.write_tls(tcp) {
            Ok(0) => return Err(()),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(()),
        }
    }
    Ok(false)
}

#[cfg(test)]
pub(crate) mod test_certs {
    /// Self-signed ECDSA P-256 test certificate (SAN IP:127.0.0.1, DNS:localhost).
    pub const TEST_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBmzCCAUKgAwIBAgIUMmXbJaAyqzNrNNWMXEZezpDbAL8wCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMa2VzdHJlbC10ZXN0MCAXDTI2MTIxNDAzNTMwN1oYDzIxMjYx
MTIwMDM1MzA3WjAXMRUwEwYDVQQDDAxrZXN0cmVsLXRlc3QwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAAS5CqXX2rj5/ljPe6zJxhH6iauM7x2/manZ7mEiBhZKN52b
eOC6PMYS2AXU5gDmGLH+Bs8HJDrWc5dRDXnVb4xno2owaDAaBgNVHREEEzARhwR/
AAABgglsb2NhbGhvc3QwCQYDVR0TBAIwADALBgNVHQ8EBAMCB4AwEwYDVR0lBAww
CgYIKwYBBQUHAwEwHQYDVR0OBBYEFJGPQihAq1+JbtS0x6k4jOwVeyvMMAoGCCqG
SM49BAMCA0cAMEQCIC0q/QYPkcXM5WZEp5MAeTe25HRsvRimOXNBEhBVhMJ5AiB7
qRFGR5h5kDdZZrqppUK7NcetBfgapL45Uf9kK0n6mg==
-----END CERTIFICATE-----
";

    pub const TEST_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgI9mft3B/sTwNnh1N
cjWwNgDDPQpDFXOy8E5662q1vzShRANCAAS5CqXX2rj5/ljPe6zJxhH6iauM7x2/
manZ7mEiBhZKN52beOC6PMYS2AXU5gDmGLH+Bs8HJDrWc5dRDXnVb4xn
-----END PRIVATE KEY-----
";

    pub const TEST_CERT_SHA256: &str =
        "sha256:48e52248a07a6cad0cb0504aba4d733805c54e6831de906d01ed7d26de4054f3";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_prefix_detection() {
        assert!(is_tls_client_hello_prefix(&[0x16, 0x03, 0x01]));
        assert!(is_tls_client_hello_prefix(&[0x16, 0x03, 0x02]));
        assert!(is_tls_client_hello_prefix(&[0x16, 0x03, 0x03]));
        assert!(!is_tls_client_hello_prefix(&[0x16, 0x03, 0x00]));
        assert!(!is_tls_client_hello_prefix(&[0x16, 0x03, 0x04]));
        assert!(!is_tls_client_hello_prefix(&[0x28, 0x00, 0x00])); // kestrel Frame::Hello length header
    }

    #[test]
    fn builds_server_config_from_test_pem_and_rejects_bad_pem() {
        let cfg = build_server_config(test_certs::TEST_CERT_PEM.as_bytes(), test_certs::TEST_KEY_PEM.as_bytes());
        assert!(cfg.is_ok(), "expected valid test cert/key, got {:?}", cfg.err());

        assert!(build_server_config(b"not pem", test_certs::TEST_KEY_PEM.as_bytes()).is_err());
        assert!(build_server_config(test_certs::TEST_CERT_PEM.as_bytes(), b"not pem").is_err());
    }
}
