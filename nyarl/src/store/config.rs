use serde::{Deserialize, Serialize};
use rand::RngCore as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::OnceLock;
use hkdf::Hkdf;
use sha2::Sha256;
use sled::Db;

const CONFIG_KEY: &[u8] = b"config:main";

/// 全局 sled Db 句柄，由 main.rs 初始化
static GLOBAL_DB: OnceLock<Db> = OnceLock::new();

pub fn init_db(db: Db) {
    _ = GLOBAL_DB.set(db);
}

fn get_db() -> Option<&'static Db> {
    GLOBAL_DB.get()
}

const CONF_FILE: &str = "nyarl.conf";

/// 设置实例名（多实例测试用），影响配置文件路径
static INSTANCE_NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub fn set_instance_name(name: &str) {
    _ = INSTANCE_NAME.set(name.to_owned());
}

/// 运行时压缩配置（全局，供 network 层读取）
pub static COMPRESSION_ENABLED: AtomicBool = AtomicBool::new(true);
pub static COMPRESSION_LEVEL: AtomicU8 = AtomicU8::new(7);
pub static TOR_ENABLED: AtomicBool = AtomicBool::new(false);
pub static TOR_FAILED: AtomicBool = AtomicBool::new(false);
pub static USERNAME: std::sync::RwLock<String> = std::sync::RwLock::new(String::new());

/// 缓存用户名（供 network 层快速读取）
pub fn cached_username() -> String {
    USERNAME.read().map(|g| g.clone()).unwrap_or_default()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_download_dir")]
    pub download_dir: String,
    #[serde(default = "default_storage_dir")]
    pub storage_dir: String,
    #[serde(default)]
    pub last_invite_ip: String,
    #[serde(default = "default_true")]
    pub compression: bool,
    #[serde(default = "default_compression_level")]
    pub compression_level: u8,
    #[serde(default)]
    pub mode: String,        // "direct" / "relay" / "tor"
    #[serde(default)]
    pub tor_bridge: String,   // Tor bridge 地址
    #[serde(default)]
    pub username: String,     // 用户昵称
    #[serde(default = "default_lang")]
    pub lang: String,         // "zh" / "en"
    #[serde(default = "default_false")]
    pub device_lock: bool,
    #[serde(default = "default_false")]
    pub tpm_enabled: bool,
    #[serde(default = "default_false")]
    pub use_tor: bool,
}

const fn default_port() -> u16 { 9000 }
fn default_download_dir() -> String { "downloads".to_owned() }
fn default_storage_dir() -> String { "vault".to_owned() }
const fn default_true() -> bool { true }
const fn default_compression_level() -> u8 { 7 }
const fn default_false() -> bool { false }
fn default_lang() -> String { "zh".into() }

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            port: default_port(),
            download_dir: default_download_dir(),
            storage_dir: default_storage_dir(),
            last_invite_ip: String::new(),
            compression: true,
            compression_level: 7,
            mode: "direct".into(),
            tor_bridge: String::new(),
            username: String::new(),
            lang: default_lang(),
            device_lock: false,
            tpm_enabled: false,
            use_tor: false,
        }
    }
}

impl AppConfig {
    /// 使用口令 + hostname 派生配置文件加密密钥（绑定机器）
    fn derive_key() -> Option<[u8; 32]> {
        let master = crate::auth::passphrase::get_data_key().ok()?;
        let hkdf = Hkdf::<Sha256>::new(None, &master);
        let host = hostname::get()
            .ok()
            .and_then(|h| h.into_string().ok())
            .unwrap_or_else(|| "unknown".to_owned());
        let info = format!("nyarl-config-v4:{host}");
        let mut key = [0u8; 32];
        hkdf.expand(info.as_bytes(), &mut key).ok()?;
        Some(key)
    }

    pub fn load() -> Self {
        // 优先尝试纯 JSON 配置文件（无需解锁，支持 relay-server 等模式）
        if let Ok(cfg) = Self::load_plain_json() {
            Self::sync_globals(&cfg);
            return cfg;
        }

        if !crate::auth::passphrase::is_unlocked() {
            return Self::default();
        }
        // 从 sled 读取
        if let Some(db) = get_db() {
            if let Ok(Some(data)) = db.get(CONFIG_KEY) {
                if data.len() > 40 {
                    let Some(nonce_bytes) = data.get(16..40).and_then(|d| <[u8; 24]>::try_from(d).ok()) else { return Self::fallback(); };
                    let nonce = dryoc::dryocsecretbox::Nonce::from(nonce_bytes);
                    if let Some(raw_key) = Self::derive_key() {
                        let key = dryoc::dryocsecretbox::Key::from(raw_key);
                        if let Some(data_tail) = data.get(40..) {
                            if let Ok(dryocbox) = dryoc::dryocsecretbox::DryocSecretBox::from_bytes(data_tail) {
                                if let Ok(json) = dryocbox.decrypt_to_vec(&nonce, &key) {
                                    if let Ok(c) = serde_json::from_slice::<Self>(&json) {
                                        Self::sync_globals(&c);
                                        return c;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Self::fallback()
    }

    fn fallback() -> Self {
        // fallback: 尝试旧文件格式
        if let Ok(cfg) = Self::load_legacy_file() {
            Self::sync_globals(&cfg);
            return cfg;
        }
        Self::default()
    }

    fn load_legacy_file() -> Result<Self, ()> {
        let path = Self::path();
        let data = std::fs::read(&path).map_err(|_e| ())?;
        if data.len() <= 40 { return Err(()); }
        let nonce = dryoc::dryocsecretbox::Nonce::from(
            <[u8; 24]>::try_from(data.get(16..40).ok_or(())?).map_err(|_e| ())?
        );
        if let Some(raw_key) = Self::derive_key() {
            let key = dryoc::dryocsecretbox::Key::from(raw_key);
            if let Ok(dryocbox) = dryoc::dryocsecretbox::DryocSecretBox::from_bytes(data.get(40..).ok_or(())?) {
                if let Ok(json) = dryocbox.decrypt_to_vec(&nonce, &key) {
                    return serde_json::from_slice::<Self>(&json).map_err(|_e| ());
                }
            }
        }
        Err(())
    }

    /// 读取纯 JSON 配置文件（未加密），支持 relay-server 等头戴模式
    fn load_plain_json() -> Result<Self, ()> {
        let path = Self::path();
        let data = std::fs::read_to_string(&path).map_err(|_e| ())?;
        serde_json::from_str::<Self>(&data).map_err(|_e| ())
    }

    pub fn save(&self) {
        if !crate::auth::passphrase::is_unlocked() { return; }
        let Ok(json) = serde_json::to_vec_pretty(self) else { return; };

        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        let mut nonce_bytes = [0u8; 24];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce = dryoc::dryocsecretbox::Nonce::from(nonce_bytes);

        if let Some(raw_key) = Self::derive_key() {
            let key = dryoc::dryocsecretbox::Key::from(raw_key);
            let dryocbox = dryoc::dryocsecretbox::DryocSecretBox::encrypt_to_vecbox(&json, &nonce, &key);
            let encrypted = dryocbox.to_vec();

            let mut out = Vec::with_capacity(40_usize.saturating_add(encrypted.len()));
            out.extend_from_slice(&salt);
            out.extend_from_slice(&nonce_bytes);
            out.extend_from_slice(&encrypted);

            // 写入 sled
            if let Some(db) = get_db() {
                _ = db.insert(CONFIG_KEY, out.as_slice());
                _ = db.flush();
            }
        }
        Self::sync_globals(self);
    }

    fn sync_globals(cfg: &Self) {
        COMPRESSION_ENABLED.store(cfg.compression, Ordering::Relaxed);
        COMPRESSION_LEVEL.store(cfg.compression_level, Ordering::Relaxed);
        if let Ok(mut w) = USERNAME.write() { cfg.username.clone_into(&mut *w); }
        if cfg.lang == "en" {
            crate::ui::l10n::set_lang_en();
        } else {
            crate::ui::l10n::set_lang_zh();
        }
    }

    fn path() -> PathBuf {
        let base = std::env::current_exe()
            .unwrap_or_default()
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .to_path_buf();
        match INSTANCE_NAME.get() {
            Some(name) if !name.is_empty() => base.join(format!("nyarl-{name}.conf")),
            _ => base.join(CONF_FILE),
        }
    }

    pub fn set_last_invite_ip(&mut self, ip: &str) {
        ip.clone_into(&mut self.last_invite_ip);
        self.save();
    }
}

/// 获取本机 IPv4 地址（跳过回环，遍历网卡），永不返回 127.0.0.1
pub fn my_ipv4() -> Option<String> {
    // 方法1：UDP 连接技巧
    if let Ok(s) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if s.connect("1.1.1.1:80").is_ok() {
            if let Ok(std::net::SocketAddr::V4(v4)) = s.local_addr() {
                let ip = v4.ip().to_string();
                if !ip.starts_with("127.") { return Some(ip); }
            }
        }
    }
    // 方法2：遍历网卡
    for iface in get_if_addrs::get_if_addrs().ok()? {
        if !iface.is_loopback() {
            if let std::net::IpAddr::V4(ipv4) = iface.ip() {
                let ip = ipv4.to_string();
                if !ip.starts_with("127.") && !ip.starts_with("169.254.") && !ip.starts_with("0.") {
                    return Some(ip);
                }
            }
        }
    }
    None
}

/// 获取所有 IPv6 全球单播地址
pub fn my_ipv6_all() -> Vec<String> {
    let mut addrs = Vec::new();
    if let Ok(ifaces) = get_if_addrs::get_if_addrs() {
        for iface in ifaces {
            if let std::net::IpAddr::V6(ipv6) = iface.ip() {
                if iface.is_loopback() { continue; }
                let s = ipv6.to_string();
                let lower = s.to_lowercase();
                if lower.starts_with("fe80:") || lower.starts_with("fd") || lower == "::1" { continue; }
                addrs.push(s);
            }
        }
    }
    addrs
}

/// 获取本机 IPv6 全球单播地址
pub fn my_ipv6() -> Option<String> {
    my_ipv6_all().into_iter().next()
}

/// 获取本机 IPv4（兼容旧接口）
pub fn local_ip() -> Option<String> {
    my_ipv4()
}

/// 通过 STUN 协议获取公网 IPv4 + 端口
/// 返回 (`public_ip`, `public_port`, `local_port_used`)
pub fn stun_address() -> Option<(String, u16, u16)> {
    let stun_servers = [
        ("stun.miwifi.com:3478",   "小米"),
        ("stun.qq.com:3478",       "腾讯"),
        ("stun.cloudflare.com:3478","Cloudflare"),
        ("stun.l.google.com:19302","Google"),
    ];
    for (server, _name) in stun_servers {
        if let Some(addr) = try_stun(server) {
            return Some(addr);
        }
    }
    // 回退：HTTP 方式
    let http_sources = [
        ("ip.3322.net", "/"),
        ("cip.cc", "/"),
        ("v4.ident.me", "/"),
    ];
    for (host, path) in &http_sources {
        if let Some(ip) = try_fetch_public_ip(host, path) {
            return Some((ip, 0, 0));
        }
    }
    None
}

/// 保留兼容旧接口
pub fn public_ip() -> Option<String> {
    stun_address().map(|(ip, _, _)| ip)
}

/// STUN Binding Request，解析 XOR-MAPPED-ADDRESS 获取公网 IP + 端口
/// 注意：STUN 协议本身无认证，结果仅作参考，不应用于安全关键决策
fn try_stun(server: &str) -> Option<(String, u16, u16)> {
    use std::net::UdpSocket;
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    let local_port = socket.local_addr().ok()?.port();
    socket.set_read_timeout(Some(std::time::Duration::from_secs(3))).ok()?;

    let mut req = Vec::with_capacity(20);
    req.extend_from_slice(&0x0001u16.to_be_bytes());
    req.extend_from_slice(&0x0000u16.to_be_bytes());
    req.extend_from_slice(&0x2112_A442_u32.to_be_bytes());
    let mut tid = [0u8; 12];
    rand::rng().fill_bytes(&mut tid);
    req.extend_from_slice(&tid);

    socket.send_to(&req, server).ok()?;

    let mut buf = [0u8; 128];
    let (n, _) = socket.recv_from(&mut buf).ok()?;
    let resp = buf.get(..n)?;

    if resp.len() < 20 { return None; }
    let msg_type = u16::from_be_bytes([*resp.first()?, *resp.get(1)?]);
    if msg_type != 0x0101 { return None; }

    // 验证事务 ID 匹配（防止响应伪造）
    if resp.len() < 8 + 12 { return None; }
    let resp_tid = resp.get(8..20)?;
    if resp_tid != tid { return None; } // 事务 ID 不匹配，丢弃

    let mut pos: usize = 20;
    while pos.checked_add(4).is_some_and(|e| e <= resp.len()) {
        let a0 = *resp.get(pos)?;
        let a1 = *resp.get(pos.checked_add(1)?)?;
        let attr_type = u16::from_be_bytes([a0, a1]);
        let a2 = *resp.get(pos.checked_add(2)?)?;
        let a3 = *resp.get(pos.checked_add(3)?)?;
        let attr_len = usize::from(u16::from_be_bytes([a2, a3]));
        pos = pos.checked_add(4)?;
        if pos.checked_add(attr_len)? > resp.len() { break; }

        if attr_type == 0x0020 && attr_len >= 8 {
            let f0 = *resp.get(pos.checked_add(1)?)?;
            let f1 = *resp.get(pos.checked_add(2)?)?;
            let _family = u16::from_be_bytes([f0, f1]);
            let p0 = *resp.get(pos.checked_add(2)?)?;
            let p1 = *resp.get(pos.checked_add(3)?)?;
            let port_xor = u16::from_be_bytes([p0, p1]);
            let i0 = *resp.get(pos.checked_add(4)?)?;
            let i1 = *resp.get(pos.checked_add(5)?)?;
            let i2 = *resp.get(pos.checked_add(6)?)?;
            let i3 = *resp.get(pos.checked_add(7)?)?;
            let ip_xor = u32::from_be_bytes([i0, i1, i2, i3]);
            let port = port_xor ^ u16::try_from(0x2112_A442_u32 >> 16).unwrap();
            let ip_raw = ip_xor ^ 0x2112_A442;
            let ip = format!("{}.{}.{}.{}",
                u8::try_from((ip_raw >> 24) & 0xFF).unwrap(), u8::try_from((ip_raw >> 16) & 0xFF).unwrap(),
                u8::try_from((ip_raw >> 8) & 0xFF).unwrap(), u8::try_from(ip_raw & 0xFF).unwrap());
            return Some((ip, port, local_port));
        }
        pos = pos.saturating_add((attr_len.saturating_add(3)) & !3);
    }
    None
}

fn try_fetch_public_ip(host: &str, path: &str) -> Option<String> {
    use std::io::{Read as _, Write as _};
    let addr = format!("{host}:80");
    let mut stream = std::net::TcpStream::connect_timeout(
        &addr.parse().ok()?,
        std::time::Duration::from_secs(3),
    ).ok()?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(3))).ok()?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp).ok()?;
    // 解析 HTTP 响应：找到 \r\n\r\n 后的 body
    let body = resp.split("\r\n\r\n").nth(1)?;
    // body 可能包含 \n 或 \r\n 结尾，取第一个非空行
    let ip = body.lines()
        .map(str::trim)
        .find(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || c == '.'))?;
    if ip.len() < 7 || ip.len() > 45 { return None; }
    Some(ip.to_owned())
}

/// 读取房间是否启用 Tor
pub fn room_use_tor(db: &sled::Db, rid: &[u8; 32]) -> bool {
    let key = format!("room_tor:{}", hex::encode(rid));
    db.get(key.as_bytes())
        .ok()
        .flatten()
        .map(|v| v.first() == Some(&b'1'))
        .unwrap_or(false)
}

/// 设置房间是否启用 Tor
pub fn set_room_use_tor(db: &sled::Db, rid: &[u8; 32], val: bool) {
    let key = format!("room_tor:{}", hex::encode(rid));
    _ = db.insert(key.as_bytes(), if val { b"1" } else { b"0" });
    _ = db.flush();
}
