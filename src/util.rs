use rand::seq::SliceRandom;
use rand::Rng;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

/// 全局令牌桶：同时限制字节速率与每分钟请求数，避免拥塞网络
pub struct RateLimiter {
    inner: Mutex<Bucket>,
    bytes_per_sec: AtomicU64,
    max_rpm: AtomicU32,
}

struct Bucket {
    tokens: f64,
    last: Instant,
    window_start: Instant,
    req_count: u32,
}

impl RateLimiter {
    pub fn new(bytes_per_sec: u64, max_rpm: u32) -> Self {
        let now = Instant::now();
        let bps = bytes_per_sec.max(1);
        Self {
            inner: Mutex::new(Bucket {
                tokens: bps as f64,
                last: now,
                window_start: now,
                req_count: 0,
            }),
            bytes_per_sec: AtomicU64::new(bps),
            max_rpm: AtomicU32::new(max_rpm.max(1)),
        }
    }

    /// 热重载时更新限速参数，下一次 take 立即生效
    pub fn update(&self, bytes_per_sec: u64, max_rpm: u32) {
        self.bytes_per_sec
            .store(bytes_per_sec.max(1), Ordering::Relaxed);
        self.max_rpm.store(max_rpm.max(1), Ordering::Relaxed);
    }

    /// 在发送一个请求前调用：消耗字节令牌并占用一次请求配额，必要时等待
    pub async fn take(&self, bytes: u64) {
        let need = bytes.max(1) as f64;
        loop {
            let bps = self.bytes_per_sec.load(Ordering::Relaxed) as f64;
            let max_rpm = self.max_rpm.load(Ordering::Relaxed);
            let wait = {
                let mut b = self.inner.lock().await;
                let now = Instant::now();
                let elapsed = now.duration_since(b.last).as_secs_f64();
                let cap = bps.max(need);
                b.tokens = (b.tokens + elapsed * bps).min(cap);
                b.last = now;

                let win = now.duration_since(b.window_start).as_secs_f64();
                if win >= 60.0 {
                    b.window_start = now;
                    b.req_count = 0;
                }
                if b.tokens >= need && b.req_count < max_rpm {
                    b.tokens -= need;
                    b.req_count += 1;
                    return;
                }
                if b.req_count >= max_rpm {
                    (60.0 - win).max(0.05)
                } else {
                    ((need - b.tokens) / bps).max(0.02)
                }
            };
            tokio::time::sleep(Duration::from_secs_f64(wait.min(5.0))).await;
        }
    }
}

#[derive(Default)]
pub struct Stats {
    pub http_identifiers: AtomicU64,
    pub app_ua: AtomicU64,
    pub dns: AtomicU64,
    pub tls_sni: AtomicU64,
    pub stock: AtomicU64,
    pub smart_home: AtomicU64,
    pub bytes: AtomicU64,
    pub errors: AtomicU64,
}

impl Stats {
    pub fn record(&self, module: &str, bytes: usize) {
        self.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        let counter = match module {
            "http_identifiers" => &self.http_identifiers,
            "app_ua" => &self.app_ua,
            "dns" => &self.dns,
            "tls_sni" => &self.tls_sni,
            "stock" => &self.stock,
            "smart_home" => &self.smart_home,
            _ => &self.http_identifiers,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn print(&self) {
        let bytes = self.bytes.load(Ordering::Relaxed);
        println!("---- 统计 ----");
        println!(
            "http_identifiers={} app_ua={} dns={} tls_sni={} stock={} smart_home={}",
            self.http_identifiers.load(Ordering::Relaxed),
            self.app_ua.load(Ordering::Relaxed),
            self.dns.load(Ordering::Relaxed),
            self.tls_sni.load(Ordering::Relaxed),
            self.stock.load(Ordering::Relaxed),
            self.smart_home.load(Ordering::Relaxed),
        );
        println!(
            "发送字节={} 错误={}",
            bytes,
            self.errors.load(Ordering::Relaxed)
        );
    }
}

pub fn jittered(secs: u64, percent: u32) -> Duration {
    if percent == 0 {
        return Duration::from_secs(secs.max(1));
    }
    let mut rng = rand::thread_rng();
    let base = secs.max(1) as f64;
    let p = percent.min(90) as f64 / 100.0;
    let factor = 1.0 + rng.gen_range(-p..=p);
    Duration::from_secs_f64((base * factor).max(1.0))
}

pub fn pick<T>(v: &[T]) -> Option<&T> {
    v.choose(&mut rand::thread_rng())
}

pub fn gen_digits(n: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..n)
        .map(|_| char::from(b'0' + rng.gen_range(0u8..10)))
        .collect()
}

pub fn gen_hex(n: usize, upper: bool) -> String {
    let mut rng = rand::thread_rng();
    let digits: &[u8] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    (0..n)
        .map(|_| digits[rng.gen_range(0..16)] as char)
        .collect()
}

pub fn gen_uuid_like(upper: bool) -> String {
    format!(
        "{}-{}-{}-{}-{}",
        gen_hex(8, upper),
        gen_hex(4, upper),
        gen_hex(4, upper),
        gen_hex(4, upper),
        gen_hex(12, upper)
    )
}

pub fn gen_imei() -> String {
    format!("86{}", gen_digits(13))
}

pub fn gen_imsi() -> String {
    format!("460{}", gen_digits(12))
}

pub fn gen_meid() -> String {
    gen_hex(14, true)
}

pub fn gen_mac() -> String {
    gen_hex(12, false)
}

pub fn gen_phone() -> String {
    let mut rng = rand::thread_rng();
    let second = rng.gen_range(3u8..=9);
    format!("1{}{}", second, gen_digits(9))
}

pub fn rand_lat() -> f64 {
    rand::thread_rng().gen_range(18.0..53.5)
}

pub fn rand_lng() -> f64 {
    rand::thread_rng().gen_range(73.0..135.0)
}

const MODELS: &[&str] = &[
    "iPhone 15 Pro",
    "iPhone 14",
    "iPhone 13",
    "SM-S9180",
    "SM-G9980",
    "Pixel 7",
    "M2102K1C",
    "V2227A",
    "PGT-AN10",
    "PGZ110",
    "RMX3706",
    "2201123C",
    "NOH-AN00",
    "LIO-AN00",
    "PDEM30",
    "M2012K11AC",
];

const DEVICE_TYPES: &[&str] = &["phone", "tablet", "tv", "watch", "pc"];

/// 模板占位符中允许的键名（与 xid.lua 采集的标识一致）
pub fn is_identifier_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "androidid"
            | "android_id"
            | "oaid"
            | "idfa"
            | "idfv"
            | "imei"
            | "imsi"
            | "meid"
            | "mac"
            | "hmac"
            | "caid"
            | "bdid"
            | "phone"
            | "model"
            | "device_type"
            | "stbtype"
            | "latitude"
            | "longitude"
            | "longtitude"
    )
}

/// 把 `{latitude}`、`{imsi}` 等占位符替换成随机假标识；未知占位符原样保留
pub fn fill_placeholders(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find('{') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        match after.find('}') {
            Some(end) => {
                let name = &after[..end];
                if is_identifier_key(name) {
                    out.push_str(&gen_identifier_value(name));
                    rest = &after[end + 1..];
                } else {
                    out.push('{');
                    rest = after;
                }
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

pub fn gen_identifier_value(key: &str) -> String {
    let k = key.to_ascii_lowercase();
    if k.ends_with("imei") {
        return gen_imei();
    }
    if k.ends_with("imsi") {
        return gen_imsi();
    }
    if k.ends_with("meid") {
        return gen_meid();
    }
    if k.ends_with("idfa") || k.ends_with("idfv") {
        return gen_uuid_like(true);
    }
    if k.ends_with("oaid") {
        return gen_uuid_like(false);
    }
    if k.ends_with("androidid") || k.contains("android_id") {
        return gen_hex(16, false);
    }
    if k.ends_with("mac") {
        return gen_hex(12, false);
    }
    if k.ends_with("phone") {
        return gen_phone();
    }
    if k.ends_with("model") {
        return pick(MODELS).unwrap_or(&"Pixel 7").to_string();
    }
    if k.contains("device_type") {
        return pick(DEVICE_TYPES).unwrap_or(&"phone").to_string();
    }
    if k.contains("lat") {
        return format!("{:.6}", rand_lat());
    }
    if k.contains("lon") || k.contains("lng") {
        return format!("{:.6}", rand_lng());
    }
    if k.ends_with("bdid") {
        return gen_digits(16);
    }
    gen_hex(32, false)
}

/// 解析 http://host[:port]/path，返回 (host, port, path)
pub fn parse_http_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h.to_string(), p.parse().ok()?),
        _ => (authority.to_string(), 80),
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, path.to_string()))
}

pub fn build_dns_query(domain: &str, id: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(domain.len() + 20);
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&[0x01, 0x00]);
    v.extend_from_slice(&[0x00, 0x01]);
    v.extend_from_slice(&[0x00, 0x00]);
    v.extend_from_slice(&[0x00, 0x00]);
    v.extend_from_slice(&[0x00, 0x00]);
    for part in domain.split('.') {
        let b = part.as_bytes();
        if b.is_empty() || b.len() > 63 {
            continue;
        }
        v.push(b.len() as u8);
        v.extend_from_slice(b);
    }
    v.push(0);
    v.extend_from_slice(&[0x00, 0x01]);
    v.extend_from_slice(&[0x00, 0x01]);
    v
}

/// 构造一个最小 TLS 1.2 ClientHello，仅用于让中间盒提取 SNI
pub fn build_client_hello(host: &str) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut random = [0u8; 32];
    rng.fill(&mut random);

    let host_bytes = host.as_bytes();
    let hlen = host_bytes.len();
    let list_len = hlen + 3;
    let sni_data_len = list_len + 2;

    let mut ext = Vec::new();
    // SNI
    ext.extend_from_slice(&0u16.to_be_bytes());
    ext.extend_from_slice(&(sni_data_len as u16).to_be_bytes());
    ext.extend_from_slice(&(list_len as u16).to_be_bytes());
    ext.push(0);
    ext.extend_from_slice(&(hlen as u16).to_be_bytes());
    ext.extend_from_slice(host_bytes);
    // supported_groups: x25519
    ext.extend_from_slice(&10u16.to_be_bytes());
    ext.extend_from_slice(&4u16.to_be_bytes());
    ext.extend_from_slice(&2u16.to_be_bytes());
    ext.extend_from_slice(&29u16.to_be_bytes());
    // signature_algorithms: ecdsa_secp256r1_sha256
    ext.extend_from_slice(&13u16.to_be_bytes());
    ext.extend_from_slice(&4u16.to_be_bytes());
    ext.extend_from_slice(&2u16.to_be_bytes());
    ext.extend_from_slice(&0x0403u16.to_be_bytes());
    // supported_versions: TLS1.3, TLS1.2
    ext.extend_from_slice(&43u16.to_be_bytes());
    ext.extend_from_slice(&3u16.to_be_bytes());
    ext.extend_from_slice(&2u16.to_be_bytes());
    ext.extend_from_slice(&0x0304u16.to_be_bytes());

    let suites: [u16; 15] = [
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ];

    let mut ch = Vec::new();
    ch.extend_from_slice(&[0x03, 0x03]);
    ch.extend_from_slice(&random);
    ch.push(0);
    ch.extend_from_slice(&((suites.len() as u16) * 2).to_be_bytes());
    for s in suites {
        ch.extend_from_slice(&s.to_be_bytes());
    }
    ch.push(1);
    ch.push(0);
    ch.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    ch.extend_from_slice(&ext);

    let mut hs = Vec::with_capacity(ch.len() + 4);
    hs.push(1);
    let l = ch.len();
    hs.push(((l >> 16) & 0xff) as u8);
    hs.push(((l >> 8) & 0xff) as u8);
    hs.push((l & 0xff) as u8);
    hs.extend_from_slice(&ch);

    let mut rec = Vec::with_capacity(hs.len() + 5);
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}
