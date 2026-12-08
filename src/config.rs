use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Config {
    /// 日志过滤级别：trace/debug/info/warn/error/off，默认 debug
    #[serde(default = "default_log_level")]
    pub log_level: String,
    pub network: Network,
    pub modules: Modules,
    pub dns: DnsConfig,
    pub http: HttpConfig,
    pub stock: StockConfig,
    pub keywords: Keywords,
}

fn default_log_level() -> String {
    "debug".to_string()
}

impl Default for Config {
    fn default() -> Self {
        Self {
            log_level: default_log_level(),
            network: Network::default(),
            modules: Modules::default(),
            dns: DnsConfig::default(),
            http: HttpConfig::default(),
            stock: StockConfig::default(),
            keywords: Keywords::default(),
        }
    }
}

/// 去掉 JSONC 的 // 与 /* */ 注释（字符串内部不处理），让 serde_json 能解析带注释的配置
fn strip_jsonc_comments(text: &str) -> String {
    let b = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    while i < b.len() {
        let c = b[i];
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if c == b'"' {
            in_string = true;
            out.push(c);
            i += 1;
        } else if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
        } else {
            out.push(c);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Config {
    pub fn load(path: &str) -> Result<Self> {
        let text =
            fs::read_to_string(path).with_context(|| format!("读取配置文件失败: {}", path))?;
        let text = strip_jsonc_comments(&text);
        let cfg: Config =
            serde_json::from_str(&text).with_context(|| format!("解析 JSON 失败: {}", path))?;
        Ok(cfg)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Network {
    /// 全局字节预算（发送+接收的近似上限），单位 字节/秒
    pub max_bytes_per_sec: u64,
    /// 每分钟最多发起的请求数，硬上限，防止拥塞
    pub max_requests_per_minute: u32,
    /// 同时进行的最大连接数
    pub max_concurrent: usize,
    pub connect_timeout_ms: u64,
    pub read_timeout_ms: u64,
    /// 每个响应最多读取多少字节就关闭，避免浪费带宽
    pub read_max_bytes: usize,
    /// 运行多少秒后自动退出，0 表示一直运行
    pub run_seconds: u64,
    /// 每个模块每轮最多随机执行多少次（0..=该值），0 表示不发送
    pub max_repeat: usize,
}

impl Default for Network {
    fn default() -> Self {
        Self {
            max_bytes_per_sec: 4096,
            max_requests_per_minute: 30,
            max_concurrent: 2,
            connect_timeout_ms: 3000,
            read_timeout_ms: 1500,
            read_max_bytes: 512,
            run_seconds: 0,
            max_repeat: 5,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Module {
    pub enabled: bool,
    pub interval_sec: u64,
    /// 该模块触发间隔的随机抖动百分比（0-90）
    pub jitter_percent: u32,
    /// 每轮触发时整轮跳过的概率（0-100），用于模拟真实用户的间歇性
    pub skip_percent: u32,
}

impl Default for Module {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_sec: 120,
            jitter_percent: 30,
            skip_percent: 0,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Modules {
    /// 明文 HTTP 标识注入：URL query / Referer / Cookie 携带假 IMEI、OAID、手机号等
    pub http_identifiers: Module,
    /// 用真实 App UA 发请求，命中内核 ua 规则，污染 app_daily
    pub app_ua: Module,
    /// DNS 查询噪声：只使用真实可解析域名，避免 NXDOMAIN 被丢弃
    pub dns: Module,
    /// TLS SNI 噪声：手写 ClientHello，污染 https_domain 画像
    pub tls_sni: Module,
    /// 股票画像噪声：访问行情域名并携带随机 6 位股票代码
    pub stock: Module,
    /// 智能家居画像噪声：访问 domain_dip 固定域名列表
    pub smart_home: Module,
}

impl Default for Modules {
    fn default() -> Self {
        Self {
            http_identifiers: Module {
                enabled: true,
                interval_sec: 60,
                jitter_percent: 40,
                skip_percent: 10,
            },
            app_ua: Module {
                enabled: true,
                interval_sec: 120,
                jitter_percent: 40,
                skip_percent: 15,
            },
            dns: Module {
                enabled: true,
                interval_sec: 90,
                jitter_percent: 60,
                skip_percent: 20,
            },
            tls_sni: Module {
                enabled: true,
                interval_sec: 120,
                jitter_percent: 60,
                skip_percent: 20,
            },
            stock: Module {
                enabled: true,
                interval_sec: 300,
                jitter_percent: 50,
                skip_percent: 10,
            },
            smart_home: Module {
                enabled: false,
                interval_sec: 600,
                jitter_percent: 40,
                skip_percent: 30,
            },
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct DnsConfig {
    pub servers: Vec<String>,
    pub domains: Vec<String>,
    /// 是否在域名前拼接随机子域，配合通配解析域名使用（sslip.io / nip.io）
    pub use_random_subdomain: bool,
    /// 会把任意子域解析成 IP 的通配域名后缀
    pub wildcard_suffixes: Vec<String>,
    pub timeout_ms: u64,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            servers: vec![
                "223.5.5.5".into(),
                "119.29.29.29".into(),
                "114.114.114.114".into(),
            ],
            domains: vec![
                "www.baidu.com".into(),
                "www.qq.com".into(),
                "www.taobao.com".into(),
                "www.jd.com".into(),
                "www.tmall.com".into(),
                "www.weibo.com".into(),
                "www.zhihu.com".into(),
                "www.bilibili.com".into(),
                "www.douyin.com".into(),
                "www.xiaohongshu.com".into(),
                "www.meituan.com".into(),
                "www.dianping.com".into(),
                "www.ctrip.com".into(),
                "www.163.com".into(),
                "www.sina.com.cn".into(),
                "www.sohu.com".into(),
                "www.iqiyi.com".into(),
                "v.qq.com".into(),
                "www.youku.com".into(),
                "www.mgtv.com".into(),
                "www.kuaishou.com".into(),
                "www.pinduoduo.com".into(),
                "www.alipay.com".into(),
                "www.12306.cn".into(),
                "map.baidu.com".into(),
                "www.amap.com".into(),
                "www.weather.com.cn".into(),
                "www.gov.cn".into(),
                "www.people.com.cn".into(),
                "www.xinhuanet.com".into(),
                "www.csdn.net".into(),
                "www.cnblogs.com".into(),
                "github.com".into(),
                "www.google.com".into(),
                "www.youtube.com".into(),
                "www.wikipedia.org".into(),
                "www.amazon.com".into(),
                "www.apple.com".into(),
                "www.microsoft.com".into(),
            ],
            use_random_subdomain: false,
            wildcard_suffixes: vec!["sslip.io".into(), "nip.io".into()],
            timeout_ms: 1500,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HttpTarget {
    pub url: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct HttpConfig {
    /// 明文 HTTP 靶站，必须是 http:// 且端口 80（或可配置），返回体尽量小
    pub targets: Vec<HttpTarget>,
    pub user_agents: Vec<String>,
    /// 会被 xid.lua 采集的 query/cookie 键名
    pub identifier_keys: Vec<String>,
    pub referer_hosts: Vec<String>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            targets: vec![
                HttpTarget {
                    url: "http://img.baidu.com/".into(),
                },
                HttpTarget {
                    url: "http://www.msftconnecttest.com/connecttest.txt".into(),
                },
                HttpTarget {
                    url: "http://detectportal.firefox.com/success.txt?latitude={latitude}&imsi={imsi}".into(),
                },
                HttpTarget {
                    url: "http://captive.apple.com/hotspot-detect.html".into(),
                },
                HttpTarget {
                    url: "http://www.baidu.com/".into(),
                },
                HttpTarget {
                    url: "http://www.qq.com/".into(),
                },
                HttpTarget {
                    url: "http://www.taobao.com/".into(),
                },
            ],
            user_agents: vec![
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36".into(),
                "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230805.001) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Mobile Safari/537.36".into(),
                "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1".into(),
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15".into(),
            ],
            identifier_keys: vec![
                "androidid".into(),
                "android_id".into(),
                "oaid".into(),
                "idfa".into(),
                "idfv".into(),
                "imei".into(),
                "imsi".into(),
                "meid".into(),
                "mac".into(),
                "hmac".into(),
                "caid".into(),
                "bdid".into(),
                "phone".into(),
                "model".into(),
                "device_type".into(),
                "stbType".into(),
                "latitude".into(),
                "longitude".into(),
                "longtitude".into(),
            ],
            referer_hosts: vec![
                "www.baidu.com".into(),
                "www.qq.com".into(),
                "www.taobao.com".into(),
                "www.jd.com".into(),
                "www.douyin.com".into(),
                "www.bilibili.com".into(),
                "www.zhihu.com".into(),
                "weibo.com".into(),
                "www.xiaohongshu.com".into(),
                "www.meituan.com".into(),
                "www.ctrip.com".into(),
                "www.163.com".into(),
            ],
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct StockConfig {
    /// coll_domain.lua 中 stock_rule 覆盖的行情域名
    pub domains: Vec<String>,
    /// 每次请求携带几个随机股票代码
    pub code_count: usize,
    /// 每次触发最少连续请求几只股票
    pub batch_min: usize,
    /// 每次触发最多连续请求几只股票
    pub batch_max: usize,
    /// 单只股票被跳过的概率（0-100），模拟只看部分股票
    pub skip_percent: u32,
}

impl Default for StockConfig {
    fn default() -> Self {
        Self {
            domains: vec![
                "gbapi.eastmoney.com".into(),
                "quote.eastmoney.com".into(),
                "stockpage.10jqka.com.cn".into(),
                "xueqiu.com".into(),
                "www.iwencai.com".into(),
                "ai.10jqka.com.cn".into(),
            ],
            code_count: 1,
            batch_min: 1,
            batch_max: 4,
            skip_percent: 20,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Keywords {
    pub models: Vec<String>,
    pub brands: Vec<String>,
    pub android_versions: Vec<String>,
    pub phone_prefixes: Vec<String>,
    pub lng_range: [f64; 2],
    pub lat_range: [f64; 2],
    /// 真实 App 的 User-Agent，用于命中内核 ua 规则污染 app_daily
    pub app_uas: Vec<String>,
    /// domain_dip.lua 的智能家居域名列表
    pub smart_home_domains: Vec<String>,
    /// 额外希望污染的域名，会并入 DNS 池
    pub extra_domains: Vec<String>,
}

impl Default for Keywords {
    fn default() -> Self {
        Self {
            models: vec![
                "iPhone 15 Pro".into(),
                "iPhone 14".into(),
                "iPhone 13".into(),
                "SM-S9180".into(),
                "SM-G9980".into(),
                "Pixel 7".into(),
                "M2102K1C".into(),
                "V2227A".into(),
                "PGT-AN10".into(),
                "PGZ110".into(),
                "RMX3706".into(),
                "2201123C".into(),
                "NOH-AN00".into(),
                "LIO-AN00".into(),
                "PDEM30".into(),
                "M2012K11AC".into(),
            ],
            brands: vec![
                "Apple".into(),
                "Samsung".into(),
                "Xiaomi".into(),
                "HUAWEI".into(),
                "OPPO".into(),
                "vivo".into(),
                "HONOR".into(),
                "realme".into(),
                "OnePlus".into(),
                "Meizu".into(),
                "Lenovo".into(),
                "Motorola".into(),
            ],
            android_versions: vec!["11".into(), "12".into(), "13".into(), "14".into()],
            phone_prefixes: vec![
                "13".into(),
                "14".into(),
                "15".into(),
                "16".into(),
                "17".into(),
                "18".into(),
                "19".into(),
            ],
            lng_range: [73.0, 135.0],
            lat_range: [18.0, 53.5],
            app_uas: vec![
                "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230805.001; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/116.0.0.0 Mobile Safari/537.36 MicroMessenger/8.0.42.2460(0x28002A35) WeChat/arm64 Weixin NetType/WIFI Language/zh_CN ABI/arm64".into(),
                "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230805.001; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/116.0.0.0 Mobile Safari/537.36 QQ/8.9.85.12605".into(),
                "com.ss.android.ugc.aweme/230501 (Linux; U; Android 13; zh_CN; Pixel 7; Build/TQ3A.230805.001; Cronet/TTNetVersion:1e0c2f3d 2023-08-01)".into(),
                "Mozilla/5.0 (Linux; U; Android 13; zh-cn; Pixel 7 Build/TQ3A.230805.001) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/116.0.0.0 Mobile Safari/537.36 AliApp(TB/10.30.0)".into(),
                "Mozilla/5.0 (Linux; U; Android 13; zh-cn; Pixel 7 Build/TQ3A.230805.001) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/116.0.0.0 Mobile Safari/537.36 AliApp(AP/10.5.0)".into(),
                "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230805.001) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Mobile Safari/537.36 BiliApp/7.50.0".into(),
                "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230805.001) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Mobile Safari/537.36 XiaoHongShu/7.80".into(),
                "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230805.001) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Mobile Safari/537.36 AMap/13.0.0".into(),
                "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230805.001) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Mobile Safari/537.36 Meituan/12.0.0".into(),
                "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230805.001) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Mobile Safari/537.36 NeteaseMusic/8.10.0".into(),
            ],
            smart_home_domains: vec![
                "smarthome.ctdevice.ott4china.com".into(),
                "d.rsdznjj.com.cn".into(),
                "l.rsdznjj.com.cn".into(),
                "iotpaprd.angelgroup.com.cn".into(),
                "zhy.znznz.cn".into(),
                "post-cn-0pp1ebxgn04.mgtt.aliyuncs.com".into(),
                "iot1.midea.com.cn".into(),
                "beli.china.app.cloud.tenda.com.cn".into(),
                "beli.valley.app.cloud.tenda.com.cn".into(),
            ],
            extra_domains: vec![],
        }
    }
}

/// 生成带注释的 JSONC 模板（字段与 Config::default() 保持一致）
pub fn annotated_template() -> &'static str {
    r#"{
  // 日志过滤级别：trace/debug/info/warn/error/off。命令行 --log-level 可覆盖
  "log_level": "debug",

  "network": {
    // 全局带宽上限（字节/秒，发送+接收的近似总量），避免拥塞网络
    "max_bytes_per_sec": 4096,
    // 全局每分钟请求数硬上限，所有模块共享
    "max_requests_per_minute": 30,
    // 同时进行的最大连接数（修改需重启生效）
    "max_concurrent": 2,
    // 连接超时（毫秒）
    "connect_timeout_ms": 3000,
    // 读取响应超时（毫秒）
    "read_timeout_ms": 1500,
    // 每个响应最多读取多少字节就关闭，避免浪费带宽
    "read_max_bytes": 512,
    // 运行多少秒后自动退出，0 表示常驻
    "run_seconds": 0,
    // 每个模块每一轮随机执行 0..=该值 次；命令行 --repeat-max 可覆盖
    "max_repeat": 5
  },

  "modules": {
    // 明文 HTTP 标识注入：URL query/Referer/Cookie 携带假 IMEI、OAID、手机号等
    "http_identifiers": {
      // 是否启用
      "enabled": true,
      // 基础间隔（秒）
      "interval_sec": 60,
      // 间隔随机抖动百分比（0-90），实际间隔约 interval ± interval*jitter%
      "jitter_percent": 40,
      // 每轮整轮跳过的概率（0-100），模拟用户间歇性
      "skip_percent": 10
    },
    // 用真实 App 的 User-Agent 发请求，命中内核 ua 规则，污染 app_daily
    "app_ua": {
      "enabled": true,
      "interval_sec": 120,
      "jitter_percent": 40,
      "skip_percent": 15
    },
    // DNS 查询噪声：只使用真实可解析域名，避免 NXDOMAIN 被丢弃
    "dns": {
      "enabled": true,
      "interval_sec": 90,
      "jitter_percent": 60,
      "skip_percent": 20
    },
    // TLS SNI 噪声：手写 ClientHello，污染 https_domain 画像
    "tls_sni": {
      "enabled": true,
      "interval_sec": 120,
      "jitter_percent": 60,
      "skip_percent": 20
    },
    // 股票画像噪声：访问行情域名并携带随机 6 位股票代码
    "stock": {
      "enabled": true,
      "interval_sec": 300,
      "jitter_percent": 50,
      "skip_percent": 10
    },
    // 智能家居画像噪声：访问 domain_dip 固定域名列表
    "smart_home": {
      "enabled": false,
      "interval_sec": 600,
      "jitter_percent": 40,
      "skip_percent": 30
    }
  },

  "dns": {
    // 使用的 DNS 服务器
    "servers": ["223.5.5.5", "119.29.29.29", "114.114.114.114"],
    // DNS 查询域名池。必须是可真实解析的域名，NXDOMAIN 不会被采集
    "domains": [
      "www.baidu.com", "www.qq.com", "www.taobao.com", "www.jd.com",
      "www.tmall.com", "www.weibo.com", "www.zhihu.com", "www.bilibili.com",
      "www.douyin.com", "www.xiaohongshu.com", "www.meituan.com", "www.dianping.com",
      "www.ctrip.com", "www.163.com", "www.sina.com.cn", "www.sohu.com",
      "www.iqiyi.com", "v.qq.com", "www.youku.com", "www.mgtv.com",
      "www.kuaishou.com", "www.pinduoduo.com", "www.alipay.com", "www.12306.cn",
      "map.baidu.com", "www.amap.com", "www.weather.com.cn", "www.gov.cn",
      "www.people.com.cn", "www.xinhuanet.com", "www.csdn.net", "www.cnblogs.com",
      "github.com", "www.google.com", "www.youtube.com", "www.wikipedia.org",
      "www.amazon.com", "www.apple.com", "www.microsoft.com"
    ],
    // 是否在域名前拼接随机子域（仅对下面通配解析后缀有效）
    "use_random_subdomain": false,
    // 会把任意子域解析成 IP 的通配域名后缀
    "wildcard_suffixes": ["sslip.io", "nip.io"],
    // 等待 DNS 响应超时（毫秒）
    "timeout_ms": 1500
  },

  "http": {
    // 明文 HTTP 靶站列表。URL 支持占位符，运行时随机填充：
    // {latitude} {longitude} {imsi} {imei} {meid} {phone} {oaid} {idfa} {idfv}
    // {android_id} {mac} {hmac} {caid} {bdid} {model} {device_type} {stbType}
    // 例：?latitude={latitude}&imsi={imsi} 会被填充成随机假值
    "targets": [
      { "url": "http://img.baidu.com/" },
      { "url": "http://www.msftconnecttest.com/connecttest.txt" },
      { "url": "http://detectportal.firefox.com/success.txt?latitude={latitude}&imsi={imsi}" },
      { "url": "http://captive.apple.com/hotspot-detect.html" },
      { "url": "http://www.baidu.com/" },
      { "url": "http://www.qq.com/" },
      { "url": "http://www.taobao.com/" }
    ],
    // 随机 User-Agent 池
    "user_agents": [
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
      "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230805.001) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Mobile Safari/537.36",
      "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15"
    ],
    // 会被 xid.lua 采集的 query/cookie 键名，每轮随机选 2-4 个注入
    "identifier_keys": [
      "androidid", "android_id", "oaid", "idfa", "idfv", "imei", "imsi",
      "meid", "mac", "hmac", "caid", "bdid", "phone", "model",
      "device_type", "stbType", "latitude", "longitude", "longtitude"
    ],
    // Referer 的主机名池
    "referer_hosts": [
      "www.baidu.com", "www.qq.com", "www.taobao.com", "www.jd.com",
      "www.douyin.com", "www.bilibili.com", "www.zhihu.com", "weibo.com",
      "www.xiaohongshu.com", "www.meituan.com", "www.ctrip.com", "www.163.com"
    ]
  },

  "stock": {
    // coll_domain.lua 中 stock_rule 覆盖的行情域名
    "domains": [
      "gbapi.eastmoney.com", "quote.eastmoney.com", "stockpage.10jqka.com.cn",
      "xueqiu.com", "www.iwencai.com", "ai.10jqka.com.cn"
    ],
    // 每次请求携带几个随机股票代码
    "code_count": 1,
    // 每次触发最少连续请求几只股票
    "batch_min": 1,
    // 每次触发最多连续请求几只股票
    "batch_max": 4,
    // 单只股票被跳过的概率（0-100）
    "skip_percent": 20
  },

  "keywords": {
    // 设备型号池（会填入 model 类标识）
    "models": [
      "iPhone 15 Pro", "iPhone 14", "iPhone 13", "SM-S9180", "SM-G9980",
      "Pixel 7", "M2102K1C", "V2227A", "PGT-AN10", "PGZ110", "RMX3706",
      "2201123C", "NOH-AN00", "LIO-AN00", "PDEM30", "M2012K11AC"
    ],
    // 品牌池
    "brands": [
      "Apple", "Samsung", "Xiaomi", "HUAWEI", "OPPO", "vivo",
      "HONOR", "realme", "OnePlus", "Meizu", "Lenovo", "Motorola"
    ],
    // Android 版本池
    "android_versions": ["11", "12", "13", "14"],
    // 手机号前缀池（后 9 位随机）
    "phone_prefixes": ["13", "14", "15", "16", "17", "18", "19"],
    // 经度范围 [最小, 最大]
    "lng_range": [73.0, 135.0],
    // 纬度范围 [最小, 最大]
    "lat_range": [18.0, 53.5],
    // 真实 App 的 User-Agent，用于命中内核 ua 规则污染 app_daily
    "app_uas": [
      "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230805.001; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/116.0.0.0 Mobile Safari/537.36 MicroMessenger/8.0.42.2460(0x28002A35) WeChat/arm64 Weixin NetType/WIFI Language/zh_CN ABI/arm64",
      "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230805.001; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/116.0.0.0 Mobile Safari/537.36 QQ/8.9.85.12605",
      "com.ss.android.ugc.aweme/230501 (Linux; U; Android 13; zh_CN; Pixel 7; Build/TQ3A.230805.001; Cronet/TTNetVersion:1e0c2f3d 2023-08-01)",
      "Mozilla/5.0 (Linux; U; Android 13; zh-cn; Pixel 7 Build/TQ3A.230805.001) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/116.0.0.0 Mobile Safari/537.36 AliApp(TB/10.30.0)",
      "Mozilla/5.0 (Linux; U; Android 13; zh-cn; Pixel 7 Build/TQ3A.230805.001) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/116.0.0.0 Mobile Safari/537.36 AliApp(AP/10.5.0)",
      "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230805.001) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Mobile Safari/537.36 BiliApp/7.50.0",
      "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230805.001) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Mobile Safari/537.36 XiaoHongShu/7.80",
      "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230805.001) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Mobile Safari/537.36 AMap/13.0.0",
      "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230805.001) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Mobile Safari/537.36 Meituan/12.0.0",
      "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230805.001) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Mobile Safari/537.36 NeteaseMusic/8.10.0"
    ],
    // domain_dip.lua 的智能家居域名列表
    "smart_home_domains": [
      "smarthome.ctdevice.ott4china.com", "d.rsdznjj.com.cn", "l.rsdznjj.com.cn",
      "iotpaprd.angelgroup.com.cn", "zhy.znznz.cn",
      "post-cn-0pp1ebxgn04.mgtt.aliyuncs.com", "iot1.midea.com.cn",
      "beli.china.app.cloud.tenda.com.cn", "beli.valley.app.cloud.tenda.com.cn"
    ],
    // 额外希望污染的域名，会并入 DNS 池
    "extra_domains": []
  }
}"#
}
