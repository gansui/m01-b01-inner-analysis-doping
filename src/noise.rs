use crate::config::{Config, Network};
use crate::util::{
    build_client_hello, build_dns_query, fill_placeholders, gen_digits, gen_hex,
    gen_identifier_value, gen_mac, parse_http_url, pick, RateLimiter,
};
use anyhow::{anyhow, Context, Result};
use rand::seq::SliceRandom;
use rand::Rng;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

struct HttpPlan {
    host: String,
    port: u16,
    path: String,
    host_header: String,
    ua: String,
    referer: Option<String>,
    cookie: Option<String>,
}

struct DnsPlan {
    server: String,
    domain: String,
    query: Vec<u8>,
}

struct TlsPlan {
    host: String,
    hello: Vec<u8>,
}

struct HttpOutcome {
    sent: usize,
    recv: usize,
    status: String,
}

/// 把 HTTP 响应前几行压成一行，便于日志查看
fn summarize_http_response(buf: &[u8]) -> String {
    let text = String::from_utf8_lossy(buf);
    let mut out = String::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(5)
    {
        if !out.is_empty() {
            out.push_str(" | ");
        }
        out.push_str(line);
        if out.len() >= 240 {
            break;
        }
    }
    out.chars().take(240).collect()
}

/// 解析 DNS 响应：返回应答条数与 A 记录 IP（遇到异常格式就停止）
fn summarize_dns_response(buf: &[u8], n: usize) -> (u16, String) {
    if n < 12 {
        return (0, String::new());
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]);
    let mut pos = 12usize;
    let skip_name = |buf: &[u8], mut pos: usize, n: usize| -> usize {
        while pos < n {
            let len = buf[pos] as usize;
            if len == 0 {
                return pos + 1;
            }
            if len & 0xC0 == 0xC0 {
                return (pos + 2).min(n);
            }
            pos += 1 + len;
        }
        n
    };
    for _ in 0..qd {
        pos = skip_name(buf, pos, n);
        pos += 4;
        if pos > n {
            return (an, String::new());
        }
    }
    let mut ips: Vec<String> = Vec::new();
    for _ in 0..an {
        pos = skip_name(buf, pos, n);
        if pos + 10 > n {
            break;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > n {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            ips.push(format!(
                "{}.{}.{}.{}",
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3]
            ));
        }
        pos += rdlen;
    }
    (an, ips.join(","))
}

#[allow(clippy::too_many_arguments)]
async fn send_http(
    host: &str,
    port: u16,
    path: &str,
    host_header: &str,
    ua: &str,
    referer: Option<&str>,
    cookie: Option<&str>,
    net: &Network,
    limiter: &RateLimiter,
) -> Result<HttpOutcome> {
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nAccept-Language: zh-CN,zh;q=0.9\r\n",
        path, host_header, ua
    );
    if let Some(r) = referer {
        if !r.is_empty() {
            req.push_str(&format!("Referer: {}\r\n", r));
        }
    }
    if let Some(c) = cookie {
        if !c.is_empty() {
            req.push_str(&format!("Cookie: {}\r\n", c));
        }
    }
    req.push_str("Connection: close\r\n\r\n");

    limiter.take(req.len() as u64).await;

    let addr = format!("{}:{}", host, port);
    let mut stream = match tokio::time::timeout(
        Duration::from_millis(net.connect_timeout_ms),
        TcpStream::connect(addr.as_str()),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => return Err(anyhow!("连接超时: {}", addr)),
    };

    tokio::time::timeout(
        Duration::from_millis(net.connect_timeout_ms),
        stream.write_all(req.as_bytes()),
    )
    .await
    .map_err(|_| anyhow!("写超时: {}", addr))??;

    let mut buf = vec![0u8; net.read_max_bytes.max(1)];
    let recv = match tokio::time::timeout(
        Duration::from_millis(net.read_timeout_ms),
        stream.read(&mut buf),
    )
    .await
    {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    let status = summarize_http_response(&buf[..recv]);
    let _ = stream.shutdown().await;
    Ok(HttpOutcome {
        sent: req.len(),
        recv,
        status,
    })
}

fn plan_http_identifiers(cfg: &Config) -> Result<HttpPlan> {
    let target = pick(&cfg.http.targets).context("http.targets 不能为空")?;
    let (host, port, path) =
        parse_http_url(&fill_placeholders(&target.url)).context("无法解析 http target")?;
    let ua = pick(&cfg.http.user_agents)
        .context("http.user_agents 不能为空")?
        .clone();
    let keys = &cfg.http.identifier_keys;
    if keys.is_empty() {
        return Err(anyhow!("http.identifier_keys 不能为空"));
    }

    // 靶站 URL 里已经带有的键不再重复注入，避免出现同一键两个值
    let existing: Vec<&str> = path
        .split_once('?')
        .map(|(_, q)| {
            q.split('&')
                .filter_map(|kv| kv.split_once('=').map(|(k, _)| k))
                .collect()
        })
        .unwrap_or_default();
    let candidates: Vec<String> = keys
        .iter()
        .filter(|k| !existing.iter().any(|e| e.eq_ignore_ascii_case(k)))
        .cloned()
        .collect();
    let mut rng = rand::thread_rng();
    let take = rng.gen_range(2..=4).min(candidates.len());
    let chosen: Vec<String> = candidates
        .choose_multiple(&mut rng, take)
        .cloned()
        .collect();
    let query = chosen
        .iter()
        .map(|k| format!("{}={}", k, gen_identifier_value(k)))
        .collect::<Vec<_>>()
        .join("&");
    let sep = if path.contains('?') { '&' } else { '?' };
    let full_path = if query.is_empty() {
        path.clone()
    } else {
        format!("{}{}{}", path, sep, query)
    };

    let refhost = pick(&cfg.http.referer_hosts)
        .map(|s| s.as_str())
        .unwrap_or("www.baidu.com");
    let refkey = pick(keys).map(|s| s.as_str()).unwrap_or("uid");
    let referer = format!(
        "http://{}/?{}={}",
        refhost,
        refkey,
        gen_identifier_value(refkey)
    );
    let cookie = format!(
        "uid={}; sessionid={}; deviceid={}",
        gen_hex(16, false),
        gen_hex(24, false),
        gen_hex(32, false)
    );

    Ok(HttpPlan {
        host_header: host.clone(),
        host,
        port,
        path: full_path,
        ua,
        referer: Some(referer),
        cookie: Some(cookie),
    })
}

fn plan_app_ua(cfg: &Config) -> Result<HttpPlan> {
    let target = pick(&cfg.http.targets).context("http.targets 不能为空")?;
    let (host, port, path) =
        parse_http_url(&fill_placeholders(&target.url)).context("无法解析 http target")?;
    let ua = pick(&cfg.keywords.app_uas)
        .context("keywords.app_uas 不能为空")?
        .clone();
    let sep = if path.contains('?') { '&' } else { '?' };
    let full_path = format!(
        "{}{}_t={}&appid={}",
        path,
        sep,
        gen_digits(13),
        gen_digits(4)
    );
    Ok(HttpPlan {
        host_header: host.clone(),
        host,
        port,
        path: full_path,
        ua,
        referer: None,
        cookie: None,
    })
}

fn plan_dns(cfg: &Config) -> Result<DnsPlan> {
    let mut rng = rand::thread_rng();
    let server = pick(&cfg.dns.servers)
        .context("dns.servers 不能为空")?
        .clone();
    let domain = if cfg.dns.use_random_subdomain && !cfg.dns.wildcard_suffixes.is_empty() {
        let suffix = pick(&cfg.dns.wildcard_suffixes).unwrap();
        format!("{}.{}", gen_hex(10, false), suffix)
    } else {
        pick(&cfg.dns.domains)
            .context("dns.domains 不能为空")?
            .clone()
    };
    let query = build_dns_query(&domain, rng.gen::<u16>());
    Ok(DnsPlan {
        server,
        domain,
        query,
    })
}

fn plan_tls(cfg: &Config) -> Result<TlsPlan> {
    let mut pool: Vec<String> = cfg.dns.domains.clone();
    pool.extend(cfg.keywords.extra_domains.iter().cloned());
    let host = pick(&pool).context("dns.domains 不能为空")?.clone();
    let hello = build_client_hello(&host);
    Ok(TlsPlan { host, hello })
}

fn plan_stock(cfg: &Config) -> Result<HttpPlan> {
    let host = pick(&cfg.stock.domains)
        .context("stock.domains 不能为空")?
        .clone();
    let n = cfg.stock.code_count.max(1);
    let codes: Vec<String> = (0..n)
        .map(|_| {
            let prefix = pick(&["600", "601", "603", "000", "002", "300", "688", "830"]).unwrap();
            format!("{}{}", prefix, gen_digits(3))
        })
        .collect();
    let query = codes
        .iter()
        .map(|c| format!("code={}", c))
        .collect::<Vec<_>>()
        .join("&");
    let path = format!("/?{}", query);
    let ua = pick(&cfg.http.user_agents)
        .cloned()
        .unwrap_or_else(|| "Mozilla/5.0".to_string());
    Ok(HttpPlan {
        host_header: host.clone(),
        host,
        port: 80,
        path,
        ua,
        referer: None,
        cookie: None,
    })
}

fn plan_smart_home(cfg: &Config) -> Result<HttpPlan> {
    let host = pick(&cfg.keywords.smart_home_domains)
        .context("keywords.smart_home_domains 不能为空")?
        .clone();
    let path = format!("/?mac={}&sn={}", gen_mac(), gen_hex(12, false));
    let ua = pick(&cfg.http.user_agents)
        .cloned()
        .unwrap_or_else(|| "Mozilla/5.0".to_string());
    Ok(HttpPlan {
        host_header: host.clone(),
        host,
        port: 80,
        path,
        ua,
        referer: None,
        cookie: None,
    })
}

async fn tls_sni_to(host: &str, net: &Network, limiter: &RateLimiter) -> Result<usize> {
    let hello = build_client_hello(host);
    limiter.take(hello.len() as u64).await;
    let addr = format!("{}:443", host);
    let mut stream = match tokio::time::timeout(
        Duration::from_millis(net.connect_timeout_ms),
        TcpStream::connect(addr.as_str()),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => return Err(anyhow!("连接超时: {}", addr)),
    };
    tokio::time::timeout(
        Duration::from_millis(net.connect_timeout_ms),
        stream.write_all(&hello),
    )
    .await
    .map_err(|_| anyhow!("写超时: {}", addr))??;
    let mut buf = [0u8; 256];
    let recv = match tokio::time::timeout(
        Duration::from_millis(net.read_timeout_ms),
        stream.read(&mut buf),
    )
    .await
    {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    let _ = stream.shutdown().await;
    log::info!(
        "tls_sni 完成：{} 发送 {} B，接收 {} B{}",
        host,
        hello.len(),
        recv,
        if recv > 0 {
            "（收到握手响应）"
        } else {
            "（无响应）"
        }
    );
    Ok(hello.len())
}

pub async fn http_identifiers_one(cfg: &Config, limiter: &RateLimiter) -> Result<usize> {
    let plan = plan_http_identifiers(cfg)?;
    log::debug!(
        "http_identifiers 请求 http://{}{} UA={:.50}",
        plan.host_header,
        plan.path,
        plan.ua
    );
    let outcome = send_http(
        &plan.host,
        plan.port,
        &plan.path,
        &plan.host_header,
        &plan.ua,
        plan.referer.as_deref(),
        plan.cookie.as_deref(),
        &cfg.network,
        limiter,
    )
    .await?;
    log::info!(
        "http_identifiers 完成：发送 {} B，接收 {} B，响应 {}",
        outcome.sent,
        outcome.recv,
        outcome.status
    );
    Ok(outcome.sent)
}

pub async fn app_ua_one(cfg: &Config, limiter: &RateLimiter) -> Result<usize> {
    let plan = plan_app_ua(cfg)?;
    log::debug!(
        "app_ua 请求 http://{}{} UA={:.60}",
        plan.host_header,
        plan.path,
        plan.ua
    );
    let outcome = send_http(
        &plan.host,
        plan.port,
        &plan.path,
        &plan.host_header,
        &plan.ua,
        None,
        None,
        &cfg.network,
        limiter,
    )
    .await?;
    log::info!(
        "app_ua 完成：发送 {} B，接收 {} B，响应 {}",
        outcome.sent,
        outcome.recv,
        outcome.status
    );
    Ok(outcome.sent)
}

pub async fn dns_one(cfg: &Config, limiter: &RateLimiter) -> Result<usize> {
    let plan = plan_dns(cfg)?;
    log::debug!("dns 查询 {} via {}", plan.domain, plan.server);
    limiter.take(plan.query.len() as u64 + 80).await;
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let server = format!("{}:53", plan.server);
    sock.connect(server.as_str()).await?;
    sock.send(&plan.query).await?;
    let mut buf = [0u8; 512];
    let recv = match tokio::time::timeout(
        Duration::from_millis(cfg.dns.timeout_ms),
        sock.recv(&mut buf),
    )
    .await
    {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    let (answers, ips) = summarize_dns_response(&buf[..recv], recv);
    log::info!(
        "dns 完成：{} 发送 {} B，接收 {} B，应答 {} 条{}",
        plan.domain,
        plan.query.len(),
        recv,
        answers,
        if ips.is_empty() {
            String::new()
        } else {
            format!("，IP={}", ips)
        }
    );
    Ok(plan.query.len())
}

pub async fn tls_one(cfg: &Config, limiter: &RateLimiter) -> Result<usize> {
    let plan = plan_tls(cfg)?;
    log::debug!("tls_sni 目标 {}（发送 ClientHello）", plan.host);
    limiter.take(plan.hello.len() as u64).await;
    let addr = format!("{}:443", plan.host);
    let mut stream = match tokio::time::timeout(
        Duration::from_millis(cfg.network.connect_timeout_ms),
        TcpStream::connect(addr.as_str()),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => return Err(anyhow!("连接超时: {}", addr)),
    };
    tokio::time::timeout(
        Duration::from_millis(cfg.network.connect_timeout_ms),
        stream.write_all(&plan.hello),
    )
    .await
    .map_err(|_| anyhow!("写超时: {}", addr))??;
    let mut buf = [0u8; 256];
    let recv = match tokio::time::timeout(
        Duration::from_millis(cfg.network.read_timeout_ms),
        stream.read(&mut buf),
    )
    .await
    {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    let _ = stream.shutdown().await;
    log::info!(
        "tls_sni 完成：{} 发送 {} B，接收 {} B{}",
        plan.host,
        plan.hello.len(),
        recv,
        if recv > 0 {
            "（收到握手响应）"
        } else {
            "（无响应）"
        }
    );
    Ok(plan.hello.len())
}

pub async fn stock_one(cfg: &Config, limiter: &RateLimiter) -> Result<usize> {
    let min = cfg.stock.batch_min.max(1);
    let max = cfg.stock.batch_max.max(min);
    let batch = {
        let mut rng = rand::thread_rng();
        rng.gen_range(min..=max)
    };
    let mut total = 0usize;
    let mut last_err: Option<anyhow::Error> = None;
    for _ in 0..batch {
        let skip = {
            let mut rng = rand::thread_rng();
            cfg.stock.skip_percent > 0 && rng.gen_range(0..100u32) < cfg.stock.skip_percent
        };
        if skip {
            continue;
        }
        let plan = plan_stock(cfg)?;
        log::debug!("stock 请求 http://{}{}", plan.host_header, plan.path);
        match send_http(
            &plan.host,
            plan.port,
            &plan.path,
            &plan.host_header,
            &plan.ua,
            None,
            None,
            &cfg.network,
            limiter,
        )
        .await
        {
            Ok(outcome) => {
                log::info!(
                    "stock 完成：{} 发送 {} B，接收 {} B，响应 {}",
                    plan.path,
                    outcome.sent,
                    outcome.recv,
                    outcome.status
                );
                total += outcome.sent;
            }
            Err(_) => match tls_sni_to(&plan.host, &cfg.network, limiter).await {
                Ok(n) => total += n,
                Err(e) => last_err = Some(e),
            },
        }
        let wait_ms = {
            let mut rng = rand::thread_rng();
            rng.gen_range(500u64..3000u64)
        };
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
    }
    if total == 0 {
        if let Some(e) = last_err {
            return Err(e);
        }
    }
    Ok(total)
}

pub async fn smart_home_one(cfg: &Config, limiter: &RateLimiter) -> Result<usize> {
    let plan = plan_smart_home(cfg)?;
    log::debug!("smart_home 请求 http://{}{}", plan.host_header, plan.path);
    match send_http(
        &plan.host,
        plan.port,
        &plan.path,
        &plan.host_header,
        &plan.ua,
        None,
        None,
        &cfg.network,
        limiter,
    )
    .await
    {
        Ok(outcome) => {
            log::info!(
                "smart_home 完成：发送 {} B，接收 {} B，响应 {}",
                outcome.sent,
                outcome.recv,
                outcome.status
            );
            Ok(outcome.sent)
        }
        Err(_) => tls_sni_to(&plan.host, &cfg.network, limiter).await,
    }
}

/// 打印各模块一次将要发送的内容（不联网），用于确认注入的关键字是否合理
pub fn preview(cfg: &Config) -> Vec<String> {
    let mut lines = Vec::new();
    match plan_http_identifiers(cfg) {
        Ok(p) => lines.push(format!(
            "[http_identifiers] GET {} HTTP/1.1 | Host: {} | UA: {} | Referer: {} | Cookie: {}",
            p.path,
            p.host_header,
            p.ua,
            p.referer.unwrap_or_default(),
            p.cookie.unwrap_or_default()
        )),
        Err(e) => lines.push(format!("[http_identifiers] 无法构造: {:#}", e)),
    }
    match plan_app_ua(cfg) {
        Ok(p) => lines.push(format!(
            "[app_ua] GET {} HTTP/1.1 | Host: {} | UA: {}",
            p.path, p.host_header, p.ua
        )),
        Err(e) => lines.push(format!("[app_ua] 无法构造: {:#}", e)),
    }
    match plan_dns(cfg) {
        Ok(p) => lines.push(format!(
            "[dns] 向 {} 查询 A 记录: {} ({} 字节)",
            p.server,
            p.domain,
            p.query.len()
        )),
        Err(e) => lines.push(format!("[dns] 无法构造: {:#}", e)),
    }
    match plan_tls(cfg) {
        Ok(p) => lines.push(format!(
            "[tls_sni] 连接 {}:443 发送 ClientHello，SNI={} ({} 字节)",
            p.host,
            p.host,
            p.hello.len()
        )),
        Err(e) => lines.push(format!("[tls_sni] 无法构造: {:#}", e)),
    }
    match plan_stock(cfg) {
        Ok(p) => lines.push(format!(
            "[stock] GET {} HTTP/1.1 | Host: {}",
            p.path, p.host_header
        )),
        Err(e) => lines.push(format!("[stock] 无法构造: {:#}", e)),
    }
    match plan_smart_home(cfg) {
        Ok(p) => lines.push(format!(
            "[smart_home] GET {} HTTP/1.1 | Host: {}",
            p.path, p.host_header
        )),
        Err(e) => lines.push(format!("[smart_home] 无法构造: {:#}", e)),
    }
    lines
}
