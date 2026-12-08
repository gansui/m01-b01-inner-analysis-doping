mod config;
mod daemon;
mod noise;
mod util;

use anyhow::{Context, Result};
use clap::Parser;
use config::Config;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};
use tokio::sync::Semaphore;
use util::{jittered, RateLimiter, Stats};

#[derive(Parser, Debug)]
#[command(name = "doping", version, about = "光猫监控采集面噪声生成器")]
struct Args {
    /// 配置文件路径
    #[arg(short, long, default_value = "config.json")]
    config: String,
    /// 生成一份带默认值的示例配置后退出
    #[arg(long)]
    generate_config: bool,
    /// 只打印解析后的配置，不发起任何网络请求
    #[arg(long)]
    dry_run: bool,
    /// 打印各模块一次将要发送的内容（随机示例），不发起网络请求
    #[arg(long)]
    preview: bool,
    /// 后台运行（Unix 用 fork+setsid，Windows 用 DETACHED_PROCESS）
    #[arg(long)]
    daemon: bool,
    /// 后台模式的日志文件
    #[arg(long, default_value = "doping.log")]
    log_file: String,
    /// 禁用配置文件热重载（默认检测到修改后自动重新读入）
    #[arg(long)]
    no_check: bool,
    /// 日志级别：trace/debug/info/warn/error/off（默认取配置，配置缺省 debug）
    #[arg(long)]
    log_level: Option<String>,
    /// 每轮每模块最多随机执行次数（0 表示不发），默认取配置 network.max_repeat
    #[arg(long)]
    repeat_max: Option<usize>,
}

type Stamp = (Option<SystemTime>, u64);

/// 配置持有者：发送前比对文件修改时间与大小，变化则重新读入
struct ConfigStore {
    path: String,
    check: bool,
    current: RwLock<Arc<Config>>,
    last: Mutex<Option<Stamp>>,
    version: AtomicU64,
}

impl ConfigStore {
    fn new(path: String, cfg: Config, check: bool) -> Self {
        let stamp = Self::stamp(&path);
        Self {
            path,
            check,
            current: RwLock::new(Arc::new(cfg)),
            last: Mutex::new(stamp),
            version: AtomicU64::new(0),
        }
    }

    fn stamp(path: &str) -> Option<Stamp> {
        std::fs::metadata(Path::new(path))
            .ok()
            .map(|m| (m.modified().ok(), m.len()))
    }

    fn get(&self) -> Arc<Config> {
        self.current.read().unwrap().clone()
    }

    fn version(&self) -> u64 {
        self.version.load(Ordering::Relaxed)
    }

    /// 文件修改时间或大小变化时重新读入；解析失败保留旧配置，避免半写文件导致停摆
    fn check_and_reload(&self) {
        if !self.check {
            return;
        }
        let Some(stamp) = Self::stamp(&self.path) else {
            return;
        };
        let mut last = self.last.lock().unwrap();
        if *last == Some(stamp) {
            return;
        }
        match Config::load(&self.path) {
            Ok(new) => {
                *self.current.write().unwrap() = Arc::new(new);
                self.version.fetch_add(1, Ordering::Relaxed);
                log::info!("检测到配置变更，已重新加载: {}", self.path);
            }
            Err(e) => {
                log::warn!("配置文件已变化但解析失败，保留旧配置: {:#}", e);
            }
        }
        *last = Some(stamp);
    }
}

fn module_of<'a>(cfg: &'a Config, name: &str) -> Option<&'a config::Module> {
    let m = &cfg.modules;
    Some(match name {
        "http_identifiers" => &m.http_identifiers,
        "app_ua" => &m.app_ua,
        "dns" => &m.dns,
        "tls_sni" => &m.tls_sni,
        "stock" => &m.stock,
        "smart_home" => &m.smart_home,
        _ => return None,
    })
}

async fn drive<F, Fut>(
    store: Arc<ConfigStore>,
    name: &'static str,
    limiter: Arc<RateLimiter>,
    sem: Arc<Semaphore>,
    stats: Arc<Stats>,
    repeat_max: Option<usize>,
    one: F,
) where
    F: Fn(Arc<Config>, Arc<RateLimiter>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<usize>> + Send + 'static,
{
    use rand::Rng;
    loop {
        // 每次发送前检查配置是否被修改
        store.check_and_reload();
        let cfg = store.get();
        let module = match module_of(&cfg, name) {
            Some(m) => m.clone(),
            None => {
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if !module.enabled {
            // 禁用时短轮询，热重载启用后最多 5 秒生效
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        if module.skip_percent > 0 && rand::thread_rng().gen_range(0..100u32) < module.skip_percent
        {
            log::debug!("{} 本轮随机跳过", name);
            tokio::time::sleep(jittered(module.interval_sec, module.jitter_percent)).await;
            continue;
        }
        let cap = repeat_max.unwrap_or(cfg.network.max_repeat);
        let runs = if cap == 0 {
            0
        } else {
            rand::thread_rng().gen_range(0..=cap)
        };
        log::debug!("{} 本轮随机执行 {} 次", name, runs);
        for run in 0..runs {
            let current = store.get();
            let permit = sem.clone().acquire_owned().await;
            let _permit = match permit {
                Ok(p) => p,
                Err(_) => break,
            };
            match one(current, limiter.clone()).await {
                Ok(n) => {
                    stats.record(name, n);
                }
                Err(e) => {
                    stats.errors.fetch_add(1, Ordering::Relaxed);
                    log::warn!("{} 失败: {:#}", name, e);
                }
            }
            if run + 1 < runs {
                let wait_ms = rand::thread_rng().gen_range(250u64..1500u64);
                tokio::time::sleep(Duration::from_millis(wait_ms)).await;
            }
        }
        tokio::time::sleep(jittered(module.interval_sec, module.jitter_percent)).await;
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    // 仅正式运行时才后台化；生成配置/预览/dry-run 保持前台
    if args.daemon && !args.generate_config && !args.dry_run && !args.preview {
        daemon::daemonize(&args.log_file)?;
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("创建 tokio 运行时失败")?;
    rt.block_on(run(args))
}

fn normalize_level(s: &str) -> String {
    let level = s.trim().to_ascii_lowercase();
    match level.as_str() {
        "trace" | "debug" | "info" | "warn" | "error" | "off" => level,
        _ => {
            eprintln!("未知日志级别 {s:?}，回退 debug");
            "debug".to_string()
        }
    }
}

async fn run(args: Args) -> Result<()> {
    if args.generate_config {
        std::fs::write(&args.config, config::annotated_template())
            .with_context(|| format!("写入配置文件失败: {}", args.config))?;
        println!(
            "已生成带注释的配置（JSONC，程序可直接读取）: {}",
            args.config
        );
        return Ok(());
    }

    let initial = Config::load(&args.config)?;
    let level = normalize_level(
        args.log_level
            .as_deref()
            .unwrap_or(initial.log_level.as_str()),
    );
    env_logger::Builder::new().parse_filters(&level).init();

    if args.dry_run {
        println!("{}", serde_json::to_string_pretty(&initial)?);
        return Ok(());
    }

    if args.preview {
        for line in noise::preview(&initial) {
            println!("{}", line);
        }
        return Ok(());
    }

    let limiter = Arc::new(RateLimiter::new(
        initial.network.max_bytes_per_sec,
        initial.network.max_requests_per_minute,
    ));
    let sem = Arc::new(Semaphore::new(initial.network.max_concurrent.max(1)));
    let stats = Arc::new(Stats::default());
    let store = Arc::new(ConfigStore::new(
        args.config.clone(),
        initial,
        !args.no_check,
    ));

    {
        let cfg = store.get();
        log::info!(
            "启动 doping：字节上限 {} B/s，请求上限 {}/min，并发 {}，每轮最多 {} 次{}",
            cfg.network.max_bytes_per_sec,
            cfg.network.max_requests_per_minute,
            cfg.network.max_concurrent,
            args.repeat_max.unwrap_or(cfg.network.max_repeat),
            if args.no_check {
                "（配置热重载已禁用）"
            } else {
                "（配置热重载已启用）"
            }
        );
    }

    let mut handles = Vec::new();
    macro_rules! spawn_drive {
        ($name:literal, $one:expr) => {
            handles.push(tokio::spawn(drive(
                store.clone(),
                $name,
                limiter.clone(),
                sem.clone(),
                stats.clone(),
                args.repeat_max,
                $one,
            )));
        };
    }
    spawn_drive!("http_identifiers", |c, l| async move {
        noise::http_identifiers_one(c.as_ref(), l.as_ref()).await
    });
    spawn_drive!("app_ua", |c, l| async move {
        noise::app_ua_one(c.as_ref(), l.as_ref()).await
    });
    spawn_drive!("dns", |c, l| async move {
        noise::dns_one(c.as_ref(), l.as_ref()).await
    });
    spawn_drive!("tls_sni", |c, l| async move {
        noise::tls_one(c.as_ref(), l.as_ref()).await
    });
    spawn_drive!("stock", |c, l| async move {
        noise::stock_one(c.as_ref(), l.as_ref()).await
    });
    spawn_drive!("smart_home", |c, l| async move {
        noise::smart_home_one(c.as_ref(), l.as_ref()).await
    });

    let shutdown = {
        let store = store.clone();
        let limiter = limiter.clone();
        async move {
            let start = std::time::Instant::now();
            let mut seen = store.version();
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let v = store.version();
                if v != seen {
                    seen = v;
                    let c = store.get();
                    limiter.update(
                        c.network.max_bytes_per_sec,
                        c.network.max_requests_per_minute,
                    );
                    log::info!(
                        "限速已更新：{} B/s，{}/min（并发上限需重启生效）",
                        c.network.max_bytes_per_sec,
                        c.network.max_requests_per_minute
                    );
                }
                let run_secs = store.get().network.run_seconds;
                if run_secs > 0 && start.elapsed().as_secs() >= run_secs {
                    return;
                }
            }
        }
    };

    tokio::select! {
        r = tokio::signal::ctrl_c() => {
            log::info!("收到退出信号: {:?}", r.is_ok());
        }
        _ = shutdown => {
            log::info!("到达运行时长上限，退出");
        }
    }

    for h in handles {
        h.abort();
    }
    stats.print();
    Ok(())
}
