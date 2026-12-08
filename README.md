# doping

在光猫/路由器所在局域网内运行的**低带宽噪声生成器**。它不修改路由器、不接触监控进程，只是在网络中产生一批"看起来像真人上网"的随机请求，让光猫内置的监控软件采集到大量互相矛盾的假画像，从而稀释真实数据。

感谢
https://github.com/lazyalex616/m01-b01-inner
https://github.com/amehareko/m01-b01-inner-analysis

> 仅用于**自己拥有或获授权管理**的网络中的隐私防护。不要用它伪造他人数据、规避计费或干扰运营商网络。

## 1. 它针对哪些采集点

分析对象是 `m01-b01-inner-analysis/03-source` 里的 Lua 模块。各模块与本工具的对应关系：

| 监控模块 | 采集内容 | 本工具注入方式 |
|---|---|---|
| `xid.lua` | 从 HTTP 的 URL query / Referer / Cookie 提取 imei、imsi、oaid、idfa、androidid、phone、model、经纬度等 | `http_identifiers`：把这些键值塞进明文请求 |
| `http.lua` | 明文 HTTP 的 url/ref/ua/cookie/method | `http_identifiers`、`app_ua` |
| `https.lua`、`quic.lua` | TLS ClientHello 的 SNI 域名 | `tls_sni`：手写 ClientHello |
| `dns.lua` | 源端口 53、有 A/AAAA 应答的 DNS 查询（NXDOMAIN 被丢弃） | `dns`：只查真实可解析域名 |
| `coll_domain.lua` | 域名访问画像、股票代码（eastmoney/10jqka/xueqiu） | `http_identifiers` + `stock` |
| `appsig_bin.lua`、`dmpapp.lua` | 按 UA/域名/payload 命中的 appid，形成 app_daily | `app_ua`：真实 App UA |
| `domain_dip.lua` | 固定智能家居域名列表 | `smart_home` |
| `topo.lua` | 终端清单（MAC/IP/hostname/厂商） | **不伪造**，需 DHCP/ARP 层干扰，风险大，未实现 |

关键限制：

- 明文 HTTP 才能看到 URL/Referer/Cookie；HTTPS 内只能看到 SNI。
- `dns.lua` 只记录有应答的查询，随机 NXDOMAIN 子域无效。
- `dmpapp.lua` 会过滤基础协议 appid（HTTP/DNS/SSL 等），所以 `app_ua` 必须用**具体 App** 的 UA。
- TLS 1.3 ECH 会加密 SNI，此时 `tls_sni` 无效。

## 2. 构建

需要 Rust 1.70+（Linux / Windows 均可）。

```bash
cargo build --release
```

产物：

- Linux：`target/release/doping`
- Windows：`target\release\doping.exe`

## 3. 运行

```bash
# 生成默认配置
./doping --generate-config --config config.json

# 预览各模块一次将要发送的内容（不联网，确认关键字是否符合预期）
./doping --config config.json --preview

# 正式运行（前台）
./doping --config config.json

# 后台运行（Linux 双 fork + setsid；Windows 脱离控制台）
./doping --config config.json --daemon --log-file doping.log

# 禁用配置热重载（只使用启动时读入的配置）
./doping --config config.json --no-check

# 日志级别（默认 debug，可覆盖为 info/warn/error/off）
./doping --config config.json --log-level info

# 每轮每模块最多随机执行 3 次（0 表示本轮不发，默认取配置 max_repeat=5）
./doping --config config.json --repeat-max 3

# 只打印解析后的配置
./doping --config config.json --dry-run
```

Windows：

```bat
doping.exe --config config.json
doping.exe --config config.json --daemon --log-file doping.log
```

`--daemon` 在 Linux 上 fork 到后台并写日志文件；在 Windows 上以隐藏窗口的分离进程重启自身，日志同样写入 `--log-file`。前台运行按 `Ctrl+C` 退出并打印统计。`network.run_seconds > 0` 时到点自动退出。

日志级别默认 `debug`（见下节），也可用 `--log-level info` 临时降低；命令行优先于 `config.json` 的 `log_level`。

## 4. 配置说明（config.json）

### log_level —— 日志级别

`config.json` 顶层字段，默认 `debug`。优先级：`--log-level` 命令行 > `config.json` > 默认 `debug`。

| 值 | 记录内容 |
|---|---|
| `trace` | 最详细（当前实现同 debug） |
| `debug` | 每次发送的目标 URL、UA、DNS 域名、股票代码、整轮跳过原因，以及每轮的收发字节与响应摘要（试用阶段推荐） |
| `info` | 每轮完成的发送/接收字节、HTTP 响应首行或 DNS 应答 IP、失败、启动与配置重载 |
| `warn` / `error` | 只记录异常 |
| `off` | 关闭日志 |

### 配置热重载（默认开启）

启动时记录配置文件的修改时间与大小；每个模块在**每次发送前**比对一次，发现变化就重新读入整个 `config.json`，无需重启。

- 生效范围：模块开关、周期、抖动/跳过比例、所有内容池（域名、UA、关键字、靶站），以及 `network.max_bytes_per_sec` / `max_requests_per_minute`（约 1 秒内更新）。
- `network.max_concurrent` 需重启生效。
- 新配置解析失败时保留旧配置并记录警告，不会因编辑器写到一半的文件而停摆。
- 用 `--no-check` 关闭热重载。

### 配置格式（JSONC）与占位符

配置支持 `//` 与 `/* */` 注释，推荐保存为 `config.jsonc`；程序读取时会自动剥离注释再解析。`--generate-config` 生成的是带注释的模板（`config.example.jsonc`）。

`http.targets` 里的 URL 支持占位符，每次请求时用内存中随机生成的假值填充：

| 占位符 | 示例值 |
|---|---|
| `{latitude}` / `{longitude}` | `39.908742` / `116.397026` |
| `{imsi}` | `460123456789012` |
| `{imei}` / `{meid}` | `860123456789012` / `A1B2C3D4E5F607` |
| `{phone}` | `13812345678` |
| `{oaid}` / `{idfa}` / `{idfv}` | UUID 形式 |
| `{android_id}` / `{mac}` / `{hmac}` / `{caid}` / `{bdid}` | 十六进制串 |
| `{model}` / `{device_type}` / `{stbType}` | `Pixel 7` / `phone` / 十六进制串 |

例：`http://detectportal.firefox.com/success.txt?latitude={latitude}&imsi={imsi}`
运行时变成 `...?latitude=28.442204&imsi=460594506013920`，每次不同。未知占位符原样保留；URL 里已有的键不会被重复注入。

### network —— 全局安全阀

| 字段 | 含义 | 默认 |
|---|---|---|
| `max_bytes_per_sec` | 全局字节预算（近似） | 4096 |
| `max_requests_per_minute` | 每分钟请求硬上限 | 30 |
| `max_concurrent` | 最大并发连接 | 2 |
| `connect_timeout_ms` / `read_timeout_ms` | 连接/读取超时 | 3000 / 1500 |
| `read_max_bytes` | 每个响应最多读多少字节就关闭 | 512 |
| `run_seconds` | 运行秒数，0 表示常驻 | 0 |
| `max_repeat` | 每轮每模块随机执行 `0..=该值` 次，0 表示不发 | 5 |

### modules —— 各模块开关与频度

每个模块是 `{ "enabled": true, "interval_sec": 60, "jitter_percent": 30, "skip_percent": 0 }`。

每轮还会随机执行 `0..=network.max_repeat` 次（`--repeat-max` 可临时覆盖），多次之间间隔 250–1500 ms，避免突发；`skip_percent` 再叠加一层整轮跳过。

| 字段 | 含义 |
|---|---|
| `enabled` | 是否启用 |
| `interval_sec` | 基础周期（秒） |
| `jitter_percent` | 周期随机抖动百分比，0–90；实际间隔在 `interval*(1±jitter%)` 内 |
| `skip_percent` | 整轮跳过的概率百分比，0–100；模拟“这轮没上网” |

模块：

- `http_identifiers`：明文 HTTP 标识注入
- `app_ua`：真实 App UA
- `dns`：DNS 查询噪声
- `tls_sni`：TLS SNI 噪声
- `stock`：股票画像噪声
- `smart_home`：智能家居域名噪声

### dns

- `servers`：DNS 服务器，默认阿里/腾讯/114。
- `domains`：真实可解析域名池（必须是能返回 A 记录的域名）。
- `use_random_subdomain`：开启后查 `<随机>.<wildcard_suffix>`。
- `wildcard_suffixes`：`sslip.io`、`nip.io` 这类任意子域都能解析的域名。

### http

- `targets`：必须是 `http://` 且端口 80，返回体尽量小。
- `user_agents`：普通浏览器 UA 池。
- `identifier_keys`：会被 `xid.lua` 采集的键名。
- `referer_hosts`：Referer 里的域名池。

### stock

- `domains`：`coll_domain.lua` 内置的行情域名。
- `code_count`：单次请求 URL 里带几个随机 6 位代码。
- `batch_min` / `batch_max`：每轮连续请求几只股票（含端点），模拟“连续看多只”。
- `skip_percent`：单只股票请求被跳过的概率，0–100。

### keywords

- `models` / `brands` / `android_versions`：设备型号、品牌、安卓版本池。
- `phone_prefixes`：手机号前两位。
- `lng_range` / `lat_range`：经纬度范围（默认覆盖中国）。
- `app_uas`：真实 App 的 User-Agent。
- `smart_home_domains`：`domain_dip.lua` 的固定域名列表。
- `extra_domains`：额外希望污染的域名，会并入 DNS 池。

## 5. 关键字建议

`xid.lua` 的校验规则决定了"什么格式才像真的"。建议按下面生成：

| 键 | 建议格式 | 本工具生成 |
|---|---|---|
| `imei` | `86` + 13 位数字（共 15 位） | `gen_imei` |
| `imsi` | `460` + 12 位数字（共 15 位） | `gen_imsi` |
| `meid` | 14 位大写 HEX | `gen_meid` |
| `idfa` / `idfv` | `8-4-4-4-12` 大写 HEX | `gen_uuid_like(true)` |
| `oaid` | `8-4-4-4-12` 小写 HEX | `gen_uuid_like(false)` |
| `androidid` / `android_id` | 16 位小写 HEX | `gen_hex(16,false)` |
| `mac` / `hmac` | 12 位 HEX（无分隔） | `gen_hex(12,false)` |
| `phone` | `1[3-9]` + 9 位数字 | `gen_phone` |
| `model` | 主流机型，如 `iPhone 15 Pro`、`SM-S9180` | 型号池 |
| `device_type` | `phone` / `tablet` / `tv` / `watch` / `pc` | 设备池 |
| `latitude` | 中国纬度 18.0–53.5 | 随机 |
| `longitude` / `longtitude` | 中国经度 73.0–135.0 | 随机 |
| `caid` / `bdid` / `stbType` | 随机串（无强校验） | 随机 HEX/数字 |
| 股票代码 | 沪深 6 位：`600/601/603/000/002/300/688/830` + 3 位 | 随机 |
| App UA | 微信、QQ、抖音、淘宝、支付宝、B 站、小红书、高德、美团、网易云 | `keywords.app_uas` |

**建议**：

1. `identifier_keys` 不要只放一个，2–4 个组合更自然；本工具默认每次随机取 2–4 个。
2. 手机号优先用真实号段（13x–19x），不要用 `000` 开头。
3. IMEI 的 `86` 前缀、IMSI 的 `460` 前缀是 `xid.lua` 的硬校验，别改。
4. 型号/UA 要与 `device_type` 大致自洽（iPhone 配 iOS UA）。
5. 股票代码用真实前缀，`coll_domain.lua` 的正则只认 6 位数字。
6. `app_uas` 建议定期替换为当前版本（规则库会更新），可从自己手机抓真实 UA。

## 6. 随机性设计

为避免固定节拍和固定内容被识别为机器流量：

- 每个模块的触发间隔在 `interval_sec` 基础上按 `jitter_percent` 抖动；抖动在上一轮结束后计算，不会累积漂移。
- 每轮随机执行 `0..=max_repeat` 次（默认 5），多次之间停 250–1500 ms；随机到 0 次即本轮不发。
- `http.targets` 中的 `{占位符}` 每次请求重新生成，同一条配置每轮内容都不同。
- `skip_percent` 让整轮请求按概率不发生，模拟“这轮没上网”；股票模块还会对单只请求再跳过一次。
- `http_identifiers` 每次从 `identifier_keys` 随机取 2–4 个键，Referer、Cookie、UA 独立随机组合。
- `stock` 每轮连续请求 `batch_min..batch_max` 只股票，每只之间停 0.5–3 秒，域名和代码都重新随机。
- `dns`/`tls_sni` 在随机子域、随机域名之间选择；DNS 每次随机选一个服务器。
- 所有注入值（MAC、IMEI、手机号、型号、经纬度、UA、域名、股票代码）都由进程内随机数在内存中生成，**不读取本机 MAC、主机名、用户名、IP 或任何本地文件内容**（只读用户提供的 `config.json`）。源 IP/源端口由操作系统网络栈分配，属于不可避免的传输层信息。

## 7. 频度建议与带宽估算

单次开销：HTTP 请求约 400–700 字节，DNS 约 30–90 字节，TLS ClientHello 约 130 字节。

| 档位 | http_identifiers | dns | tls_sni | stock | max_rpm | max_bytes | 估算 |
|---|---|---|---|---|---|---|---|
| 保守 | 300s | 300s | 300s | 1800s | 10 | 2048 | < 0.3 KB/s |
| 中等（默认） | 60s | 90s | 120s | 300s | 30 | 4096 | 0.5–1.5 KB/s |
| 激进 | 20s | 30s | 30s | 120s | 60 | 16384 | 2–5 KB/s |

即使激进档，也远低于正常视频/下载流量，不会拥塞家庭宽带；`max_requests_per_minute` 和 `max_concurrent` 是最终硬闸。

## 8. 注意事项与局限

- 明文 HTTP 靶站若返回 301 到 HTTPS，请求行/头仍会在局域网被解析，注入有效；但响应体尽量不读。
- HTTPS 内 URL 不可见，只能污染 SNI 域名。
- DNS 噪声必须用真实域名；开启 `use_random_subdomain` 时务必配 `sslip.io`/`nip.io` 这类通配解析域。
- 不伪造终端清单（`topo.lua`），避免 DHCP/ARP 干扰导致断网。
- `app_ua` 的命中率取决于路由器下发的规则版本；UA 越接近真实越有效。
- 首次运行前建议 `--preview` 检查注入内容，再逐步调频。
- Windows 首次运行需在防火墙提示中允许出站。
