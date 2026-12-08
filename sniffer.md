# sniffer.md —— 光猫监控软件截获并上传的信息清单

分析对象：天邑 TEWA-766G 电信定制固件中的 `m01-b01-inner` 用户态进程与 `m01_b01.ko` 内核模块。
数据来源分三层：

1. **内核态抓包**（`m01_b01.ko`）：`http_engine`、`dns_engine`、`ssl_engine`、`pktpolicy`，负责解析全屋流量。
2. **宿主 API**（root 进程向光猫查询）：终端表、DHCP 租约、WAN 信息、Wi-Fi 信息。
3. **本地指纹库**（`conf_init.bin`）：55 条 MAC → 品牌/型号/osid 映射，识别在本地完成。

Lua 模块把三路数据归并后，经 5 个 `*.189cube.com` 通道上报。

---

## 1. 上报通道

| 地址 | 用途 | 典型周期 |
|---|---|---|
| `b01-data-reported.189cube.com:7890` | 业务数据（`__svr_data`，JSON/TLV） | 1800 s |
| `b01.189cube.com:7870` | 运维指令、原始报文、域名画像 | 600 s 级 |
| `message.189cube.com:9890` | 应用策略下发 | 事件驱动 |
| `xapp.189cube.com:7870/7872` | 应用识别规则 | 事件驱动 |
| `term.189cube.com:7870` | 特征采集 | 事件驱动 |

`sys` 模块还支持服务端通过 `load()` 执行任意 Lua 字符串（样本见 `samples/remote_lua_*.lua`），属于远程控制面，不在本文统计范围。

---

## 2. 截获字段与示例

以下示例均为**按源码字段构造的示意数据**，不是真实用户数据。

### 2.1 网关与宽带身份（`topo.lua` → `gw_info`）

17 个字段，默认 86400 s 一次；有终端上下线时按 3600 s 加速。

```json
{
  "gw_info": {
    "sn": "2893********************",
    "loid": "***********",
    "pppoe": "***********",
    "mac": "************",
    "wan_ip": "203.0.113.10",
    "lan_ip": "192.168.1.1",
    "dns": "203.0.113.53",
    "model": "TEWA-766G",
    "vendor": "tianyi",
    "2g_ssid": "SSID-REDACTED-2G",
    "5g_ssid": "SSID-REDACTED-5G",
    "2g_channel": 10,
    "5g_channel": 36,
    "online_time": 11030,
    "rx_bytes": 154726400,
    "tx_bytes": 16588800,
    "Devname": "device-01"
  }
}
```

可直接定位到设备与缴费人：`sn`、`loid`、`pppoe`、`mac`。

### 2.2 家庭终端清单（`topo.lua`，每台 29 字段）

实测单次上报 64 台。字段全集：

```
mac ip hostname devname brand model os dev_type dev_subtype par_mac ctei
acc_type acc_port acc_speed power_level active online_time last_active_time
last_inactive_time rxbytes txbytes pkt_total pkt_loss sta_rxpkt_total
sta_rxpkt_retry sta_rxpkt_fail sta_txpkt_total sta_txpkt_retry sta_txpkt_fail
```

示意记录：

```json
{
  "mac": "48F3F3A00000",
  "ip": "192.168.1.10",
  "hostname": "host-01",
  "devname": "device-01",
  "brand": "天猫",
  "model": "智能音箱",
  "dev_subtype": "音箱",
  "os": "other",
  "acc_port": "2.4G-1",
  "power_level": -3,
  "online_time": 10947,
  "rxbytes": 1126400,
  "txbytes": 12288000,
  "last_active_time": "1970-01-01 08:01:22"
}
```

`power_level`（Wi-Fi 信号强度）+ `acc_port`（哪个射频口）可反推设备在家中的大致位置；`hostname`/`devname` 常含姓名、门牌。

### 2.3 明文 HTTP 元数据（`http.lua` → `http_data`）

内核只对明文 HTTP 解析；HTTPS 内看不到。

```json
{
  "type": "http_data",
  "mac": "48:F3:F3:A0:00:00",
  "ip": "192.168.1.10",
  "sport": 51234,
  "dport": 80,
  "dstip": "203.0.113.20",
  "ts_sec": 1765100000,
  "ts_usec": 123456,
  "method": 1,
  "url": "http://example.com/path?imei=86xxxxxxxxxxxxx&oaid=xxxxxxxx",
  "ref": "http://www.baidu.com/",
  "ua": "Mozilla/5.0 (Linux; Android 13; Pixel 7) ... MicroMessenger/8.0.42",
  "cookie": "uid=ae3f88a3f0a4b496; sessionid=a8d6bf4cdadfd564",
  "appid": 6,
  "ruleid": 0,
  "proto": 6
}
```

`method` 是内核枚举值；`appid`/`ruleid` 是应用识别结果。

### 2.4 TLS SNI（`https.lua` / `quic.lua` → `https_domain`）

只需一个 ClientHello，SNI 明文可见。

```json
{
  "type": "https_domain",
  "mac": "48:F3:F3:A0:00:00",
  "sip": "192.168.1.10",
  "dip": "203.0.113.21",
  "sport": 51235,
  "dport": 443,
  "appid": 7,
  "ruleid": 0,
  "domain": "www.example.com",
  "timestamp": "1765100000"
}
```

### 2.5 DNS 记录（`dns.lua` → `dns_info_v2`）

只记录**有 A/AAAA 应答**的响应；NXDOMAIN 被丢弃。

```json
{
  "type": "dns_info_v2",
  "mac": "48:F3:F3:A0:00:00",
  "user_ip": "192.168.1.10",
  "server_ip": "223.5.5.5",
  "domain": "www.example.com",
  "ip": "93.184.216.34,93.184.216.35"
}
```

### 2.6 用户身份标识（`xid.lua` → `x_id_info`）

从 HTTP 的 **URL query / Referer / Cookie** 中按键名和值格式提取 16 类标识，按 MAC 归并，1800 s 上报一次。

采集键（键名小写匹配）：`phone`、`imei`、`imsi`、`meid`、`idfa`、`idfv`、`oaid`、`androidid`、`bdid`、`caid`、`hmac`、`model`、`device_type`、`stbType`、`latitude`、`longtitude`。

值校验（只收合法格式）：

```
phone = ^1[3-9][0-9]{9}$
imei  = ^(86|35)[0-9]{13,15}$
imsi  = ^460[0-9]{12}$
idfa  = ^[0-9A-F]{8}(-?[0-9A-F]{4}){3}-?[0-9A-F]{12}$
meid  = ^[0-9A-F]{14}$
hmac  = ^[0-9a-fA-F]{12}$
```

示意上报：

```json
{
  "type": "x_id_info",
  "period": 1800,
  "time": "1765100000",
  "mac": "48:F3:F3:A0:00:00",
  "osid": 0,
  "hostname": "host-01",
  "appid": 6,
  "host": "example.com",
  "query": "imei=861234567890123;oaid=7f4de940e08dc13d4f6bb089b40e6e32",
  "referer": "phone=13800138000",
  "cookie": "androidid=4fe60f547c89ef81;model=Pixel 7",
  "count": 3
}
```

`mac` + `host` + `appid` 让"哪个手机号/IMEI 来自哪台设备、访问哪个站点"可以一一对应。

### 2.7 域名与股票画像（`coll_domain.lua`）

订阅 HTTP/HTTPS 事件，按 `mac + domain + 类型` 合并 PV/时长/会话，上报为 JSON 数组。

```json
[
  {
    "type": "domain",
    "mac": "48:F3:F3:A0:00:00",
    "domain": "www.example.com",
    "pv": 12,
    "duration": 3,
    "session": 2,
    "osid": 0,
    "first_time": "1765090000",
    "update_time": "1765100000",
    "upload_time": "1765100100",
    "session_period": 1800,
    "upload_period": 600,
    "refer": "www.baidu.com",
    "domain_type": 1
  },
  {
    "type": "stock",
    "mac": "48:F3:F3:A0:00:00",
    "domain": "quote.eastmoney.com",
    "pv": 4,
    "duration": 1,
    "session": 1,
    "osid": 0,
    "first_time": "1765090000",
    "update_time": "1765100000",
    "upload_time": "1765100100",
    "session_period": 1800,
    "upload_period": 600,
    "stock_code": "600519"
  }
]
```

`domain_type`：1 = HTTP，2 = HTTPS。内置股票域名与提取规则：

| 域名 | 提取方式 |
|---|---|
| `gbapi.eastmoney.com`、`ai.10jqka.com.cn` | URL 的 `[?&]code=%u*(%d+)` |
| `www.iwencai.com` | URL 的 `[?&]q=%u*(%d+)` |
| `stockpage.10jqka.com.cn`、`xueqiu.com` | 路径 `[^/]/%u*(%d+)/?` |
| `quote.eastmoney.com`、`myfavor.eastmoney.com` | Referer `[^/]/%a*(%d+).html` |

### 2.8 应用使用画像（`dmpapp.lua` → `app_daily`）

内核按 `(ip, mac, appid)` 统计命中次数，60 s 拉取，按周期上报。基础协议 appid（HTTP/DNS/SSL 等）被过滤，只有具体 App 才会上报。

```json
{
  "type": "app_daily",
  "mac": "48:F3:F3:A0:00:00",
  "ip": "192.168.1.10",
  "appid": 52062,
  "hit_cnt": 37,
  "time": "1765100000",
  "source": "eyI1MjA2MiI6Mzd9",
  "period": 1800,
  "osid": 0
}
```

`source` 是 base64(JSON)，内容为 `ruleid → hit_cnt` 的映射；上例解码为 `{"52062":37}`。

### 2.9 智能家居域名/DIP（`domain_dip.lua`）

命中固定域名列表或 DIP 列表时，记录 `domain:ip` 特征并上报：

```json
[
  {
    "mac": "48F3F3A00000",
    "osid": 0,
    "iscloud": 0,
    "acc_type": -1,
    "acc_port": -1,
    "elink_type": -1,
    "sigs": [
      { "type": "domain_ip", "data": ["d.rsdznjj.com.cn:223.255.253.3"] }
    ]
  }
]
```

观察列表：`smarthome.ctdevice.ott4china.com`、`d.rsdznjj.com.cn`、`l.rsdznjj.com.cn`、`iotpaprd.angelgroup.com.cn`、`zhy.znznz.cn`、`post-cn-0pp1ebxgn04.mgtt.aliyuncs.com`、`iot1.midea.com.cn`、`beli.*.tenda.com.cn`，以及 `tcljd.com` 后缀和 DIP `223.255.253.3/17/18/19/20/21/22`、`101.37.192.77`。

### 2.10 原始报文（`rawpkt.lua`）

按服务端下发的 policy（IP、端口、协议、MAC、限速）抓包，**报文本身**以 Base64 上传，不是统计值。样本配置为 600 s 一次。

```json
{
  "type": "rawpkt",
  "name": "rawpkt",
  "pkt_len": 1420,
  "time": "1765100000",
  "umac": "48f3f3a00000",
  "nol2": false,
  "data": "<原始二层帧的 Base64>"
}
```

若过滤条件命中明文 HTTP，报文里的 URL、Cookie、表单内容会原样上传，比 `http_data` 元数据更敏感。

### 2.11 摄像头与内网扫描（`onvif.lua` / `pscan.lua`）

- `onvif.lua`：ONVIF 探测内网摄像头，默认 `period=0`，但服务端可下发改为 86400 s，开关不在用户手里。
- `pscan.lua`：端口/服务扫描，配置驱动。
- `arping.lua`：ARP 探测在线设备，事件驱动。

这三类不产生用户标识，但会暴露"家里有没有摄像头、开了哪些端口"。

---

## 3. 一张总表

| 类别 | 能否关联到人 | 采集方式 | 周期 | 本工具能否污染 |
|---|---|---|---|---|
| 宽带账号 / LOID / SN | 直接 | 宿主 API | 1 天 | 否 |
| 终端清单（64 台） | 直接（MAC + 主机名） | 宿主 API | 1 天 / 1 小时 | 否（需 DHCP/ARP 伪造） |
| 手机号 / IMEI / IMSI / IDFA / OAID | 直接 | 内核 DPI + 正则 | 30 分钟 | 是（明文 HTTP） |
| URL / Referer / Cookie / UA | 间接可画像 | 内核 DPI | 10 分钟 | 是（明文 HTTP） |
| TLS SNI / 域名 | 间接可画像 | 内核 DPI | 实时 | 是（ClientHello） |
| DNS 域名 | 间接可画像 | 内核 DPI | 实时 | 是（真实域名查询） |
| 股票代码 | 间接可画像 | 内核 DPI | 配置驱动 | 是（行情域名 + code） |
| 智能家居域名 | 间接 | 内核 DPI | 配置驱动 | 是 |
| App 使用（appid） | 间接可画像 | 内核统计 | 按周期 | 是（真实 App UA） |
| 原始报文 | 取决于过滤条件 | 内核抓包 | 10 分钟 | 部分（明文内容可污染） |
| 摄像头存在性 | 间接 | ONVIF 扫描 | 1 天 | 否 |

---

## 4. 哪些字段伪造不了

- `sn`、`loid`、`pppoe`、`wan_ip`、`mac`：来自光猫自身，普通 LAN 流量无法改变。
- 终端清单：来自宿主 API 和 DHCP/ARP 表，要在二三层伪造需额外 MAC/IP，风险大，本工具不做。
- 真实流量统计 `rx_bytes`/`tx_bytes`：由内核计数，噪声只能增加、不能替换。
- 如果路由器启用了 TLS 1.3 ECH，SNI 被加密，`tls_sni` 噪声失效。

---

## 5. 本工具（doping）的对应关系

| 采集面 | doping 模块 | 注入内容 |
|---|---|---|
| `x_id_info` + `http_data` | `http_identifiers` | URL query / Referer / Cookie 里的假 IMEI、IMSI、OAID、IDFA、AndroidID、手机号、型号、经纬度 |
| `app_daily` | `app_ua` | 微信/QQ/抖音/淘宝等真实 App UA |
| `https_domain` | `tls_sni` | 随机真实域名的 SNI |
| `dns_info_v2` | `dns` | 真实可解析域名的 A 查询 |
| `coll_domain`（域名） | `http_identifiers`、`tls_sni` | 随机域名访问 |
| `coll_domain`（股票） | `stock` | 行情域名 + 连续多只随机 6 位代码 |
| `domain_dip` | `smart_home` | 智能家居固定域名 |

所有注入值均由进程内随机数生成，**不读取本机 MAC、主机名、IP、用户名或任何本地文件内容**（除用户自己的 `config.json`）。源 IP/源端口由操作系统网络栈分配，属于不可避免的传输层信息。
