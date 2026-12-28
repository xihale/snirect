# 移动端使用指南（Android / iOS）

本文档介绍 Android 与 iOS 客户端的运行模式、应用分流、规则管理、快捷控制、系统自动化，以及跨平台 JSON 设置备份与恢复流程。移动端根证书安装与系统信任步骤请参考 [证书信任与客户端配置](cert.md)。

## Android 运行模式（VPN 与独立代理模式）

Snirect Android 端默认通过本地 VPN（`VpnService` + gVisor netstack）接管流量，同时也支持**独立 HTTP/HTTPS 代理模式**，便于与 WireGuard、Tailscale、AdGuard 等其他 Android VPN 并存，避免抢占系统唯一的 `VpnService` 通道。

在应用内进入 **设置 → 网络 → 运行模式** 可在两种模式间切换：

- **VPN 模式（默认）**：基于 `VpnService` 接管应用流量，支持应用黑白名单与自动排除证书固定应用。
- **代理模式（独立前台 HTTP/HTTPS 代理）**：不创建系统 VPN，直接启动本地前台代理服务（`SnirectProxyService`）：
  1. 在 **设置 → 网络** 中将 **运行模式** 切换为 **代理**。
  2. 按需调整 **代理地址**（默认 `127.0.0.1`，仅本机回环；如需供局域网其他设备使用可改为 `0.0.0.0`）和 **代理端口**（默认 `8080`，有效范围 `1–65535`）。
  3. 返回首页启动代理后，在系统 Wi-Fi 代理设置或支持自定义 HTTP/HTTPS 代理的应用中填入对应的地址与端口即可生效。

## Android 通知栏快捷控制

在 VPN 模式下运行时，Snirect 会在系统通知栏常驻一条静默前台通知，无需打开应用即可快速操作：

- **运行中通知**：提供 **暂停**（临时停止 VPN 通道并保留恢复入口）与 **断开**（完全停止服务）两个快捷按钮。
- **已暂停通知**：点击 **暂停** 后通知会切换为已暂停状态，点击 **恢复** 即可一键重新拉起 VPN。

> Android 13+ 需授予应用通知权限（`POST_NOTIFICATIONS`），通知栏快捷控制按钮才能正常显示。

## Android 规则管理

进入 **设置 → 规则管理** 可在手机端查看并管理分层规则（修改后按规则优先级叠加生效）：

- **上游规则**：查看上次同步状态、规则条数与规则源，支持手动同步上游 Cealing-Host 规则或重置回内置默认规则。
- **自定义规则**：添加、编辑或删除本地自定义 SNI 改写与 Hosts 映射规则（叠加在内置与上游规则之上）。
- **排除域名**：将指定域名或通配符加入直连排除列表，命中的域名将跳过 SNI 改写并保持 TLS 原样透传。

## Android 应用分流与排除

使用证书固定（Certificate Pinning）或不信任用户根 CA 的 Android 应用（如网银、部分社交或游戏客户端）在经过本地代理时会发生 TLS 握手失败。Snirect Android 端在 VPN 模式下支持**自动排除**与**手动排除**，让这些应用绕开本地 VPN 直接联网：

### 自动排除

- 在应用设置中开启自动排除后，若某个应用在 **2 分钟内累计 3 次**拒绝代理证书导致握手中断，引擎会自动将其包名加入排除列表，并重启本地 VPN 使分流生效（全机网络会短暂中断）。
- 若关闭自动排除，证书固定应用将持续连接失败，需手动添加到排除列表。

### 管理与手动排除（「已自动排除的应用」）

打开应用内的 **已自动排除的应用** 页面即可管理当前被移出 VPN 的应用列表：

1. **手动添加应用**：点击右上角 **添加**，在弹窗中按应用名称或包名搜索，或切换 **显示系统应用** 勾选目标应用（Snirect 自身与已排除应用会自动过滤）。
   - 该选择器需要授予 `QUERY_ALL_PACKAGES`（读取已安装应用列表）权限；若未授予，请按页面提示开启后返回。
2. **移除单个应用**：点击条目右侧的移除按钮，将其移出排除列表。
3. **清空全部**：点击 **清空全部** 一次性重置排除列表。
4. **生效时机**：添加或移除后页面顶部会提示待重启 VPN；重新启动 VPN 后，被移除的应用会恢复经过 Snirect 代理，新添加的应用则绕开 VPN 直连。

## iOS 规则管理、按需连接与系统自动化

### 规则管理

进入 **设置 → 规则管理** 可管理 iOS 端的规则分层与本地覆盖：

- **上游规则**：手动同步上游 Cealing-Host 规则或重置回内置默认规则。
- **自定义 SNI 改写与 Hosts 映射**：分别添加、编辑或删除自定义 SNI 规则与目标 Host 映射；连接中修改支持热重载提示或按需重连生效。
- **排除域名**：将指定域名加入排除列表，使其原样透传直连。
- **规则导入与导出**：支持将自定义规则导出为 JSON 文件，或从 JSON 文件预览并导入。

### 按需连接（Connect On Demand）

进入 **设置 → 按需连接** 可配置系统级自动拉起规则，使隧道在设备重启或系统回收扩展内存后自动恢复：

- **前置要求**：启用 **按需连接** 前必须先安装并完全信任 Snirect Root CA，否则界面会阻止开启并引导完成证书配置，避免全局 HTTPS 连接失败。
- **适用网络与 Wi-Fi 规则**：支持按网络接口类型（如所有网络、仅 Wi-Fi、仅蜂窝网络）控制生效范围，并可在启用 Wi-Fi 时进一步配置 **Wi-Fi 匹配模式** 与 **Wi-Fi 名称（SSID）** 列表（手动输入，区分大小写）。
- **手动断开行为**：在首页手动断开连接时会暂时挂起按需连接，直到下次手动连接时自动恢复。

### 快捷指令（Shortcuts）与控制中心小组件

- **快捷指令与 Siri（App Intents）**：iOS 端内置 4 个无需打开前台应用即可执行的系统动作，可用于「快捷指令」自动化或 Siri 语音触发：
  - **Start Snirect**：启动 Snirect 隧道
  - **Stop Snirect**：停止 Snirect 隧道
  - **Toggle Snirect**：切换隧道开关状态
  - **Get Snirect Status**：查询当前隧道状态（`Connected` / `Connecting` / `Disconnecting` / `Disconnected`）
- **控制中心开关（iOS 18+）**：支持在系统控制中心添加 **Snirect** 控制小组件，直接查看运行状态并一键启停隧道。

## 跨平台 JSON 设置备份与恢复（Android & iOS）

Android 与 iOS 客户端使用统一的 JSON 备份格式（`schema_version: 1`，默认文件名 `snirect-settings-backup.json`，文件大小上限 **1 MiB**），便于在同一设备重装或在 Android 与 iOS 之间迁移通用网络配置。

- **安全边界**：导出的 JSON **不包含根 CA 私钥与运行日志**，可放心保存或跨设备传输。
- **预校验保护**：导入前会完整校验 JSON 语法、`schema_version` 以及各字段合法性（DNS 地址、端口、MTU、包名、日志级别等）；任意字段校验失败都会中止导入，**不会修改任何现有配置**。

### 导出与导入入口

- **Android**：进入 **设置 → 备份与重置**
  - **导出设置**：保存为 JSON 文件。
  - **导入设置**：选择 Android 或 iOS 导出的 JSON 备份，预览来源平台与可恢复项，并可按需单独勾选 **通用与网络设置** 和/或 **应用过滤列表** 后确认导入。
  - **恢复默认设置**：将 DNS、网络规则与应用过滤列表恢复为出厂默认值，**保留已安装的 CA 根证书**。
- **iOS**：进入 **设置 → 备份与重置**
  - **导出设置**：通过系统文件选择器导出 `snirect-settings-backup.json`。
  - **导入设置**：选择 Android 或 iOS 导出的 JSON 备份，预览来源平台与将恢复的字段清单后确认导入。
  - **恢复默认设置**：恢复出厂默认配置，**保留已安装的 CA 根证书**。

### 备份结构与跨平台字段对照

| 分区 | 适用平台 | 包含字段 |
| :--- | :--- | :--- |
| 顶层元数据 | Android & iOS | `schema_version`（当前为 `1`）、`platform`（`android` / `ios`）、`exported_at`（ISO-8601 时间戳） |
| `shared` | Android & iOS 互通 | `nameservers`（上游 DNS）、`bootstrap_dns`（引导 DNS）、`log_level`（`debug`/`info`/`warn`/`error`）、`ipv6`、`check_hostname`（`strict`/`loose`/`off` 或布尔值）；iOS 还会在此分区导出 `custom_rules_json`、`exclude_domains`、`rule_update_urls` |
| `android` | 仅 Android | `mtu`、`ipv6_mode`、`bypass_lan`、`activate_on_startup`、`activate_on_boot`、`skip_cert_check`、`language`、`auto_update_check`、`update_check_interval`、运行模式与代理配置（`run_mode`、`proxy_host`、`proxy_port`）、规则配置（`custom_rules_json`、`exclude_domains`、`rule_update_urls`），以及应用过滤列表（`filter_mode`、`whitelist_packages`、`auto_blacklist_enabled`、`auto_excluded_packages`） |
| `ios` | 仅 iOS | `port`、按需连接（`on_demand_enabled`、`on_demand_interface`、`on_demand_ssid_mode`、`on_demand_ssids`） |

> 跨平台导入时，两端会自动应用 `shared` 中的通用配置并忽略另一平台的专属分区（例如在 iOS 导入 Android 备份时，仅恢复 DNS、IPv6、日志级别、主机名校验等 `shared` 字段；在 Android 导入 iOS 备份时，自动将 `shared.ipv6` 映射为对应 IPv6 模式且跳过应用过滤列表）。
