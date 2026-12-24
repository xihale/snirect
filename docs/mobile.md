# 移动端使用指南（Android / iOS）

本文档介绍 Android 端应用分流排除，以及 Android 与 iOS 通用的 JSON 设置备份与恢复流程。移动端根证书安装与系统信任步骤请参考 [证书信任与客户端配置](cert.md)。

## Android 应用分流与排除

使用证书固定（Certificate Pinning）或不信任用户根 CA 的 Android 应用（如网银、部分社交或游戏客户端）在经过本地代理时会发生 TLS 握手失败。Snirect Android 端支持**自动排除**与**手动排除**，让这些应用绕开本地 VPN 直接联网：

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
| `shared` | Android & iOS 互通 | `nameservers`（上游 DNS）、`bootstrap_dns`（引导 DNS）、`log_level`（`debug`/`info`/`warn`/`error`）、`ipv6`、`check_hostname`（`strict`/`loose`/`off` 或布尔值）；iOS 还会导出 `custom_rules_json`、`exclude_domains`、`rule_update_urls` |
| `android` | 仅 Android | `mtu`、`ipv6_mode`、`bypass_lan`、`activate_on_startup`、`activate_on_boot`、`skip_cert_check`、`language`、`auto_update_check`、`update_check_interval`，以及应用过滤列表（`filter_mode`、`whitelist_packages`、`auto_blacklist_enabled`、`auto_excluded_packages`） |
| `ios` | 仅 iOS | `port`、按需连接（`on_demand_enabled`、`on_demand_interface`、`on_demand_ssid_mode`、`on_demand_ssids`） |

> 跨平台导入时，两端会自动应用 `shared` 中的通用配置并忽略另一平台的专属分区（例如在 iOS 导入 Android 备份时，仅恢复 DNS、IPv6、日志级别、主机名校验等 `shared` 字段；在 Android 导入 iOS 备份时，自动将 `shared.ipv6` 映射为对应 IPv6 模式且跳过应用过滤列表）。
