# 证书信任与客户端配置

根证书路径（可使用 `snirect cert status` 查看）：

- **Linux**：`~/.config/snirect/certs/root.crt`
- **macOS**：`~/Library/Application Support/snirect/certs/root.crt`
- **Windows**：`%APPDATA%\snirect\certs\root.crt`

执行 `snirect cert install` 会在缺少根 CA 时自动生成并安装到系统信任库：

- **Linux**：安装到系统信任库；若系统安装了 `certutil`，还会自动发现并初始化（缺少 `cert9.db` 时自动执行 `certutil -N`）Chrome/Chromium/Edge/Brave 与 Steam 的 NSS 数据库（`~/.pki/nssdb`、`$XDG_DATA_HOME/pki/nssdb`、Snap Chromium、Flatpak Steam 及 Flatpak Chromium 系浏览器），并自动导入原生、Snap 与 Flatpak 版 Firefox 配置文件。
- **macOS**：写入用户登录钥匙串；若通过 `brew install nss` 安装了 `certutil`，会自动探测 Homebrew 的 keg-only 路径（无需手动修改 `PATH`）并导入 Firefox 系配置文件。
- **Windows**：写入当前用户 `Root` 证书库（无需管理员权限），并自动设置用户级注册表策略 `HKCU\Software\Policies\Mozilla\Firefox\Certificates\ImportEnterpriseRoots=1` 让 Firefox 信任系统根证书库。

浏览器（Chrome / Edge / Safari）、`curl`、`git`、Go 程序默认信任系统证书库，安装后即可生效。

对于使用证书固定（Certificate Pinning）的客户端（如网银、部分桌面端软件），它们不会信任用户安装的根 CA，应通过桌面端 `pac` 文件或 Android 排除列表让其直连。以下使用独立证书库的工具需单独配置。

## Steam

在 Linux 下，确保系统已安装 `certutil`（Debian/Ubuntu：`sudo apt install libnss3-tools`；Arch/Fedora：`nss`），然后执行：

```bash
snirect cert install
```

Snirect 会自动发现原生/XDG（`~/.pki/nssdb`、`$XDG_DATA_HOME/pki/nssdb`）及 Flatpak Steam（`~/.var/app/com.valvesoftware.Steam/.pki/nssdb`）的 NSS 目录，在缺少 `cert9.db` 时自动初始化数据库并导入 `Snirect Root CA`。执行完成后彻底退出并重启 Steam 即可，可使用 `snirect cert status` 确认各存储库信任状态。

**手动备用方案**：如果未安装 `certutil` 或自动导入后 Steam 内置浏览器（`steamwebhelper`）访问商店/社区仍报错 `Invalid SSL Certificate`（`-130` / `-202`），可通过游戏内浏览器手动导入根证书：

1. 在 `Steam` → `设置` → `游戏中` 开启**在游戏中启用 Steam 叠加界面**。
2. 启动任意游戏，按 `Shift + Tab` 打开叠加界面，点击底部的**网页浏览器**。
3. 地址栏输入 `chrome://settings/certificates` 回车（若无效可试 `chrome://certificate-manager`）。
4. 切到**授权机构**（Authorities）标签页，点击**导入**（Import）。
5. 文件类型选**所有文件**，选中上述路径下的 `root.crt`（Linux 文件选择器可按 `Ctrl + H` 显示隐藏目录）。
6. 勾选**信任此证书以标识网站**，确定后彻底退出并重启 Steam。

## Firefox / Zen / Waterfox / LibreWolf / Floorp

- **Windows**：直接执行 `snirect cert install`（或 `snirect cert install --firefox`）即可，Snirect 会通过当前用户注册表策略 `HKCU\Software\Policies\Mozilla\Firefox\Certificates\ImportEnterpriseRoots=1` 启用系统根证书信任（无需管理员权限，也无需安装 `certutil`），重启浏览器生效。若使用忽略 Mozilla 策略的分支（如 Zen、Waterfox、LibreWolf），请打开 `about:config` 将 `security.enterprise_roots.enabled` 设为 `true`。
- **macOS**：安装 Homebrew `nss` 后直接运行以下命令即可（Snirect 会自动探测 Homebrew keg-only `certutil`，无需手动修改 `PATH`）：

```bash
brew install nss
snirect cert install --firefox
```

- **Linux**：安装 `certutil`（Debian/Ubuntu：`libnss3-tools`；Arch/Fedora：`nss`），关闭浏览器后执行以下命令（自动支持原生、Snap 与 Flatpak 版 Firefox 及 Zen/Waterfox/LibreWolf/Floorp）：

```bash
snirect cert install --firefox
```

## 开发工具与语言运行时

| 工具 | 默认证书来源 | 配置方式 |
| :--- | :--- | :--- |
| uv | 内置 Mozilla 根集 | `UV_SYSTEM_CERTS=1`（或 `uv --system-certs`） |
| Node.js | 内置 Mozilla 根集 | `NODE_EXTRA_CA_CERTS=<root.crt>`；v22.15+ / v24+ 可设 `NODE_USE_SYSTEM_CA=1` |
| conda | 环境内 certifi | `conda config --set ssl_verify <拼合包>` 或 `REQUESTS_CA_BUNDLE=<拼合包>` |
| pip / requests | certifi（pip ≥ 24.2 且 Python ≥ 3.10 默认读系统库） | `PIP_CERT=<拼合包>` / `REQUESTS_CA_BUNDLE=<拼合包>` |
| JVM（Java / Gradle） | 自带 `cacerts` | `keytool -importcert -cacerts -alias snirect -file <root.crt>`（默认口令 `changeit`） |

- **追加型**（`NODE_EXTRA_CA_CERTS`、`keytool`）：直接传入 `root.crt`。
- **替换型**（`PIP_CERT`、`REQUESTS_CA_BUNDLE`、conda `ssl_verify`、`SSL_CERT_FILE`）：若只填 `root.crt`，未走 MITM 的普通 HTTPS 站点会校验失败，需传入「系统根证书包 + `root.crt`」拼接后的文件：
  - **Linux**：执行 `snirect cert install` 后，`/etc/ssl/certs/ca-certificates.crt` 已包含 Snirect CA，直接指向该文件即可。
  - **macOS**：将 `root.crt` 追加到 `/etc/ssl/cert.pem` 副本后指向该副本（Homebrew 的 `curl`/`git` 若报错同理）。
  - **Windows**：用 `python -c "import certifi; print(certifi.where())"` 找到 `cacert.pem`，将 `root.crt` 内容追加到副本或原文件。

## Android 用户证书限制

Android 7.0（`targetSdk` ≥ 24）起，应用默认只信任系统证书库，手动导入的用户证书对多数 App 不生效。

- **自动排除**：代理检测到客户端因证书固定拒绝握手后，会自动将该应用加入排除列表（可在应用内「自动排除」页管理）。
- **若需对普通 App 解密流量**：
  - Root 设备：通过 Magisk 模块将用户证书移入系统证书区。
  - Xposed：使用 LSPosed + TrustMeAlready 等模块绕过证书校验。
  - 免 Root：用 LSPatch / NPatch 对目标 APK 重新打包注入。

## iOS 证书安装与完全信任

iOS 客户端（iOS 17+，控制中心开关需 iOS 18+，`ios-v*`）发布的是未签名 `arm64` IPA（`snirect-ios-arm64-*.ipa`），安装前需满足签名条件：使用 **TrollStore** 直接安装，或使用**付费 Apple Developer 证书**重签主程序（`com.xihale.snirect`）、`PlugIns/SnirectTunnel.appex`（`com.xihale.snirect.tunnel`）与 `PlugIns/SnirectWidgets.appex`（`com.xihale.snirect.widgets`），均需包含 `packet-tunnel-provider` Network Extension 权限与共享 App Group（`group.com.xihale.snirect`）。注意：包含小组件扩展共占用 3 个 App ID，使用免费 Apple ID 通过 AltStore / SideStore 侧载时不仅不支持 `packet-tunnel-provider` 权限，还会占满免费账号的 3 个活跃 App ID 配额。

应用安装后，需导入并完全信任本机根 CA（`Snirect Root CA`），否则命中规则的 HTTPS 站点将无法完成本地 MITM 握手：

1. 在 Snirect iOS 应用内导出根证书配置描述文件（`.mobileconfig`）。
2. 在系统**设置**中安装该描述文件（`设置` → `已下载描述文件`，或 `设置` → `通用` → `VPN 与设备管理` → 选中 `Snirect Root CA` → 点击**安装**）。
3. 安装描述文件后，必须手动开启根证书的完全信任：前往 **`设置 > 通用 > 关于本机 > 证书信任设置`**（**`Settings > General > About > Certificate Trust Settings`**），打开 **Snirect Root CA** 开关。

对于启用证书固定（Certificate Pinning）的 iOS App，它们不会信任用户安装的根 CA，无法被本地代理解密。
