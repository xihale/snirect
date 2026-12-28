# 配置文件与 PAC

配置文件 `config.toml` 与 PAC 文件默认位于应用配置目录，可通过 `snirect config path` 查看实际路径：

- **Linux**：`~/.config/snirect/`（受 `$XDG_CONFIG_HOME` 影响）
- **macOS**：`~/Library/Application Support/snirect/`
- **Windows**：`%APPDATA%\snirect\`

规则相关配置（`config.toml` 中的 `[rules]` 字段、上游规则缓存文件、本地自定义规则文件及 `pac.custom` 自定义 PAC 文件）在进程运行时会被自动监听并经防抖后原子热重载，无需重启，也可通过 `snirect service reload`（发送 `SIGHUP`）手动触发规则重载；其余配置（如监听地址/端口、上游代理、DNS、日志、超时、连接限制、证书校验、系统代理等）修改后仍需重启进程或服务生效。未填写或被注释的字段使用编译期默认值，可通过 `snirect config show` 查看当前生效配置，或 `snirect config reset` 恢复默认。

## `config.toml`

```toml
check_hostname = "loose"       # "off" / "loose" / "strict"
# check_hostname_allow = []    # 非空时取代上面的模式：证书 DNS 名命中任一模式即放行
set_proxy = false              # 启动时自动设置系统 PAC 代理
ca_install = "auto"            # "auto" / "always" / "never"
ipv6 = false                   # 默认关闭，避免不可达的 IPv6 拖慢连接
ecs = ""                       # EDNS Client Subnet："" / "auto" / CIDR（如 "218.102.0.0/24"）

[server]
address = "127.0.0.1"          # 绑定地址，"0.0.0.0" 可供局域网使用
port = 7654                    # 监听端口（0 为自动分配）
pac_host = "127.0.0.1"         # 生成 PAC 脚本时填入的代理主机名（局域网共享时改为本机 IP）
buffer_size = 65536            # 隧道拷贝缓冲区字节数（范围 4096 ~ 1048576）
proxy_mode = "pac"             # 系统代理模式："pac"（默认）/ "global" / "none"

# 可选上游代理（HTTP CONNECT 或 SOCKS5 代理链）
# [server.upstream]
# url = "http://127.0.0.1:8080" # 或 "socks5://127.0.0.1:1080"
# scheme = "http"               # 可选："http" 或 "socks5"（当 url 未带协议头时使用）
# username = ""                 # 可选认证用户名（优先于 url 中内嵌凭据）
# password = ""                 # 可选认证密码

[DNS]
# 支持 DoH (https://)、DoT (tls://)、UDP/TCP (ip:port)
nameserver = [
    "https://dnschina1.soraharu.com/dns-query",
    "tls://223.5.5.5"
]
# 用于解析加密 DNS 上游自身域名的引导 DNS，必须为 IP 字面量
bootstrap_dns = ["tls://223.5.5.5"]

[preference]
mode = "standard"              # IPv6 开启时的选址策略："standard" / "ipv6" / "ipv4"

[timeout]
dial = 30                      # 连接远程服务器超时（秒）
dns = 5                        # DNS 查询超时（秒）

[limit]
max_connections = 0            # 最大并发连接数（0 为不限制）
dns_cache_size = 10000         # DNS 缓存最大条目数

[log]
loglevel = "INFO"              # "DEBUG" / "INFO" / "WARN" / "ERROR"
logfile = ""                   # 留空输出到控制台；相对路径相对于配置目录解析

[rules]
custom_file = ""               # 本地自定义规则文件（TOML 或 JSON，如 "custom_rules.toml"）；相对路径基于配置目录解析
cache_file = ""                # 上游 Cealing-Host 规则缓存路径；留空默认 <配置目录>/rules_upstream.json
upstream_urls = [              # 上游规则源列表（按顺序尝试主源与镜像源）
    "https://raw.githubusercontent.com/SpaceTimee/Cealing-Host/main/Cealing-Host.json",
    "https://gitlab.com/SpaceTimee/Cealing-Host/-/raw/main/Cealing-Host.json",
    "https://cdn.jsdelivr.net/gh/SpaceTimee/Cealing-Host@main/Cealing-Host.json"
]
exclude = []                   # 跳过所有规则、原样直连的域名或通配符模式列表
auto_update = false            # 是否在启动时自动检查并更新上游规则（默认关闭，需手动启用）
```

### 字段说明

- **证书校验（`check_hostname` / `check_hostname_allow`）**：仅作用于被规则或站点钩子拦截（MITM）的域名；无规则站点直接原样透传 TLS，不受此配置影响。`check_hostname_allow` 非空时整体替代 `check_hostname`（域名模式语法见 [内置规则与分流导出](rules.md)）。
- **系统代理模式（`server.proxy_mode`）**：控制 `set_proxy = true`、`snirect run -s` 与 `snirect proxy on` 的默认行为——`"pac"`（默认，自动配置 PAC）、`"global"`（设置系统全局 HTTP/HTTPS 代理）或 `"none"`（不自动修改系统代理）。
- **上游代理（`[server.upstream]`）**：可选配置，将 Snirect 出站流量串联转发至上游 HTTP CONNECT 或 SOCKS5 代理；留空 `url` 时直连目标。`snirect config show` 会自动隐藏其中的认证凭据。
- **规则分层与同步（`[rules]`）**：默认使用编译期内置规则离线运行；执行 `snirect rules update`（或显式设置 `auto_update = true`）后，会按 `upstream_urls` 顺序拉取并校验规则写入 `cache_file`。还可通过 `custom_file` 叠加本地 TOML/JSON 规则，或用 `exclude` 排除指定域名（使其原样透传）。
- **引导 DNS（`bootstrap_dns`）**：当 `DNS.nameserver` 包含域名形式的 DoH/DoT 地址时，使用 `bootstrap_dns` 解析上游域名，因此 `bootstrap_dns` 必须填写 IP 字面量（如 `tls://223.5.5.5`、`1.1.1.1:53`）。

## PAC 脚本（动态生成与 `pac.custom` 覆盖）

开启系统代理时，Snirect 会通过 `http://<host>:<port>/pac/` 根据当前内置规则在内存中**动态生成** PAC 脚本，升级版本后无需重置即可自动同步最新域名。

如需自定义 PAC 分流规则，可先导出当前生成的脚本作为起点，编辑后保存到配置目录的 `pac.custom`：

```bash
snirect rules export pac > ~/.config/snirect/pac.custom
```

当 `pac.custom` 存在时，Snirect 会优先提供该文件（自动替换其中的占位符）：

- `{{host}}`：替换为 `server.pac_host`
- `{{port}}`：替换为实际监听端口

从旧版本升级时，未修改过的默认 `pac` 文件会被自动忽略并切换为动态生成；若检测到用户手动修改过的旧 `pac` 文件，启动时会自动迁移为 `pac.custom` 以保留自定义规则。

将不需要走代理或使用证书固定（Certificate Pinning，如网银、部分桌面客户端）的域名在自定义 PAC 中返回 `DIRECT`，即可让对应流量直连而不经过本地代理。
