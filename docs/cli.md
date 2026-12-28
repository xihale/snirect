# 命令行用法

```bash
snirect run -s              # 前台运行并设置系统 PAC 代理（与 snirect -s 等价）
snirect service install -s  # 注册并启动用户后台服务（自动设系统 PAC）
snirect status              # 查看端口、服务、CA、系统代理状态
snirect logs -f             # 实时查看后台服务日志
snirect test github.com     # 分阶段诊断规则、DNS、SNI/TLS 与证书校验
snirect doctor --export     # 导出脱敏诊断报告
snirect rules update        # 手动同步上游 Cealing-Host 规则
snirect update --check      # 检查新版本
```

## 全局选项

以下选项可用于 `snirect` 及其子命令：

- `-s, --set-proxy`：启动时自动设置系统代理（模式由 `server.proxy_mode` 决定）
- `-p, --port PORT`：临时覆盖监听端口（`0` 表示使用配置文件中的端口）
- `-c, --config FILE`：指定自定义 `config.toml` 路径
- `--color MODE`：控制终端彩色输出（`auto` / `always` / `never`，默认 `auto`；在管道、重定向或 `NO_COLOR` 下自动关闭，可用 `always` 或 `FORCE_COLOR` 强制开启）
- `-l, --log-level LEVEL`：设置日志级别（`debug` / `info` / `warn` / `error`）
- `-v, --verbose`：详细输出（等价于 `--log-level debug`）
- `--version`：打印版本号

## 命令一览

| 命令 | 作用 |
| :--- | :--- |
| `snirect [run] [-s] [-p PORT] [-c FILE] [-l LEVEL] [-v]` | 前台运行代理（别名 `serve`；不带子命令直接运行 `snirect` 等价）。支持上述全部全局选项（`--set-proxy`、`--port`、`--config`、`--log-level`、`--verbose`） |
| `snirect status` | 查看配置、端口占用、CA 信任、系统代理与后台服务状态；代理运行时会请求本地 `/_snirect/status` 接口，实时展示运行时长（uptime）、活跃连接数、MITM 与透传命中次数及收发流量字节统计 |
| `snirect logs [-f\|--follow] [-n\|--lines N] [--level LEVEL] [--grep TEXT] [--since DURATION\|RFC3339]` | 查看或实时跟踪服务日志（默认展示末尾 `100` 行；支持 `--level`、`--grep`、`--since` 过滤；若配置了 `log.logfile` 则读该文件，否则 Linux 读 `journalctl --user -u snirect`，macOS/Windows 读默认服务日志文件） |
| `snirect service install [-s\|--set-proxy] [--skip-cert-check]` | 注册并启动当前用户的后台自启服务（Linux `systemd --user` / macOS `LaunchAgent` / Windows `HKCU\...\Run`）。带 `-s` 时默认先校验系统根 CA 信任，传 `--skip-cert-check` 可跳过该检查 |
| `snirect service uninstall` | 停止并移除后台服务（保留二进制与配置文件） |
| `snirect service start \| stop \| restart \| reload \| status` | 启停、重启、重载规则（`reload`，向运行中的服务发送 SIGHUP）后台服务或查看服务状态 |
| `snirect service logs [-f\|--follow] [-n\|--lines N] [--level LEVEL] [--grep TEXT] [--since DURATION\|RFC3339]` | 等价于 `snirect logs`，查看或跟踪后台服务日志 |
| `snirect cert install [--firefox]` | 生成并安装根 CA 到系统信任库（系统有 `certutil` 时顺带写入 Chrome/Firefox NSS，传 `--firefox` 强制校验 Firefox 导入结果） |
| `snirect cert uninstall [--firefox]` | 从系统信任库（及 Chrome/Firefox NSS）移除根 CA |
| `snirect cert status` | 查看系统、Chrome NSS 与 Firefox 证书信任状态 |
| `snirect proxy on [-m\|--mode pac\|global\|none] [--force]` | 手动开启系统代理，默认遵循 `server.proxy_mode`，可用 `--mode` 临时指定 `pac`、`global` 或 `none`；若 Snirect 未监听配置端口会拒绝开启，传 `--force` 可强制覆盖 |
| `snirect proxy off \| status` | 关闭系统代理，或查看系统代理状态 |
| `snirect proxy env [--shell SHELL] [--unset]` | 输出当前终端代理环境变量（支持 `sh`/`bash`/`zsh`/`fish`/`pwsh`/`powershell`/`cmd`，默认自动检测；传 `--unset` 输出清除命令）。POSIX：`eval "$(snirect proxy env)"`；Fish：`snirect proxy env --shell fish \| source`；PowerShell：`snirect proxy env --shell pwsh \| Invoke-Expression`；Windows CMD：`FOR /F "tokens=*" %i IN ('snirect proxy env --shell cmd') DO %i` |
| `snirect config show \| path \| validate \| reset [--yes]` | 查看生效配置、打印 `config.toml` 路径、校验 `config.toml` 语法与配置项（不修改文件）、重置默认 `config.toml`（重置前会先自动保存带时间戳的备份文件 `config.toml.bak.<YYYYMMDD-HHMMSS>`；PAC 动态生成并保留自定义 `pac.custom` 与证书；非交互式终端下未传 `--yes` 会拒绝执行，传 `--yes` 可跳过确认提示） |
| `snirect rules list` | 打印当前生效的分层规则表（内置、上游缓存、本地自定义与排除） |
| `snirect rules match <host> [--probe]` | 测试单个域名命中的 IP、SNI 改写与证书策略；传 `--probe` 追加实时 TCP/TLS 与证书探测 |
| `snirect rules update [--check] [--reset]` | 从上游 Cealing-Host 源拉取并校验规则写入本地缓存；`--check` 仅检查不写入，`--reset` 删除上游缓存并恢复内置默认规则 |
| `snirect rules export dae \| clash \| pac` | 导出当前生效域名列表给 `dae` / `clash`（`--policy NAME`，默认 `snirect`）或输出 PAC 脚本（`--host` / `--port`） |
| `snirect test <host> [--json] [--timeout SEC] [--port PORT]` | 对目标域名执行 4 阶段连通性诊断（规则匹配、DNS 解析、TCP/TLS SNI 握手、上游证书校验），支持 `--json` 输出、`--timeout` 阶段超时与 `--port` 端口覆盖 |
| `snirect doctor [--json] [--export] [-o\|--output FILE] [--timeout SEC]` | 诊断本地配置、端口、CA 信任与 DNS 上游延迟；传 `--export` 或 `--output` 写出脱敏诊断报告（支持 `--json` 与 `--timeout`） |
| `snirect update [--check]` | 检查或原地更新当前二进制 |
| `snirect completion <bash\|zsh\|fish\|powershell> [-i\|--install]` | 输出或安装 Shell 自动补全脚本 |
| `snirect version` | 打印版本号（或 `snirect --version`） |

## 自更新说明

`snirect update` 使用与代理相同的 `Hosts` IP + 空 SNI 路径直连 GitHub Releases，校验 SHA-256 后原地替换当前可执行文件；若检测到后台服务正在运行会自动重启。如当前二进制由 Arch Linux `pacman`（AUR）安装，命令会拒绝覆盖并提示改用 `paru` / `yay` 升级。

关于证书信任与客户端排除，见 [证书信任](cert.md)；关于规则分层、上游同步与 `dae` / `clash` 分流导出，见 [内置规则与分流导出](rules.md)。
