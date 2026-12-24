---
version: alpha
name: Snirect-landing-brutal
description: "New-brutalist landing page for Snirect: paper ground, 3px ink rules, hard offset shadows, acid accent, mono for anything the tool prints."
lang: zh-CN
---

# Snirect Landing — New Brutalism

Static files only, no build step: `index.html`, `en/index.html`, `styles.css`, `script.js`, `assets/snirect_icon_light.svg`.
Rule of the page: **show the effect, not the explanation.** Every claim is a real CLI output
(`snirect rules match`, `snirect rules list`, `snirect status`) or a real rule row from `internal/rules/builtin_rules.go`.

## 1. Tokens

| Token | Value | Use |
| --- | --- | --- |
| `--paper` | `#FBF9EB` | page ground (matches the app icon) |
| `--ink` | `#111111` | text, 3px rules, terminal cards |
| `--indigo` | `#403D83` | brand accent: rewrote SNI value, brand mark |
| `--teal` | `#086259` | eyebrow / secondary text |
| `--acid` | `#D9F000` | one accent only: headline underline, 命中 badge, 下载 button |
| `--muted` | `#6B6B63` | captions, one-line lede |
| `--rule` | `3px solid var(--ink)` | every border |
| `--shadow` | `10px 10px 0 var(--ink)` | hard offset, never blurred |

Type: system sans for Chinese display (900), `ui-monospace` for anything the CLI prints.
Spacing on a 4px grid. Radius: 0. No gradients, no blurred shadows, no rounded pills.

## 2. Page structure

1. **Header & Mobile Drawer** — wordmark + `CLI / 规则(Rules) / Releases / EN(中文) / 下载(Download)`（`下载` 平滑滚动至 `#install` 选型模块，`Releases` 保留 GitHub Releases 入口，`EN` / `中文` 静态切换 `index.html` 与 `en/index.html`）；`≤620px` 时收起内联链接并显示 `MENU` 切换按钮，展开带 3px 边框与硬阴影的抽屉面板列出 `CLI`、`规则`/`Rules`、`Releases`，支持 `Escape` 关闭并恢复焦点。
2. **Hero** — `改写 TLS SNI` (96px, acid underline on the latin half) + a packet card that shows the
   rewrite itself: `zh.wikipedia.org` struck through → `<stripped>`.
3. **Results** — two terminal cards, real CLI output only:
   `snirect rules match zh.wikipedia.org` (SNI stripped) and an excerpted `snirect rules list`
   (`*wikipedia.org` entries with explicit `...` markers for omitted rules and `[cert_verify]`),
   plus an excerpted `snirect status` (including `(proxy running)` and explicit `...` markers for omitted lines/sections).
4. **GFW 场景 · 两条路** — a two-lane flow: 旧 SNI (`zh.wikipedia.org` → `185.15.59.224` → 握手被重置, hatched ground)
   against 新 SNI (命中 `*wikipedia.org` → `<stripped>` → 直连目标 IP `185.15.59.224` `Wikimedia 直连 · 无中转` → 放行).
   Footline explains direct TLS connection to destination IP `185.15.59.224` with SNI stripped and no third-party proxy server.
5. **隐私边界** — 命中规则 → 本机根 CA 解密，内容本机可见；未命中 → 远端原始证书，端到端 TLS 不解密。
   Footline: 根 CA 只装在本机 · 内置规则默认离线运行 · 仅手动执行 `snirect rules update` 或显式开启 `rules.auto_update = true` 时联网更新。
6. **Install (`#install`)** — 五平台交互标签模块（`Linux`、`macOS`、`Windows`、`Android`、`iOS (Beta)`），按访问者系统自动预选并回退至 `Linux`，支持方向键切换；左侧黑底终端区展示对应发版轨道、获取步骤、桌面端可直接执行的命令（Linux/macOS 含 `chmod +x` 与 `./snirect-<os>-<arch>` 显式路径，Windows 使用 PowerShell 5.1 安全的 `.\snirect-windows-amd64.exe` 分号串联语法，并附 `service install -s` 后台自启命令；复制确认按页面语言显示 `已复制` / `Copied`）或移动端签名/证书前提，右侧白底动作区提供下载入口与对应 `docs/cert.md` 证书指南链接。
7. **Footer** — 仓库地址、无 JS 兜底导航链接（`CLI`、`规则`/`Rules`、`Releases`）与 MIT License。

## 3. Rules

- Copy is one line per idea. If a sentence can be deleted without losing the effect, delete it.
- Terminal cards print verbatim CLI output: never edit or silently omit lines to look better; when excerpting long output, mark omitted lines or sections with explicit `...`.
- Every rule value on the page comes from `internal/rules/builtin_rules.go`; nothing is invented.
- Blocked states are drawn with a hatched ground, not a new hue: the palette stays paper / ink / indigo / teal / acid.
- Accent covers <5% of the page. One acid element per screen region.
- Hard shadows are offset down-right and stay visible — never `box-shadow: none`.
- Hover moves the element up-left by 2px; press returns it. Nothing fades in except the entrance.
