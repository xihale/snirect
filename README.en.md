<div align="center">

<img src="assets/logo/snirect_banner_dark.svg#gh-dark-mode-only" alt="Snirect" width="480">
<img src="assets/logo/snirect_banner_light.svg#gh-light-mode-only" alt="Snirect" width="480">

**Local proxy that rewrites TLS SNI by rules**

[中文](README.md) | **English**

[![CI](https://github.com/xihale/snirect/actions/workflows/ci.yml/badge.svg)](https://github.com/xihale/snirect/actions/workflows/ci.yml)
[![Release CLI](https://github.com/xihale/snirect/actions/workflows/release-cli.yml/badge.svg)](https://github.com/xihale/snirect/actions/workflows/release-cli.yml)
[![Release Android](https://github.com/xihale/snirect/actions/workflows/release-android.yml/badge.svg)](https://github.com/xihale/snirect/actions/workflows/release-android.yml)
[![Release iOS](https://github.com/xihale/snirect/actions/workflows/release-ios.yml/badge.svg)](https://github.com/xihale/snirect/actions/workflows/release-ios.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

Snirect is a local HTTP/HTTPS proxy that rewrites or strips the TLS ClientHello SNI according to built-in rules, relaying matched hosts through a local root CA while passing all unmatched TLS traffic through untouched. Built-in rules are adapted from [Cealing-Host](https://github.com/SpaceTimee/Cealing-Host) and run offline by default, fetching upstream updates only when you run `snirect rules update` manually or explicitly enable `rules.auto_update = true`.

Supports Linux, macOS, and Windows desktop CLI, Android (supporting both `VpnService` + gVisor netstack local VPN mode and standalone HTTP/HTTPS Proxy mode), and iOS (Beta, iOS 17+, via `NEPacketTunnelProvider` + Go core).

## Installation & Quick Start

Download the build for your platform from [Releases](https://github.com/xihale/snirect/releases): desktop CLI (`v*`), Android APK (`android-v*`), or unsigned iOS `arm64` IPA (`ios-v*`, iOS 17+, install via TrollStore or re-sign with a paid Apple Developer certificate for the `packet-tunnel-provider` entitlement; free accounts are not supported). On Arch Linux, you can install `snirect` or `snirect-bin` from the AUR, or build locally with `make build`.

```bash
# 1. Generate and install the local root CA (updates NSS trust store when certutil is available)
snirect cert install

# 2. Run in the foreground and configure the system PAC proxy
snirect run -s
```

Register as a background autostart service for the current user (`systemd --user` / `LaunchAgent` / Windows `HKCU\...\Run`):

```bash
snirect service install -s
snirect status
```

## Documentation

### User Guides

- [CLI Reference](docs/cli.md)
- [Configuration & PAC](docs/config.md)
- [Certificate Trust (Steam / Firefox / Dev Tools / Android / iOS)](docs/cert.md)
- [Built-in Rules & Export (dae / clash)](docs/rules.md)
- [Mobile Guide (Android VPN / Proxy Mode, Rules, iOS Automation & Settings Backup)](docs/mobile.md)

### Developer Docs

- [Code Map & Module Index](CODEMAP.md)
- [Build & Release Guide (CLI / Android / iOS)](docs/build.md)
- [Android Bindings Architecture (gomobile)](android/bindings/README.md)

## Credits

- [Cealing-Host](https://github.com/SpaceTimee/Cealing-Host): Upstream SNI rewrite and hosts rules
- [gVisor](https://gvisor.dev): Userspace network stack for Android

## License

[MIT](LICENSE) © 2026 xihale
