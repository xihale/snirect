# 编译与发版

## 桌面端 CLI

前置：Go 1.25.5+、Make。

```bash
make build         # 当前平台 → dist/snirect
make crossAll      # 6 平台交叉编译 (linux/darwin/windows × amd64/arm64)
make upx           # UPX 压缩 dist/ 下二进制（可选，需自装 upx）
make checksum      # 生成 dist/checksums.txt SHA256
make release-cli   # 清理 dist → 交叉编译 → 生成校验和（UPX=1 时启用压缩）
make test          # 单元测试（go test -v -race ./...）
make lint          # golangci-lint
```

版本号由 `scripts/git_version.sh` 从最近的 `v*` tag 推导（无 tag 时为 `0.0.0-dev`），经 `-ldflags -X` 注入 `internal/cli.Version`。

## Android

前置：JDK 17+、Android SDK（`compileSdk` / `targetSdk` 36，`minSdk` 26）、NDK `27.2.12479018`、Go 与 `gomobile`：

```bash
go install golang.org/x/mobile/cmd/gomobile@latest
gomobile init
```

常用构建目标：

```bash
make test-android  # 运行 Android Kotlin 单元测试（./gradlew testDebugUnitTest，无需先编译 core.aar）
make lint-android  # 运行 Android Lint 静态检查（./gradlew lintDebug，无需先编译 core.aar）
make core          # 编译 Go runtime AAR → android/app/libs/core.aar（默认全 ABI；可用 ARCH=android/arm64 指定单 ABI）
make app           # 编译 APK（BUILD_TYPE=Debug 默认双 ABI arm64-v8a + x86_64；BUILD_TYPE=Release 默认 arm64-v8a，可用 ABI=x86_64 覆盖）
make debug         # 一键 Debug：全 ABI core.aar + Debug APK
make release       # 一键 Release：arm64 core.aar + Release APK
make install       # 安装 APK 到连接的设备
make run           # 安装并启动
```

Debug 包 `applicationId` 带 `.debug` 后缀，可与 Release 共存。Release 签名配置读取 `android/keystore.properties`（gitignored）；该文件缺失时生成未签名的 Release APK。运行 `make test-android` 或 `make lint-android` 时，若本地尚未生成 `android/app/libs/core.aar`，Gradle 会自动使用仅编译期的 `:core-stub` 模块完成编译（不会打入任何 APK）。

## iOS

前置：Go 1.25.5+、[`xtool`](https://xtool.sh)（macOS 可通过 `brew install xtool-org/tap/xtool` 安装）、`zip`、`strip`（macOS 由 `xcrun` 提供，Linux 使用 `llvm-strip`）以及 `python3`（用于写入 `CFBundleShortVersionString` 与选择 iOS Simulator）。运行 Swift 单元测试（`make test-ios`）还需 macOS、Xcode（含 `iphonesimulator` SDK）与可用的 iOS 17+ iPhone Simulator 运行时。

本地测试与 zero-gVisor 依赖检查（确保 `ios/core` 不引入 gVisor）：

```bash
go test -race ./internal/update ./internal/cert ./internal/proxy ./ios/core
make check-ios-deps
make test-ios  # 仅 macOS/Xcode：构建 ios-arm64-simulator XCFramework 并运行 SnirectCoreTests 与 SnirectTests
```

`make test-ios` 会自动选择可用的 iOS 17+ iPhone Simulator（也可通过 `IOS_SIMULATOR_DESTINATION='platform=iOS Simulator,name=...'` 覆盖）；底层调用 `./scripts/build_ios_core.sh --simulator`（另支持 `--with-simulator` 同时产出真机与模拟器双 slice，默认无参数仍仅构建 `ios-arm64` 真机 slice）。

本地构建并打包未签名 `arm64` IPA（自动先执行 `scripts/build_ios_core.sh` 编译 `SnirectCoreGo.xcframework`，再用 `xtool dev build -c release` 构建 `Snirect.app`、剥离符号、校验 `@rpath` 并产出 `dist/snirect-ios-arm64-*.ipa` 与 `.sha256`）：

```bash
./scripts/package_ios_ipa.sh ios-v0.1.0-beta.1
```

产出的 IPA 为未签名包（仅 `arm64`，iOS 17+）：可通过 **TrollStore** 直接安装，或使用**付费 Apple Developer 证书**重签主程序与 `PlugIns/SnirectTunnel.appex`（需 `packet-tunnel-provider` 权限与共享 App Group，免费 Apple ID 不支持）。

## CI 与发版流程

发版只走 **git tag + GitHub Actions**，桌面端 CLI、Android 与 iOS 各自独立：

- **CLI**：推送 `v*`（如 `v0.5.0`）→ [release-cli.yml](../.github/workflows/release-cli.yml)：运行测试、交叉编译 6 平台二进制、生成 `checksums.txt`、签发 GitHub Artifact Attestations 构建溯源证明并发布到 GitHub Releases，随后同步更新 AUR（`snirect` / `snirect-bin`）。默认关闭 UPX，手动触发 workflow 时可勾选启用。
- **Android**：推送 `android-v*`（如 `android-v0.4.1`）→ [release-android.yml](../.github/workflows/release-android.yml)：先运行 Go 单元测试（`make test`）、Android 单元测试（`./gradlew testDebugUnitTest`）与 Android Lint（`./gradlew lintDebug`，启用 Gradle 缓存），通过后再安装 NDK 并分别构建 `arm64` 与 `x86_64` Release APK（配置了仓库签名 Secrets 时自动签名）、生成校验和与 GitHub Artifact Attestations 后挂到 Releases。
- **iOS**：推送 `ios-v*`（如 `ios-v0.1.0-beta.1`）→ [release-ios.yml](../.github/workflows/release-ios.yml)：在 `macos-15` 上依次运行 Go 核心测试、zero-gVisor 检查与 Swift 单元测试（`make test-ios`），全部通过后再安装 `xtool` 并执行 `./scripts/package_ios_ipa.sh` 重新构建仅含 `ios-arm64` 真机 slice 的未签名 IPA（`snirect-ios-arm64-*.ipa`）与 `.sha256`，签发 GitHub Artifact Attestations 后发布到 Releases（含 `-alpha`/`-beta`/`-rc` 时标记为 prerelease）。
- **CI**：[ci.yml](../.github/workflows/ci.yml) 在推送到 `main`（忽略 `v*`、`android-v*`、`ios-v*` tag）、指向 `main` 的 PR 以及手动触发（`workflow_dispatch`）时，并行运行 `lint`（`golangci-lint`）、`test`（Go 单元测试）、`build`（`make check-ios-deps`、6 平台交叉编译及 `android/bindings` 编译检查）、`android-unit-tests`（`./gradlew testDebugUnitTest` 与 `./gradlew lintDebug`，启用 Gradle 缓存并在 Lint 失败时上传报告）与 `ios-unit-tests`（`macos-15`，`make test-ios` 运行 `SnirectCoreTests` 与 `SnirectTests`）五个 job。

三端分别通过 `scripts/git_version.sh 'v*'`、`scripts/git_version.sh 'android-v*'` 与 `ios-v*` tag（由 `scripts/package_ios_ipa.sh` 解析）推导版本号，互不干扰。

### 验证发布产物来源（Artifact Attestations）

所有通过 tag 发布的 CLI 二进制、Android APK、iOS IPA 及校验和文件均附带由 GitHub Actions 生成的 SLSA v1.0 构建溯源证明（Artifact Attestations）。用户与下游打包维护者（如 AUR `snirect-bin`）可使用 [GitHub CLI (`gh`)](https://cli.github.com/) 直接校验下载产物的构建来源与提交记录，无需额外导入公钥或签名文件：

```bash
# 桌面端 CLI 二进制（例如 Linux amd64 / arm64，亦适用于 AUR snirect-bin 校验）
gh attestation verify snirect-linux-amd64 --repo xihale/snirect
gh attestation verify snirect-linux-arm64 --repo xihale/snirect

# Android APK
gh attestation verify snirect-android-arm64-v0.4.1.apk --repo xihale/snirect
gh attestation verify snirect-android-x86_64-v0.4.1.apk --repo xihale/snirect

# iOS 未签名 IPA
gh attestation verify snirect-ios-arm64-v0.1.0-beta.1.ipa --repo xihale/snirect

# 校验和文件（checksums.txt 或 .sha256）
gh attestation verify checksums.txt --repo xihale/snirect
```

> 注：校验需安装 `gh` CLI 并能访问 GitHub Attestations API。手动 `workflow_dispatch` 触发的非 tag 构建不会发布 Release，也不会生成构建溯源证明。
