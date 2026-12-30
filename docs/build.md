# 编译与发版

## 桌面端 CLI

前置：Go 1.26.0+、Make。

```bash
make build         # 当前平台 → dist/snirect
make crossAll      # 6 平台交叉编译 (linux/darwin/windows × amd64/arm64)
make upx           # UPX 压缩 dist/ 下二进制（可选，需自装 upx）
make checksum      # 生成 dist/checksums.txt SHA256
make release-cli           # 清理 dist → 交叉编译 → 生成校验和（UPX=1 时启用压缩）
make check-cli-static      # 使用 readelf 检查 Linux CLI 二进制是否为静态链接（无 DYNAMIC/INTERP）
make test                  # 单元测试（go test -v -race ./...）
make lint                  # golangci-lint
make vet-cross             # 跨平台 go vet（android/arm64, windows/amd64, darwin/arm64）
make lint-workflows        # actionlint + shellcheck 检查 .github/workflows/
make lint-scripts          # shellcheck 检查 scripts/ 与 .github/actions/ 下的 .sh 脚本
make test-scripts          # 运行发布标签校验脚本单元测试（scripts/test_validate_release_tag.sh）
make check-merge-conflict  # 检查已跟踪文件中的 Git 合并冲突标记
make check-docs            # 检查文档与 CLI 命令、Android 备份字段、README 链接及站点卡片的一致性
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
make test-android    # 运行 Android Kotlin 单元测试（./gradlew testDebugUnitTest，启用 Kotlin allWarningsAsErrors，无需先编译 core.aar）
make lint-android    # 运行 Android Kotlin 格式检查与 Lint（./gradlew spotlessCheck lintDebug，无需先编译 core.aar）
make format-android  # 使用 Spotless + ktlint 自动格式化 Android Kotlin 代码（./gradlew spotlessApply）
make core          # 编译 Go runtime AAR → android/app/libs/core.aar（默认全 ABI；可用 ARCH=android/arm64 指定单 ABI）
make app           # 编译 APK（BUILD_TYPE=Debug 默认双 ABI arm64-v8a + x86_64；BUILD_TYPE=Release 默认 arm64-v8a，可用 ABI=x86_64 覆盖）
make debug         # 一键 Debug：全 ABI core.aar + Debug APK
make release       # 一键 Release：arm64 core.aar + Release APK
make install       # 安装 APK 到连接的设备
make run           # 安装并启动
```

Debug 包 `applicationId` 带 `.debug` 后缀，可与 Release 共存。Release 签名配置读取 `android/keystore.properties`（gitignored）；该文件缺失时生成未签名的 Release APK。Android 模块开启了 Kotlin `allWarningsAsErrors = true`（任何 Kotlin 编译警告均会导致编译失败）以及 Spotless + ktlint 格式检查（规则定义在 `android/.editorconfig`，采用 `android_studio` 风格与 120 字符行宽限制，`.pre-commit-config.yaml` 中的 `android-spotless` 钩子会在提交 `android/**/*.kt`、`android/.editorconfig`、`android/build.gradle` 或 `android/app/build.gradle` 变更时自动执行 `./gradlew spotlessCheck`）。运行 `make test-android` 或 `make lint-android` 时，若本地尚未生成 `android/app/libs/core.aar`，Gradle 会自动使用仅编译期的 `:core-stub` 模块完成编译（不会打入任何 APK）；同时 `make test-android` 所需的 Robolectric `org.robolectric:android-all-instrumented` SDK JAR 由 Gradle（`robolectricSdkCoordinates` / `syncRobolectricSdks`）解析并同步至模块构建目录，以离线模式运行并复用 `~/.gradle/caches` 缓存（新增 `@Config(sdk = [...])` API 级别测试时需在 `android/app/build.gradle` 中补充对应坐标）。

## iOS

前置：Go 1.26.0+、[`xtool`](https://xtool.sh)（macOS 可通过 `brew install xtool-org/tap/xtool` 安装）、`zip`、`strip`（macOS 由 `xcrun` 提供，Linux 使用 `llvm-strip`）以及 `python3`（用于写入 `CFBundleShortVersionString`）；运行本地 Swift 静态检查需在 macOS 上安装 `swiftlint`（`brew install swiftlint`，CI 固定使用 `0.65.1`），运行 Swift 单元测试还需 macOS + Xcode。

本地测试、Swift 静态检查与 zero-gVisor 依赖检查（动态运行 `./ios/core` 依赖的全部仓库 Go 包单元测试，并确保 `ios/core` 不引入 gVisor）：

```bash
make test-ios-go
make check-ios-deps
make lint-ios      # SwiftLint 严格模式检查（swiftlint lint --strict --config .swiftlint.yml，需 macOS + swiftlint）
make test-ios      # iOS Swift 单元测试（仅 macOS + Xcode）
```

本地构建并打包未签名 `arm64` IPA（自动先执行 `scripts/build_ios_core.sh` 编译 `SnirectCoreGo.xcframework`，再用 `xtool dev build -c release` 构建 `Snirect.app`、剥离符号、校验 `@rpath` 并产出 `dist/snirect-ios-arm64-*.ipa` 与 `.sha256`）：

```bash
./scripts/package_ios_ipa.sh ios-v0.1.0-beta.1
```

产出的 IPA 为未签名包（仅 `arm64`，iOS 17+；控制中心开关需 iOS 18+）：可通过 **TrollStore** 直接安装，或使用**付费 Apple Developer 证书**重签主程序（`com.xihale.snirect`）、`PlugIns/SnirectTunnel.appex`（`com.xihale.snirect.tunnel`）与 `PlugIns/SnirectWidgets.appex`（`com.xihale.snirect.widgets`），均需 `packet-tunnel-provider` 权限与共享 App Group（`group.com.xihale.snirect`）。

> **免费 Apple ID / AltStore / SideStore 侧载说明**：新增控制中心小组件扩展（`com.xihale.snirect.widgets`）后，完整 IPA 共占用 **3 个 App ID**（`com.xihale.snirect`、`com.xihale.snirect.tunnel`、`com.xihale.snirect.widgets`）。免费 Apple ID 不仅不支持 `packet-tunnel-provider` Network Extension 权限，还会受到 AltStore / SideStore 的 3 个活跃 App ID 配额限制；若通过免费账号侧载测试或保留扩展，需注意该 3-App-ID 配额占用（如不需要控制中心组件，重签工具可选择移除 `PlugIns/SnirectWidgets.appex`）。

## CI 与发版流程

发版只走 **git tag + GitHub Actions**，桌面端 CLI、Android 与 iOS 各自独立：

- **CLI**：推送 `v*`（如 `v0.5.0`）→ [release-cli.yml](../.github/workflows/release-cli.yml)：运行测试、交叉编译 6 平台二进制、生成 `checksums.txt`、签发 GitHub Artifact Attestations 构建溯源证明并发布到 GitHub Releases，随后同步更新 AUR（`snirect` / `snirect-bin`）。默认关闭 UPX，手动触发 workflow 时可勾选启用。
- **Android**：推送 `android-v*`（如 `android-v0.4.1`）→ [release-android.yml](../.github/workflows/release-android.yml)：先在构建最开始校验签名 Secrets——`android-v*` tag 发布强制要求完整配置全部 4 个 Secrets（`ANDROID_KEYSTORE_BASE64`、`ANDROID_KEYSTORE_PASSWORD`、`ANDROID_KEY_ALIAS`、`ANDROID_KEY_PASSWORD`）且 `ANDROID_KEYSTORE_BASE64` 为有效 Base64，任意缺失、畸形或仅部分配置都会在安装 NDK 与 Gradle 构建前立即失败；手动 `workflow_dispatch` 触发且 4 个 Secrets 全部留空时允许执行未签名 dry-run（产物保留 `-unsigned.apk` 后缀，跳过 `apksigner verify` 与 `publish`）。随后运行 Go 单元测试（`make test`）、Android 单元测试（`./gradlew testDebugUnitTest`，启用 Kotlin `allWarningsAsErrors`）、Kotlin 格式检查（`./gradlew spotlessCheck`）与 Android Lint（`./gradlew lintDebug`，启用 Gradle 缓存），通过后再安装 NDK 并分别构建 `arm64` 与 `x86_64` Release APK（严格校验每个 ABI 仅产出 1 个 APK；签名构建时拒绝 `*-unsigned.apk`），在启用签名时调用 Android SDK build-tools 中的 `apksigner verify` 逐一验签并确认双 ABI 产物齐全后，再生成校验和、签发 GitHub Artifact Attestations 并发布到 Releases。
- **iOS**：仅支持手动触发（`workflow_dispatch`，可选输入 `tag`，默认 `ios-v0.1.0-beta.1`）→ [release-ios.yml](../.github/workflows/release-ios.yml)：在 `macos-15` 上依次运行 Go 核心测试（`make test-ios-go`）、zero-gVisor 检查（`make check-ios-deps`）、SHA-256 校验的固定版本 SwiftLint 严格检查（`make lint-ios`）与 Swift 单元测试（`make test-ios`），全部通过后再安装 `xtool` 并执行 `./scripts/package_ios_ipa.sh` 重新构建仅含 `ios-arm64` 真机 slice 的未签名 IPA（`snirect-ios-arm64-*.ipa`）与 `.sha256` 并上传为构建产物（`publish` job 仅在 `refs/tags/` 引用上运行，因此手动触发不会自动发布 GitHub Release）。
- **CI**：[ci.yml](../.github/workflows/ci.yml) 在推送到 `main`（忽略 `v*`、`android-v*`、`ios-v*` tag 以及 `**/*.md`、`docs/**`、`LICENSE*`、`ios/**` 路径）、指向 `main` 的 PR（忽略 `**/*.md`、`docs/**`、`LICENSE*`、`ios/**` 路径）以及手动触发（`workflow_dispatch`）时，在 `ubuntu-latest` 上运行 `lint`（`golangci-lint`、`actionlint` + `shellcheck` 检查 workflow，以及 `shellcheck` 检查 `scripts/` 与 `.github/actions/` 下的 `.sh` 脚本）、`test`（Go 单元测试与 `make test-scripts` 发布标签校验脚本单元测试）、`build`（`make check-ios-deps`（iOS zero-gVisor 依赖检查）、6 平台交叉编译及 `android/bindings` 编译检查）、`changes`（检测变更范围）以及受 `changes` 门控的 `android-unit-tests`（仅在 `android/`、`go.mod`、`go.sum`、`.github/workflows/ci.yml`、`.github/actions/setup-android-sdk/` 或 `scripts/git_version.sh` 变更、手动触发、强制推送或缺少基准提交时运行，通过 [setup-android-sdk](../.github/actions/setup-android-sdk/action.yml) 配置 JDK 17/Gradle `v6.5.0`/Android SDK 并运行 `./gradlew testDebugUnitTest`（启用 Kotlin `allWarningsAsErrors`），随后运行 `./gradlew spotlessCheck` 与 `./gradlew lintDebug` 并在 Android Lint 失败时上传报告）；并发策略使用 `ci-${{ github.workflow }}-${{ github.ref }}` 分组，并在非 `workflow_dispatch` 事件（`push` / `pull_request`）上启用 `cancel-in-progress`。
- **仓库卫生检查**：[docs-hygiene.yml](../.github/workflows/docs-hygiene.yml) 在所有推送到 `main`、指向 `main` 的 PR 及手动触发（`workflow_dispatch`）时运行（不设置 `paths-ignore`，仅申请 `contents: read` 权限），并行执行 `merge-conflict-check`（`make check-merge-conflict`，扫描全部已跟踪文件防止引入未解决的 Git 合并冲突标记）与 `docs-drift-check`（`make check-docs`，校验 CLI 命令、Android 备份字段、README 链接一致性、站点卡片与隐私说明），确保仅修改文档的 PR 同样经过完整的文档漂移与合并冲突检查。
- **共享发布流程**：CLI、Android 与 iOS 的 `publish` job 统一复用 [reusable-publish-release.yml](../.github/workflows/reusable-publish-release.yml)，负责下载构建产物、在发布前校验各平台预期产物及 `checksums.txt` SHA256 摘要与清单一致性、签发 GitHub Artifact Attestations 并发布到 GitHub Releases（三端统一在 tag 包含 `-alpha`/`-beta`/`-rc` 时标记为 prerelease）。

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
