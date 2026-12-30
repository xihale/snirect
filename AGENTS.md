# AGENTS.md

Repository instructions for coding agents working in `xihale/snirect` (Desktop Go CLI, Android VPN, and iOS VPN).

For repository architecture, module index, and entry points, see `CODEMAP.md`. For full build and release instructions, see `docs/build.md`.

## Local CI Verification Commands

Before committing or opening a pull request, run the relevant local verification checks matching `.github/workflows/ci.yml` (`lint`, `test`, `build`, `changes`, and `changes`-gated `android-unit-tests` jobs) and `.github/workflows/docs-hygiene.yml` (`merge-conflict-check` and `docs-drift-check`):

```bash
# Check Go formatting (must produce empty output)
gofmt -l .

# Format all Go files in place
gofmt -w .

# Run static analysis
go vet ./...

# Run cross-OS static analysis (android/arm64 bindings, windows/amd64, darwin/arm64)
make vet-cross

# Run all Go unit tests with the race detector (runs `go test -v -race ./...`)
make test

# Run Android Kotlin unit tests (./gradlew testDebugUnitTest, JUnit + Robolectric, with Kotlin allWarningsAsErrors)
make test-android

# Run Android Kotlin formatting check (Spotless + ktlint) and Android Lint (./gradlew spotlessCheck lintDebug)
make lint-android

# Format Android Kotlin files in place with Spotless + ktlint (./gradlew spotlessApply)
make format-android

# Run iOS Go unit tests with the race detector (./ios/core and its repo dependencies)
make test-ios-go

# Run iOS SwiftLint in strict mode (macOS + swiftlint)
make lint-ios

# Run iOS Swift unit tests on an iOS Simulator (macOS + Xcode only)
make test-ios

# Run golangci-lint (govet, ineffassign, staticcheck, unused, misspell, and gofmt)
make lint

# Lint GitHub Actions workflows with actionlint + shellcheck
make lint-workflows

# Lint repository shell scripts (scripts/*.sh and .github/actions/**/*.sh) with shellcheck
make lint-scripts

# Scan tracked files for unresolved Git merge conflict markers
make check-merge-conflict

# Check documentation drift (CLI commands, Android backup fields, README links, site cards, privacy wording)
make check-docs

# Run release tag validator unit tests
make test-scripts

# Verify ./ios/core has zero gVisor dependencies (required for the 24 MiB iOS memory cap)
make check-ios-deps

# Cross-compile the desktop CLI for all supported targets (CGO_ENABLED=0)
make crossAll

# Verify Linux CLI binaries are statically linked (no ELF DYNAMIC/INTERP headers)
make check-cli-static

# Compile-check Android mobile bindings
GOOS=android GOARCH=arm64 go build ./android/bindings/...
```

- `make snirect` and `make crossAll` compile desktop CLI binaries with `CGO_ENABLED=0` so Linux binaries have no dynamic `libc.so.6`/glibc dependency. `make crossAll` outputs all 6 desktop CLI targets (`linux`/`darwin`/`windows` × `amd64`/`arm64`) into `dist/`; run `make check-cli-static` (requires `readelf`) to verify `dist/snirect-linux-amd64` and `dist/snirect-linux-arm64` are statically linked, and run `make clean-dist` afterwards if you do not want to leave build artifacts in `dist/`.
- The `build` job also runs `make check-ios-deps` (iOS zero-gVisor dependency check) and the Android bindings compile check above.

For iOS-focused changes, run the iOS Go race tests (`make test-ios-go`), zero-gVisor check (`make check-ios-deps`), SwiftLint check, and Swift unit tests executed by `.github/workflows/release-ios.yml` (`make check-ios-deps` also runs in `.github/workflows/ci.yml`'s `build` job):

```bash
make test-ios-go
make check-ios-deps
make lint-ios # macOS + swiftlint
make test-ios # macOS + Xcode only
```

### Android Unit Tests & Lint (`make test-android`, `make lint-android`, `make format-android`)

- `make test-android` runs `./gradlew testDebugUnitTest` inside `android/` (JUnit + Robolectric tests under `android/app/src/test/kotlin/com/xihale/snirect/`). Kotlin compilation in `android/app/build.gradle` enables `allWarningsAsErrors = true`, so any Kotlin compiler warning fails the build.
- `make lint-android` runs `./gradlew spotlessCheck lintDebug` inside `android/`, checking Kotlin formatting/style with Spotless + ktlint (configured via `android/.editorconfig` with `android_studio` style, 120-char line limit, and Compose naming support), writing Android Lint XML/HTML reports under `android/app/build/reports/`, and checking against `android/app/lint-baseline.xml` with `warningsAsErrors = true` so new lint errors and warnings fail the build.
- `make format-android` runs `./gradlew spotlessApply` inside `android/` to auto-format Kotlin files under `android/app/src/**/*.kt`.
- All three require JDK 17+ and the Android SDK (`compileSdk 36`).
- Neither requires building `android/app/libs/core.aar` with `gomobile` first: when `core.aar` is absent, `android/app/build.gradle` adds a compile-only dependency on `:core-stub` (`android/core-stub/`), which provides the `core.Core`, `core.EngineCallbacks`, and `core.UpdateInfo` signatures and is never packaged into APKs. When `core.aar` is present (e.g. after `make core`), `:core-stub` is omitted automatically.
- `make test-android` resolves Robolectric `org.robolectric:android-all-instrumented` SDK jars through per-API Gradle configurations (`robolectricSdkCoordinates` + `syncRobolectricSdks` task) and runs Robolectric in offline mode (`-Drobolectric.offline=true`, `-Drobolectric.dependency.dir=...`) so jars are cached in `~/.gradle/caches` instead of downloaded at test runtime into `~/.m2/repository`. When adding tests with a new `@Config(sdk = [...])` API level (or upgrading `org.robolectric:robolectric`), add or update the matching `android-all-instrumented` coordinate in `android/app/build.gradle`.
- Keep `android/gradle.properties` build cache (`org.gradle.caching=true`) and configuration cache (`org.gradle.configuration-cache=true`) settings intact.

### iOS Unit Tests & Lint (`make test-ios-go`, `make lint-ios`, `make test-ios`)

- `make test-ios-go` resolves `go list -deps ./ios/core`, filters to packages under `github.com/xihale/snirect`, and runs `go test -v -race` across `./ios/core` and its internal repository dependencies (runs on `macos-15` in `.github/workflows/release-ios.yml`).
- `make lint-ios` runs `swiftlint lint --strict --config .swiftlint.yml` across `ios/SnirectApp/Sources`, `ios/SnirectApp/Tests`, and `ios/SnirectApp/Package.swift`. Requires `swiftlint` on `PATH` (on macOS, install with `brew install swiftlint` or download `portable_swiftlint.zip`; CI pins SwiftLint `0.65.1`).
- `make test-ios` runs `./scripts/build_ios_core.sh --simulator` to build the `ios-arm64-simulator` slice of `SnirectCoreGo.xcframework`, then executes `xcodebuild test -scheme SnirectApp-Package` against an available iOS 17+ iPhone Simulator (running both `SnirectCoreTests` and `SnirectTests`).
- `make test-ios` requires macOS with Xcode, the `iphonesimulator` SDK, an available iOS 17+ iPhone Simulator runtime, Go (matching `go.mod`), and `python3`. Override the auto-selected simulator with `IOS_SIMULATOR_DESTINATION='platform=iOS Simulator,name=...'`.
- Does **not** affect release IPA packaging: `scripts/build_ios_core.sh` defaults to building only the `ios-arm64` device slice, and `scripts/package_ios_ipa.sh` rebuilds the device-only `SnirectCoreGo.xcframework` before packaging.

### Go Toolchain Note (`make lint`)

`make lint` runs:

```bash
GOTOOLCHAIN=go1.26.2 golangci-lint run --timeout=5m
```

`golangci-lint` v2.12 (`staticcheck` v0.7.0) only supports Go IR up to Go 1.26. On machines with Go 1.27+ installed locally, `go/types` may reject loading stdlib (`file requires newer Go version go1.27`) or `buildir` may panic. Pinning `GOTOOLCHAIN=go1.26.2` keeps local lint runs consistent with CI (`.github/workflows/ci.yml`, which runs `golangci-lint` `v2.12.2` against the Go version in `go.mod`).

## Pre-commit Hooks

This repository provides a lightweight `.pre-commit-config.yaml` with local system hooks (`gofmt`, `go vet`, `go-vet-cross`, `golangci-lint`, `actionlint`, `shellcheck`, `test-validate-release-tag`, `android-spotless`, `check-merge-conflict`, and `check-docs`) that run automatically on Go, GitHub Actions workflow, shell script, Android Kotlin and formatting/Gradle config (`android/**/*.kt`, `android/.editorconfig`, `android/build.gradle`, `android/app/build.gradle`), documentation and site (`docs/`, `README.md`, `README.en.md`, `site/DESIGN.md`, `site/*.html`), and tracked text file changes without network fetches on each commit.

### Prerequisites

- Go (matching `go.mod`; `GOTOOLCHAIN=go1.26.2` is cached automatically on first lint run)
- `golangci-lint` v2 (CI uses `v2.12.2`)
- `actionlint` (CI uses `v1.7.12`)
- `shellcheck` (CI uses `v0.12.0`, also required by `actionlint` for inline `run:` blocks)
- JDK 17+ (for `android-spotless`, which runs `./gradlew spotlessCheck` in `android/` when Android Kotlin files, `android/.editorconfig`, `android/build.gradle`, or `android/app/build.gradle` change)
- `pre-commit`

### Setup & Usage

```bash
# Install the git pre-commit hook locally
pre-commit install

# Run all configured hooks manually across the repository
pre-commit run --all-files
```

## CI Workflows

- **`.github/workflows/ci.yml`** runs on `ubuntu-latest` for pushes to `main` (ignoring `v*`, `android-v*`, `ios-v*` tags and `**/*.md`, `docs/**`, `LICENSE*`, `ios/**` paths), pull requests targeting `main` (ignoring `**/*.md`, `docs/**`, `LICENSE*`, `ios/**` paths), and `workflow_dispatch`, using concurrency group `ci-${{ github.workflow }}-${{ github.ref }}` with `cancel-in-progress: ${{ github.event_name != 'workflow_dispatch' }}`:
  - `lint` (`ubuntu-latest`): `golangci-lint` (`v2.12.2`), cross-OS `go vet` via `make vet-cross` (`android/arm64` on `./android/bindings/...`, `windows/amd64` on `./...`, and `darwin/arm64` on `./...`), `actionlint` (`v1.7.12` with `shellcheck` integration via `make lint-workflows`), and `shellcheck` (`v0.12.0` via `make lint-scripts`).
  - `test` (`ubuntu-latest`): `make test` and `make test-scripts`.
  - `build` (`ubuntu-latest`): `make check-ios-deps`, `make crossAll`, `make check-cli-static`, and `GOOS=android GOARCH=arm64 go build ./android/bindings/...`.
  - `changes` (`ubuntu-latest`): detects changed files against the base commit and sets `outputs.android=true` when edits touch `android/`, `go.mod`, `go.sum`, `.github/workflows/ci.yml`, `.github/actions/setup-android-sdk/`, or `scripts/git_version.sh` (defaulting to `android=true` on `workflow_dispatch`, force pushes, or unavailable base commits).
  - `android-unit-tests` (`ubuntu-latest`): runs when `needs.changes.outputs.android == 'true'`; uses `.github/actions/setup-android-sdk` (Temurin JDK 17, `gradle/actions/setup-gradle@v6.5.0` caching, Android SDK license acceptance, and `./gradlew testDebugUnitTest` with Kotlin `allWarningsAsErrors = true`), followed by `./gradlew spotlessCheck` and `./gradlew lintDebug` in `android/` (uploading lint reports on Android Lint failure).
- **`.github/workflows/docs-hygiene.yml`** runs on `ubuntu-latest` with read-only permissions (`contents: read`) and **no `paths-ignore`** on all pushes to `main`, pull requests targeting `main`, and `workflow_dispatch` (concurrency group `docs-hygiene-${{ github.workflow }}-${{ github.ref }}` with `cancel-in-progress: ${{ github.event_name != 'workflow_dispatch' }}`):
  - `merge-conflict-check` (`ubuntu-latest`): runs `make check-merge-conflict` (`./scripts/check_merge_conflicts.sh`) to fail fast if any tracked file contains unresolved Git merge conflict markers, including on documentation-only pull requests.
  - `docs-drift-check` (`ubuntu-latest`): sets up Go (`go-version-file: 'go.mod'`) with cached `GOMODCACHE` and `GOCACHE` and runs `make check-docs` to catch documentation drift (CLI commands, Android backup fields, README internal links and link parity, site terminal cards, and rule-sync privacy wording) on all pushes and pull requests, including documentation-only PRs.
- **`.github/workflows/release-android.yml`** runs on `android-v*` tags and `workflow_dispatch`:
  - Validates Android signing secrets (`ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`) at the start of the `build` job before SDK/NDK/Gradle setup: `android-v*` tag releases require all four secrets (with valid base64 keystore), partial secret configurations fail on all triggers, and `workflow_dispatch` runs with all four secrets omitted run as unsigned dry-runs (`-unsigned.apk` filenames, skipping `apksigner verify` and `publish`).
  - On tag runs, validates `GITHUB_REF_NAME` immediately after checkout via `scripts/validate_release_tag.sh android` (emitting `RELEASE_VERSION` and `IS_PRERELEASE`), pins `VERSION_NAME="${RELEASE_VERSION}"` into `make app` (`-PversionName`), and verifies staged APKs with `aapt2 dump badging` so `versionName` matches `RELEASE_VERSION`.
  - Runs Go unit tests (`make test`), invokes `.github/actions/setup-android-sdk` (JDK 17, Gradle caching, SDK licenses, and `./gradlew testDebugUnitTest` with Kotlin `allWarningsAsErrors = true`), and runs `./gradlew spotlessCheck` and `./gradlew lintDebug` before installing the NDK and assembling `arm64` and `x86_64` release APKs (requiring exactly one APK per ABI and rejecting `*-unsigned.apk` when signing is enabled), verifying signed APKs with `apksigner verify` and confirming both ABIs exist in `dist/` before checksums, artifact upload, and publishing via `.github/workflows/reusable-publish-release.yml`.
- **`.github/workflows/release-cli.yml`** runs on `v*` tags and `workflow_dispatch`:
  - On tag runs, validates `GITHUB_REF_NAME` immediately after checkout via `scripts/validate_release_tag.sh cli`, pins `VERSION="${GITHUB_REF_NAME}"` into `make release-cli`, verifies Linux CLI static ELF linkage via `make check-cli-static` and `./dist/snirect-linux-amd64 version` matches `snirect ${GITHUB_REF_NAME}` before artifact upload, publishes via `.github/workflows/reusable-publish-release.yml`, and runs `aur-sync` only when `IS_PRERELEASE` is `false`.
- **`.github/workflows/release-ios.yml`** runs on `workflow_dispatch` (with optional `tag` input defaulting to `ios-v0.1.0-beta.1`; `publish` only runs when `github.ref` starts with `refs/tags/`):
  - Runs on `macos-15` with read-only permissions on `build` (`contents: read`): executes `make test-ios-go` (Go race tests across all repository packages linked into `./ios/core`), `make check-ios-deps`, SHA-256-verified SwiftLint (`0.65.1`) via `make lint-ios`, and `make test-ios` before installing `xtool` and packaging the unsigned `arm64` IPA via `./scripts/package_ios_ipa.sh`, then publishes via `.github/workflows/reusable-publish-release.yml`.
- **Shared workflow building blocks**:
  - `.github/actions/setup-android-sdk/action.yml`: composite action shared by `ci.yml` and `release-android.yml` to configure Temurin JDK 17, Gradle, Android SDK licenses (via `accept_licenses.sh`, exporting `ANDROID_HOME` and `sdkmanager`), and optionally run `./gradlew testDebugUnitTest`.
  - `.github/workflows/reusable-publish-release.yml`: reusable `workflow_call` workflow shared by `release-cli.yml`, `release-android.yml`, and `release-ios.yml` to download build artifacts, verify expected release files, `checksums.txt` SHA256 digests/manifest membership, and Linux CLI static ELF linkage (`verify-cli-artifacts`, `verify-android-artifacts`, `verify-ios-artifacts`), attest build provenance (`actions/attest-build-provenance`), and publish GitHub Releases with unified `-alpha`/`-beta`/`-rc` prerelease matching.

## Guardrails

- Do not weaken linter rules in `.golangci.yml` or `.swiftlint.yml`, disable `warningsAsErrors = true` in `android/app/build.gradle`, drop `--strict` from `make lint-ios`, or remove `-race` from `make test` in `Makefile`.
- Preserve `.github/workflows/ci.yml` `paths-ignore` filters (`**/*.md`, `docs/**`, `LICENSE*`, `ios/**`) so documentation-only and iOS-only changes do not trigger heavy Go or Android builds, and keep `.github/workflows/docs-hygiene.yml` free of `paths-ignore` so conflict-marker and doc-drift checks always run on every push to `main` and pull request targeting `main`.
- Keep `AGENTS.md`, `docs/build.md`, `.github/workflows/ci.yml`, `.github/workflows/docs-hygiene.yml`, and `.github/workflows/release-ios.yml` aligned whenever CI triggers or checks change.

## Key Invariants

- **Zero-gVisor in `./ios/core`**: `gvisor.dev/gvisor` is declared in `go.mod` for Android TUN bindings (`./android/bindings`), but must never be transitively imported by `./ios/core` due to the iOS Network Extension memory cap (`ios/core/engine.go`). Always run `make check-ios-deps` when modifying shared packages under `internal/` or `ios/core/`.
