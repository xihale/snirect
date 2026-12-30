# Snirect Monorepo Makefile
# Multi-platform Go CLI & Android Application

# --- Version & Metadata ---
VERSION ?= $(shell bash scripts/git_version.sh 2>/dev/null || echo "0.0.0-dev")
MODULE := github.com/xihale/snirect
LDFLAGS := -s -w -X '$(MODULE)/internal/cli.Version=$(VERSION)'

# --- Paths & Tooling ---
BUILD_DIR := dist
BINARY_NAME := snirect
CMD_PATH := ./cmd/snirect
MOBILE_PKG := ./android/bindings
IOS_CORE_PKG ?= ./ios/core
IOS_APP_DIR := ios/SnirectApp
IOS_SIMULATOR_DESTINATION ?=
ANDROID_DIR := android
CORE_AAR := $(ANDROID_DIR)/app/libs/core.aar

# Android configs
ARCH ?= android
ANDROID_API ?= 26
BUILD_TYPE ?= Debug
PKG := com.xihale.snirect$(if $(filter Debug,$(BUILD_TYPE)),.debug)
MAIN := com.xihale.snirect.MainActivity
GRADLE ?= $(if $(wildcard $(ANDROID_DIR)/gradlew),./gradlew,gradle)

# Target platforms for cross-compilation
CROSS_TARGETS := \
	linux/amd64 \
	linux/arm64 \
	darwin/amd64 \
	darwin/arm64 \
	windows/amd64 \
	windows/arm64

CLI_STATIC_CHECK_BINS ?= $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 $(BUILD_DIR)/$(BINARY_NAME)-linux-arm64

.PHONY: all build snirect cross crossAll upx checksum release-cli check-cli-static \
        test test-scripts test-android test-ios test-ios-go lint vet-cross lint-workflows lint-scripts check-merge-conflict check-docs lint-android format-android lint-ios check-ios-deps core app debug release install run clean help

# Default target
all: build

help:
	@echo "Snirect 构建管理工具 (Monorepo)"
	@echo ""
	@echo "桌面端 CLI 指令:"
	@echo "  make build / snirect - 编译当前平台 CLI 二进制至 $(BUILD_DIR)/$(BINARY_NAME)"
	@echo "  make crossAll        - 交叉编译 6 平台二进制 (linux/darwin/windows x amd64/arm64)"
	@echo "  make upx             - 使用 UPX 压缩 $(BUILD_DIR)/ 下的二进制"
	@echo "  make checksum        - 生成 $(BUILD_DIR)/checksums.txt SHA256 校验和"
	@echo "  make release-cli     - 完整发布流程: 清理 -> 交叉编译 -> 生成校验和 (UPX=1 才压缩)"
	@echo "  make check-cli-static - 使用 readelf 检查 Linux CLI 二进制是否为静态链接 (无 DYNAMIC/INTERP)"
	@echo "  make test            - 运行全部 Go 单元测试"
	@echo "  make lint            - 运行 golangci-lint 代码检查"
	@echo "  make vet-cross            - 运行跨平台 go vet (android/arm64, windows/amd64, darwin/arm64)"
	@echo "  make lint-workflows       - 运行 actionlint + shellcheck 检查 GitHub Actions workflow"
	@echo "  make lint-scripts         - 运行 shellcheck 检查 scripts/ 与 .github/actions/ 下的 .sh 脚本"
	@echo "  make test-scripts         - 运行发布标签校验脚本单元测试 (scripts/test_validate_release_tag.sh)"
	@echo "  make check-merge-conflict - 检查已跟踪文件中的 Git 合并冲突标记"
	@echo "  make check-docs           - 检查文档与 CLI 命令、Android 备份字段及 README 内部链接的一致性"
	@echo "  make check-ios-deps       - 检查 ./ios/core 是否意外引入 gVisor 依赖"
	@echo ""
	@echo "Android 指令:"
	@echo "  make test-android    - 运行 Android Kotlin 单元测试 (./gradlew testDebugUnitTest)"
	@echo "  make lint-android    - 运行 Android Kotlin 格式检查与 Lint (./gradlew spotlessCheck lintDebug)"
	@echo "  make format-android  - 格式化 Android Kotlin 代码 (./gradlew spotlessApply)"
	@echo "  make core            - 编译 Go runtime AAR (当前 ARCH=$(ARCH))"
	@echo "  make app             - 编译 Android APK (当前 BUILD_TYPE=$(BUILD_TYPE), 可选 ABI=x86_64 覆盖默认 arm64)"
	@echo "  make debug           - 一键编译 Debug 版 (全 ABI core.aar + Debug APK)"
	@echo "  make release         - 一键编译 Release 版 (arm64 core.aar + Release APK)"
	@echo "  make install         - 安装 APK 到连接的 Android 设备"
	@echo "  make run             - 安装并启动 Android 应用"
	@echo ""
	@echo "iOS 指令:"
	@echo "  make test-ios-go     - 动态解析并运行 $(IOS_CORE_PKG) 依赖的全部仓库 Go 单元测试 (-race)"
	@echo "  make lint-ios        - 运行 iOS SwiftLint 严格模式静态检查 (swiftlint lint --strict，需安装 swiftlint)"
	@echo "  make test-ios        - 构建 Simulator XCFramework 并运行 iOS Swift 单元测试 (仅 macOS/Xcode)"
	@echo ""
	@echo "通用指令:"
	@echo "  make clean           - 清理所有构建产物 ($(BUILD_DIR), core.aar, Gradle cache)"

# --- CLI 构建 ---

build: snirect

snirect:
	@echo ">>> 正在构建 $(BINARY_NAME) [$(VERSION)]..."
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME) $(CMD_PATH)
	@echo "构建完成: $(BUILD_DIR)/$(BINARY_NAME)"

cross: crossAll

crossAll:
	@echo ">>> 正在交叉编译全部目标平台 [$(VERSION)]..."
	@mkdir -p $(BUILD_DIR)
	@for target in $(CROSS_TARGETS); do \
		os=$${target%/*}; \
		arch=$${target#*/}; \
		ext=""; \
		if [ "$$os" = "windows" ]; then ext=".exe"; fi; \
		output="$(BUILD_DIR)/$(BINARY_NAME)-$$os-$$arch$$ext"; \
		echo "Building for $$os/$$arch -> $$output..."; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags="$(LDFLAGS)" -o "$$output" $(CMD_PATH) || exit 1; \
	done
	@echo "交叉编译完成."

upx:
	@if command -v upx >/dev/null 2>&1; then \
		echo ">>> 正在执行 UPX 压缩..."; \
		for f in $(BUILD_DIR)/$(BINARY_NAME)-* $(BUILD_DIR)/$(BINARY_NAME); do \
			if [ -f "$$f" ] && [ "$${f##*.}" != "txt" ]; then \
				echo "Compressing $$f..."; \
				upx --best --lzma "$$f" 2>/dev/null || true; \
			fi; \
		done; \
		echo "UPX 压缩完成."; \
	else \
		echo ">>> 未安装 upx，跳过压缩步骤"; \
	fi

checksum:
	@echo ">>> 正在生成 SHA256 校验和..."
	@cd $(BUILD_DIR) && \
	rm -f checksums.txt && \
	( sha256sum $(BINARY_NAME)* 2>/dev/null || shasum -a 256 $(BINARY_NAME)* 2>/dev/null ) > checksums.txt && \
	cat checksums.txt

# UPX 压缩默认关闭，make release-cli UPX=1 才启用
release-cli: clean-dist crossAll $(if $(filter 1,$(UPX)),upx) checksum

clean-dist:
	@rm -rf $(BUILD_DIR)

# --- 测试与代码检查 ---

test:
	@echo ">>> 运行单元测试..."
	go test -v -race ./...

test-android:
	@echo ">>> 运行 Android 单元测试..."
	@cd $(ANDROID_DIR) && $(GRADLE) testDebugUnitTest

lint-android:
	@echo ">>> 运行 Android Spotless (ktlint) 与 Lint..."
	@cd $(ANDROID_DIR) && $(GRADLE) spotlessCheck lintDebug

format-android:
	@echo ">>> 格式化 Android Kotlin 代码..."
	@cd $(ANDROID_DIR) && $(GRADLE) spotlessApply

lint-ios:
	@if ! command -v swiftlint >/dev/null 2>&1; then \
		echo "ERROR: swiftlint is not installed or not on PATH." >&2; \
		echo "Install it on macOS with 'brew install swiftlint' or download portable_swiftlint.zip from https://github.com/realm/SwiftLint/releases." >&2; \
		exit 1; \
	fi
	@echo ">>> 运行 iOS SwiftLint (strict)..."
	swiftlint lint --strict --config .swiftlint.yml

test-ios-go:
	@echo ">>> 解析并运行 $(IOS_CORE_PKG) 依赖的全部仓库 Go 单元测试 (-race)..."
	@deps=$$(go list -deps $(IOS_CORE_PKG)) || exit 1; \
	pkgs=$$(printf '%s\n' "$$deps" | awk -v mod="$(MODULE)" '$$0 == mod || index($$0, mod "/") == 1') || exit 1; \
	if [ -z "$$pkgs" ]; then \
		echo "ERROR: failed to resolve Go packages for $(IOS_CORE_PKG) under $(MODULE)." >&2; \
		exit 1; \
	fi; \
	go test -v -race $$pkgs

test-ios:
	@if [ "$$(uname -s)" != "Darwin" ]; then \
		echo "ERROR: make test-ios requires macOS with Xcode and an iOS Simulator runtime." >&2; \
		exit 1; \
	fi
	@echo ">>> 构建 iOS Simulator Go 核心 (SnirectCoreGo.xcframework)..."
	@./scripts/build_ios_core.sh --simulator
	@dest="$(IOS_SIMULATOR_DESTINATION)"; \
	if [ -z "$$dest" ]; then \
		sim_udid=$$(xcrun simctl list devices available -j | python3 -c 'import json, re, sys; data = json.load(sys.stdin); vk = lambda r: tuple(int(x) for x in m.groups(default="0")) if (m := re.search(r"iOS-(\d+)(?:-(\d+))?(?:-(\d+))?", r)) else (); c = [(vk(r), 1 if d.get("state") == "Booted" else 0, d.get("name", ""), d["udid"]) for r, ds in data.get("devices", {}).items() if "SimRuntime.iOS-" in r and vk(r) >= (17, 0, 0) for d in ds if d.get("isAvailable", True) and "iPhone" in d.get("name", "")]; sys.exit(1) if not c else print(sorted(c, reverse=True)[0][3])'); \
		if [ -z "$$sim_udid" ]; then \
			echo "ERROR: no available iOS 17+ iPhone Simulator device found (override with IOS_SIMULATOR_DESTINATION)." >&2; \
			exit 1; \
		fi; \
		dest="platform=iOS Simulator,id=$$sim_udid"; \
	fi; \
	echo ">>> 运行 iOS Swift 单元测试 (xcodebuild test, destination=$$dest)..."; \
	cd $(IOS_APP_DIR) && xcodebuild test -scheme SnirectApp-Package -destination "$$dest"

# golangci-lint 2.12 的 staticcheck(v0.7.0) 只认到 Go 1.26 的 IR：本机装了
# go 1.27（Arch extra 2:1.27.0）时 go/types 会拒绝加载 stdlib（"file requires
# newer Go version go1.27"），或者 buildir 直接 panic。CI 用 setup-go 装
# go.mod 的版本所以照常通过；这里钉住工具链，让本机结果与 CI 一致。
lint:
	@echo ">>> 运行 golangci-lint..."
	GOTOOLCHAIN=go1.26.2 golangci-lint run --timeout=5m

vet-cross:
	@echo ">>> 运行跨平台 go vet (android/arm64, windows/amd64, darwin/arm64)..."
	GOOS=android GOARCH=arm64 go vet ./android/bindings/...
	GOOS=windows GOARCH=amd64 go vet ./...
	GOOS=darwin GOARCH=arm64 go vet ./...

lint-workflows:
	@echo ">>> 运行 actionlint..."
	@command -v actionlint >/dev/null 2>&1 || { echo "ERROR: actionlint not found in PATH" >&2; exit 1; }
	@command -v shellcheck >/dev/null 2>&1 || { echo "ERROR: shellcheck not found in PATH (required by actionlint)" >&2; exit 1; }
	actionlint -shellcheck "$$(command -v shellcheck)"

lint-scripts:
	@echo ">>> 运行 shellcheck..."
	@command -v shellcheck >/dev/null 2>&1 || { echo "ERROR: shellcheck not found in PATH" >&2; exit 1; }
	find scripts .github/actions -type f -name '*.sh' -exec shellcheck {} +

test-scripts:
	@echo ">>> 运行发布标签校验脚本单元测试..."
	bash scripts/test_validate_release_tag.sh

check-merge-conflict:
	@echo ">>> 检查已跟踪文件中的 Git 合并冲突标记..."
	@./scripts/check_merge_conflicts.sh

check-cli-static:
	@echo ">>> 检查 Linux CLI 二进制静态链接..."
	@command -v readelf >/dev/null 2>&1 || { echo "ERROR: readelf not found in PATH" >&2; exit 1; }
	@for bin in $(CLI_STATIC_CHECK_BINS); do \
		if [ ! -s "$$bin" ]; then \
			echo "ERROR: CLI binary missing or empty: $$bin" >&2; \
			exit 1; \
		fi; \
		phdrs=$$(readelf -lW "$$bin") || { echo "ERROR: readelf failed on $$bin" >&2; exit 1; }; \
		matches=$$(printf '%s\n' "$$phdrs" | awk '$$1 == "DYNAMIC" || $$1 == "INTERP"'); \
		if [ -n "$$matches" ]; then \
			echo "ERROR: $$bin is dynamically linked (unexpected ELF program headers):" >&2; \
			printf '%s\n' "$$matches" >&2; \
			exit 1; \
		fi; \
		echo "Verified static ELF linkage: $$bin"; \
	done

check-docs:
	@echo ">>> 检查文档漂移（CLI 命令、Android 备份字段、README 链接、站点卡片）..."
	go test -count=1 ./internal/cli -run 'Test(CLIDocsMatchRegisteredCommands|AndroidBackupDocsMatchSettingsBackup|ReadmeInternalLinksResolve|ReadmeDocLinksParity|SiteTerminalCardsMatchCLIOutput|RuleSyncPrivacyWordingConsistent)'

check-ios-deps:
	@echo ">>> 检查 $(IOS_CORE_PKG) zero-gVisor 依赖约束..."
	@deps=$$(go list -deps $(IOS_CORE_PKG)) || exit 1; \
	if matches=$$(printf '%s\n' "$$deps" | grep -i gvisor); then \
		echo "ERROR: gVisor dependency leaked into $(IOS_CORE_PKG):" >&2; \
		printf '%s\n' "$$matches" >&2; \
		exit 1; \
	fi; \
	echo ">>> $(IOS_CORE_PKG) 依赖检查通过 (0 gVisor 依赖)"

# --- Android 构建 ---

core:
	@if [ "$(ARCH)" != "android" ]; then \
		echo ">>> 警告: ARCH=$(ARCH) 不是全 ABI —— 生成的 AAR 装到其他 ABI（如 x86_64 模拟器）会 UnsatisfiedLinkError"; \
	fi
	@echo ">>> 正在编译 Snirect Android Go core runtime [$(ARCH)]..."
	@mkdir -p $(dir $(CORE_AAR))
	gomobile bind -v -trimpath -ldflags="-s -w" -target=$(ARCH) -androidapi $(ANDROID_API) -o $(CORE_AAR) $(MOBILE_PKG)
	@ls -lh $(CORE_AAR)

app:
	@echo ">>> 正在构建 Android 应用 [$(BUILD_TYPE)]$(if $(ABI), ABI=$(ABI),)$(if $(VERSION_NAME), VERSION_NAME=$(VERSION_NAME),)..."
	@cd $(ANDROID_DIR) && $(GRADLE) assemble$(BUILD_TYPE) $(if $(ABI),-Pabi=$(ABI)) $(if $(VERSION_NAME),-PversionName=$(VERSION_NAME))
	@echo ">>> APK 路径:"
	@find $(ANDROID_DIR)/app/build/outputs/apk -name "*.apk" 2>/dev/null | xargs ls -lh 2>/dev/null || true

debug:
	@$(MAKE) core ARCH=android
	@$(MAKE) app BUILD_TYPE=Debug

release:
	@$(MAKE) core ARCH=android/arm64
	@$(MAKE) app BUILD_TYPE=Release

install:
	@echo ">>> 正在安装 [$(BUILD_TYPE)] 到设备..."
	@cd $(ANDROID_DIR) && $(GRADLE) install$(BUILD_TYPE) || ( \
		echo ">>> install 失败，尝试保留应用数据并重新安装..."; \
		adb uninstall -k $(PKG); \
		cd $(ANDROID_DIR) && $(GRADLE) install$(BUILD_TYPE); \
	)

run: install
	@adb shell am start -n $(PKG)/$(MAIN)

# --- 清理 ---

clean: clean-dist
	@echo ">>> 正在清理构建产物..."
	@rm -f $(CORE_AAR)
	@cd $(ANDROID_DIR) 2>/dev/null && $(GRADLE) clean 2>/dev/null || true
	@echo "清理完成."
