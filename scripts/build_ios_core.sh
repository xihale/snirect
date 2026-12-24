#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

HOST_OS="$(uname -s)"
MIN_IOS_VERSION="${MIN_IOS_VERSION:-17.0}"
SHORT_VERSION="${SHORT_VERSION:-0.1.0}"
FRAMEWORK_NAME="SnirectCoreGo"
OUT_ROOT="$REPO_ROOT/ios/SnirectApp/Frameworks"
XCFRAMEWORK_DIR="$OUT_ROOT/${FRAMEWORK_NAME}.xcframework"

BUILD_DEVICE=1
BUILD_SIMULATOR=0

usage() {
  cat <<EOF
Usage: $(basename "$0") [--simulator | --with-simulator]

Builds ${FRAMEWORK_NAME}.xcframework from ./ios/core.

Modes:
  (default)         Build ios-arm64 device slice only (macOS or Linux xtool)
  --simulator       Build ios-arm64-simulator slice only (macOS only)
  --with-simulator  Build both ios-arm64 device and ios-arm64-simulator slices (macOS only)
  -h, --help        Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --simulator)
      BUILD_DEVICE=0
      BUILD_SIMULATOR=1
      shift
      ;;
    --with-simulator)
      BUILD_DEVICE=1
      BUILD_SIMULATOR=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ "$BUILD_SIMULATOR" == "1" && "$HOST_OS" != "Darwin" ]]; then
  echo "error: iOS Simulator slice build requires macOS (Darwin) with Xcode iphonesimulator SDK" >&2
  exit 1
fi

if [[ "$HOST_OS" == "Darwin" ]]; then
  for cmd in go xcrun; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      echo "error: required tool '$cmd' not found in PATH" >&2
      exit 1
    fi
  done
  STRIP="${STRIP:-$(xcrun -f strip)}"
  LINK_FLAGS=(-dynamiclib)
  LINKER_LABEL="ld64"
  if [[ "$BUILD_DEVICE" == "1" ]]; then
    DEVICE_SDK="${IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
    DEVICE_CLANG="${CLANG:-$(xcrun --sdk iphoneos -f clang)}"
    DEVICE_CLANGXX="${CLANGXX:-$(xcrun --sdk iphoneos -f clang++)}"
    if [[ ! -d "$DEVICE_SDK" ]]; then
      echo "error: iPhoneOS SDK not found at: $DEVICE_SDK" >&2
      exit 1
    fi
  fi
  if [[ "$BUILD_SIMULATOR" == "1" ]]; then
    SIM_SDK="${IOS_SIMULATOR_SDK:-$(xcrun --sdk iphonesimulator --show-sdk-path)}"
    SIM_CLANG="${SIM_CLANG:-$(xcrun --sdk iphonesimulator -f clang)}"
    SIM_CLANGXX="${SIM_CLANGXX:-$(xcrun --sdk iphonesimulator -f clang++)}"
    if [[ ! -d "$SIM_SDK" ]]; then
      echo "error: iPhoneSimulator SDK not found at: $SIM_SDK" >&2
      exit 1
    fi
  fi
else
  DEVICE_SDK="${IOS_SDK:-$HOME/.config/xtool/darwin.xtoolsdk/Xcode.app/Contents/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk}"
  DEVICE_CLANG="${CLANG:-clang}"
  DEVICE_CLANGXX="${CLANGXX:-clang++}"
  STRIP="${STRIP:-llvm-strip}"
  LINK_FLAGS=(-fuse-ld=lld -dynamiclib)
  LINKER_LABEL="ld64.lld"
  for cmd in go "$DEVICE_CLANG" "$DEVICE_CLANGXX" ld64.lld "$STRIP"; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      echo "error: required tool '$cmd' not found in PATH" >&2
      exit 1
    fi
  done
  if [[ ! -d "$DEVICE_SDK" ]]; then
    echo "error: iPhoneOS SDK not found at: $DEVICE_SDK" >&2
    exit 1
  fi
fi

file_size() {
  if [[ "$HOST_OS" == "Darwin" ]]; then
    stat -f%z "$1"
  else
    stat -c%s "$1"
  fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cd "$REPO_ROOT"

rm -rf "$XCFRAMEWORK_DIR"
mkdir -p "$XCFRAMEWORK_DIR"

BUILT_BINARIES=()

build_slice() {
  local slice_id="$1"
  local target_triple="$2"
  local sdk_path="$3"
  local clang_bin="$4"
  local clangxx_bin="$5"
  local bundle_platform="$6"
  local is_simulator="$7"

  local archive_path="$TMP_DIR/libsnirectcore-${slice_id}.a"
  local header_path="$TMP_DIR/libsnirectcore-${slice_id}.h"
  local fw_dir="$XCFRAMEWORK_DIR/${slice_id}/${FRAMEWORK_NAME}.framework"
  local fw_bin="$fw_dir/${FRAMEWORK_NAME}"

  echo "==> Building Go static archive (${slice_id})..."
  GOOS=ios GOARCH=arm64 CGO_ENABLED=1 \
    CC="${clang_bin} -target ${target_triple} -isysroot ${sdk_path}" \
    CXX="${clangxx_bin} -target ${target_triple} -isysroot ${sdk_path}" \
    go build -trimpath -ldflags="-s -w" -buildmode=c-archive \
      -o "$archive_path" ./ios/core

  mkdir -p "$fw_dir/Headers" "$fw_dir/Modules"

  echo "==> Linking ${FRAMEWORK_NAME}.framework (${slice_id}, dynamiclib via ${LINKER_LABEL})..."
  "$clang_bin" -target "$target_triple" -isysroot "$sdk_path" \
    "${LINK_FLAGS[@]}" \
    -install_name "@rpath/${FRAMEWORK_NAME}.framework/${FRAMEWORK_NAME}" \
    -Wl,-exported_symbol,_Snirect\* \
    -Wl,-dead_strip \
    -Wl,-all_load "$archive_path" \
    -framework CoreFoundation -framework Security \
    -o "$fw_bin"

  "$STRIP" -x "$fw_bin"

  if [[ "$is_simulator" == "1" && "$HOST_OS" == "Darwin" ]] && command -v codesign >/dev/null 2>&1; then
    codesign --force --sign - --timestamp=none "$fw_bin"
  fi

  cp "$header_path" "$fw_dir/Headers/snirectcore.h"

  cat > "$fw_dir/Modules/module.modulemap" <<EOF
framework module ${FRAMEWORK_NAME} {
    umbrella header "snirectcore.h"
    export *
    module * { export * }
}
EOF

  cat > "$fw_dir/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleExecutable</key>
	<string>${FRAMEWORK_NAME}</string>
	<key>CFBundleIdentifier</key>
	<string>com.xihale.snirect.corego</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>${FRAMEWORK_NAME}</string>
	<key>CFBundlePackageType</key>
	<string>FMWK</string>
	<key>CFBundleShortVersionString</key>
	<string>${SHORT_VERSION}</string>
	<key>CFBundleSupportedPlatforms</key>
	<array>
		<string>${bundle_platform}</string>
	</array>
	<key>CFBundleVersion</key>
	<string>1</string>
	<key>MinimumOSVersion</key>
	<string>${MIN_IOS_VERSION}</string>
</dict>
</plist>
EOF

  BUILT_BINARIES+=("$fw_bin")
}

if [[ "$BUILD_DEVICE" == "1" ]]; then
  build_slice \
    "ios-arm64" \
    "arm64-apple-ios${MIN_IOS_VERSION}" \
    "$DEVICE_SDK" \
    "$DEVICE_CLANG" \
    "$DEVICE_CLANGXX" \
    "iPhoneOS" \
    "0"
fi

if [[ "$BUILD_SIMULATOR" == "1" ]]; then
  build_slice \
    "ios-arm64-simulator" \
    "arm64-apple-ios${MIN_IOS_VERSION}-simulator" \
    "$SIM_SDK" \
    "$SIM_CLANG" \
    "$SIM_CLANGXX" \
    "iPhoneSimulator" \
    "1"
fi

{
  cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AvailableLibraries</key>
	<array>
EOF
  if [[ "$BUILD_DEVICE" == "1" ]]; then
    cat <<EOF
		<dict>
			<key>BinaryPath</key>
			<string>${FRAMEWORK_NAME}.framework/${FRAMEWORK_NAME}</string>
			<key>LibraryIdentifier</key>
			<string>ios-arm64</string>
			<key>LibraryPath</key>
			<string>${FRAMEWORK_NAME}.framework</string>
			<key>SupportedArchitectures</key>
			<array>
				<string>arm64</string>
			</array>
			<key>SupportedPlatform</key>
			<string>ios</string>
		</dict>
EOF
  fi
  if [[ "$BUILD_SIMULATOR" == "1" ]]; then
    cat <<EOF
		<dict>
			<key>BinaryPath</key>
			<string>${FRAMEWORK_NAME}.framework/${FRAMEWORK_NAME}</string>
			<key>LibraryIdentifier</key>
			<string>ios-arm64-simulator</string>
			<key>LibraryPath</key>
			<string>${FRAMEWORK_NAME}.framework</string>
			<key>SupportedArchitectures</key>
			<array>
				<string>arm64</string>
			</array>
			<key>SupportedPlatform</key>
			<string>ios</string>
			<key>SupportedPlatformVariant</key>
			<string>simulator</string>
		</dict>
EOF
  fi
  cat <<EOF
	</array>
	<key>CFBundlePackageType</key>
	<string>XFWK</string>
	<key>XCFrameworkFormatVersion</key>
	<string>1.0</string>
</dict>
</plist>
EOF
} > "$XCFRAMEWORK_DIR/Info.plist"

echo "Built:"
echo "  $XCFRAMEWORK_DIR"
for bin_path in "${BUILT_BINARIES[@]}"; do
  fw_bytes="$(file_size "$bin_path")"
  echo "  ${bin_path} (${fw_bytes} bytes)"
done
