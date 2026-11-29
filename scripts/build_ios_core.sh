#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

SDK="${IOS_SDK:-$HOME/.config/xtool/darwin.xtoolsdk/Xcode.app/Contents/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk}"
if [[ ! -d "$SDK" ]]; then
  echo "error: iPhoneOS SDK not found at: $SDK" >&2
  exit 1
fi

for cmd in go clang ld64.lld llvm-strip; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "error: required tool '$cmd' not found in PATH" >&2
    exit 1
  fi
done

MIN_IOS_VERSION="${MIN_IOS_VERSION:-17.0}"
FRAMEWORK_NAME="SnirectCoreGo"
OUT_ROOT="$REPO_ROOT/ios/SnirectApp/Frameworks"
XCFRAMEWORK_DIR="$OUT_ROOT/${FRAMEWORK_NAME}.xcframework"
SLICE_DIR="$XCFRAMEWORK_DIR/ios-arm64"
FW_DIR="$SLICE_DIR/${FRAMEWORK_NAME}.framework"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cd "$REPO_ROOT"

echo "==> Building Go static archive (ios/arm64)..."
GOOS=ios GOARCH=arm64 CGO_ENABLED=1 \
  CC="clang -target arm64-apple-ios${MIN_IOS_VERSION} -isysroot $SDK" \
  CXX="clang++ -target arm64-apple-ios${MIN_IOS_VERSION} -isysroot $SDK" \
  go build -trimpath -ldflags="-s -w" -buildmode=c-archive \
    -o "$TMP_DIR/libsnirectcore.a" ./ios/core

rm -rf "$XCFRAMEWORK_DIR"
mkdir -p "$FW_DIR/Headers" "$FW_DIR/Modules"

echo "==> Linking ${FRAMEWORK_NAME}.framework (dynamiclib via ld64.lld)..."
clang -target "arm64-apple-ios${MIN_IOS_VERSION}" -isysroot "$SDK" \
  -fuse-ld=lld -dynamiclib \
  -install_name "@rpath/${FRAMEWORK_NAME}.framework/${FRAMEWORK_NAME}" \
  -Wl,-exported_symbol,_Snirect\* \
  -Wl,-dead_strip \
  -Wl,-all_load "$TMP_DIR/libsnirectcore.a" \
  -framework CoreFoundation -framework Security \
  -o "$FW_DIR/${FRAMEWORK_NAME}"

llvm-strip -x "$FW_DIR/${FRAMEWORK_NAME}"

cp "$TMP_DIR/libsnirectcore.h" "$FW_DIR/Headers/snirectcore.h"

cat > "$FW_DIR/Modules/module.modulemap" <<EOF
framework module ${FRAMEWORK_NAME} {
    umbrella header "snirectcore.h"
    export *
    module * { export * }
}
EOF

cat > "$FW_DIR/Info.plist" <<EOF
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
	<string>0.1.0</string>
	<key>CFBundleSupportedPlatforms</key>
	<array>
		<string>iPhoneOS</string>
	</array>
	<key>CFBundleVersion</key>
	<string>1</string>
	<key>MinimumOSVersion</key>
	<string>${MIN_IOS_VERSION}</string>
</dict>
</plist>
EOF

cat > "$XCFRAMEWORK_DIR/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AvailableLibraries</key>
	<array>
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
	</array>
	<key>CFBundlePackageType</key>
	<string>XFWK</string>
	<key>XCFrameworkFormatVersion</key>
	<string>1.0</string>
</dict>
</plist>
EOF

FW_BYTES="$(stat -c%s "$FW_DIR/${FRAMEWORK_NAME}")"
echo "Built:"
echo "  $XCFRAMEWORK_DIR"
echo "  $FW_DIR/${FRAMEWORK_NAME} (${FW_BYTES} bytes)"
