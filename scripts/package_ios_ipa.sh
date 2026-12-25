#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
APP_DIR="$REPO_ROOT/ios/SnirectApp"
BUNDLE_PATH="$APP_DIR/xtool/Snirect.app"
DIST_DIR="$REPO_ROOT/dist"

HOST_OS="$(uname -s)"
TAG="${TAG:-${GITHUB_REF_NAME:-ios-v0.1.0-beta.1}}"
SKIP_CORE="${SKIP_CORE:-0}"

usage() {
  cat <<EOF
Usage: $(basename "$0") [--skip-core] [tag]

Builds SnirectCoreGo.xcframework, compiles Snirect.app in release configuration
with xtool, stamps CFBundleShortVersionString from tag, strips Mach-O binaries,
verifies single embedded SnirectCoreGo.framework + @rpath load commands, and
creates a zip-9 .ipa, .sha256, and checksums.txt in dist/.

Defaults:
  tag: ios-v0.1.0-beta.1 (env: TAG or GITHUB_REF_NAME; leading 'ios-' is stripped for the asset filename)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-core)
      SKIP_CORE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
    *)
      TAG="$1"
      shift
      ;;
  esac
done

TAG_REGEX='^(ios-)?v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
if [[ ! "$TAG" =~ $TAG_REGEX ]]; then
  echo "error: invalid release tag '${TAG}' (expected format like ios-v0.1.0-beta.1 or v1.2.3)" >&2
  exit 1
fi

if [[ "$HOST_OS" == "Darwin" ]]; then
  for cmd in xtool xcrun zip; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      echo "error: required tool '$cmd' not found in PATH" >&2
      exit 1
    fi
  done
  STRIP="${STRIP:-$(xcrun -f strip)}"
else
  STRIP="${STRIP:-llvm-strip}"
  for cmd in xtool "$STRIP" zip; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      echo "error: required tool '$cmd' not found in PATH" >&2
      exit 1
    fi
  done
fi

if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
  echo "error: neither 'sha256sum' nor 'shasum' found in PATH" >&2
  exit 1
fi

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1"
  else
    shasum -a 256 "$1"
  fi
}

file_size() {
  if [[ "$HOST_OS" == "Darwin" ]]; then
    stat -f%z "$1"
  else
    stat -c%s "$1"
  fi
}

dir_size() {
  if [[ "$HOST_OS" == "Darwin" ]]; then
    du -sk "$1" | awk '{print $1 * 1024}'
  else
    du -sb "$1" | awk '{print $1}'
  fi
}

stamp_plist_version() {
  local plist="$1"
  local ver="$2"
  if [[ ! -f "$plist" ]]; then
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$plist" "$ver" <<'PY'
import plistlib, sys
path, ver = sys.argv[1], sys.argv[2]
with open(path, "rb") as f:
    raw = f.read()
fmt = plistlib.FMT_BINARY if raw.startswith(b"bplist") else plistlib.FMT_XML
data = plistlib.loads(raw)
data["CFBundleShortVersionString"] = ver
with open(path, "wb") as f:
    plistlib.dump(data, f, fmt=fmt)
PY
  elif [[ -x /usr/libexec/PlistBuddy ]]; then
    /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString ${ver}" "$plist"
  else
    echo "warning: cannot stamp CFBundleShortVersionString in $plist (python3/PlistBuddy unavailable)" >&2
  fi
}

VERSION_TAG="${TAG#ios-}"
SHORT_VERSION="${VERSION_TAG#v}"
SHORT_VERSION="${SHORT_VERSION%%-*}"
if [[ ! "$SHORT_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "error: derived CFBundleShortVersionString '${SHORT_VERSION}' from tag '${TAG}' is invalid (expected X.Y.Z)" >&2
  exit 1
fi

if [[ "$SKIP_CORE" != "1" ]]; then
  SHORT_VERSION="$SHORT_VERSION" "$SCRIPT_DIR/build_ios_core.sh"
elif [[ ! -d "$APP_DIR/Frameworks/SnirectCoreGo.xcframework" ]]; then
  echo "error: SnirectCoreGo.xcframework missing; run without --skip-core" >&2
  exit 1
fi

echo "==> Building Snirect.app (release) with xtool..."
(cd "$APP_DIR" && xtool dev build -c release)

if [[ ! -d "$BUNDLE_PATH" || ! -d "$BUNDLE_PATH/PlugIns/SnirectTunnel.appex" || ! -d "$BUNDLE_PATH/PlugIns/SnirectWidgets.appex" ]]; then
  echo "error: built bundle not found at $BUNDLE_PATH" >&2
  exit 1
fi

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

PAYLOAD_APP="$STAGE_DIR/Payload/Snirect.app"
mkdir -p "$STAGE_DIR/Payload"
cp -R "$BUNDLE_PATH" "$PAYLOAD_APP"

APP_BIN="$PAYLOAD_APP/Snirect"
TUNNEL_BIN="$PAYLOAD_APP/PlugIns/SnirectTunnel.appex/SnirectTunnel"
WIDGETS_BIN="$PAYLOAD_APP/PlugIns/SnirectWidgets.appex/SnirectWidgets"
FW_BIN="$PAYLOAD_APP/Frameworks/SnirectCoreGo.framework/SnirectCoreGo"

if [[ ! -f "$FW_BIN" ]]; then
  echo "error: SnirectCoreGo.framework not embedded in Snirect.app/Frameworks/" >&2
  exit 1
fi
for ext_name in SnirectTunnel SnirectWidgets; do
  DUP_FW="$PAYLOAD_APP/PlugIns/${ext_name}.appex/Frameworks/SnirectCoreGo.framework"
  if [[ -e "$DUP_FW" ]]; then
    echo "==> Deduplicating SnirectCoreGo.framework from ${ext_name}.appex/Frameworks/..."
    rm -rf "$DUP_FW"
    rmdir "$PAYLOAD_APP/PlugIns/${ext_name}.appex/Frameworks" 2>/dev/null || true
  fi
  if [[ -e "$DUP_FW" ]]; then
    echo "error: duplicate SnirectCoreGo.framework found in ${ext_name}.appex/Frameworks/" >&2
    exit 1
  fi
done

echo "==> Verifying localization resource bundles (en, zh-Hans)..."
for target_bundle in SnirectApp_Snirect.bundle SnirectApp_SnirectCore.bundle SnirectApp_SnirectWidgets.bundle; do
  bundle_dir="$(find "$PAYLOAD_APP" -maxdepth 3 -type d -name "$target_bundle" | head -n 1)"
  if [[ -z "$bundle_dir" ]]; then
    echo "error: missing localization resource bundle '$target_bundle' in $PAYLOAD_APP" >&2
    exit 1
  fi
  for lang in en zh-Hans; do
    if [[ ! -f "$bundle_dir/${lang}.lproj/Localizable.strings" ]]; then
      echo "error: missing compiled localization table '${lang}.lproj/Localizable.strings' in $bundle_dir" >&2
      exit 1
    fi
  done
done

if [[ "$HOST_OS" == "Darwin" ]] && command -v otool >/dev/null 2>&1 && command -v install_name_tool >/dev/null 2>&1; then
  for ext_bin in "$TUNNEL_BIN" "$WIDGETS_BIN"; do
    ext_hdr="$(otool -l "$ext_bin")"
    if ! grep -Fq "@executable_path/../../Frameworks" <<<"$ext_hdr"; then
      echo "==> Adding LC_RPATH @executable_path/../../Frameworks to $(basename "$ext_bin")..."
      install_name_tool -add_rpath "@executable_path/../../Frameworks" "$ext_bin"
    fi
  done
fi

echo "==> Stamping CFBundleShortVersionString=${SHORT_VERSION} into staged Info.plists..."
stamp_plist_version "$PAYLOAD_APP/Info.plist" "$SHORT_VERSION"
stamp_plist_version "$PAYLOAD_APP/PlugIns/SnirectTunnel.appex/Info.plist" "$SHORT_VERSION"
stamp_plist_version "$PAYLOAD_APP/PlugIns/SnirectWidgets.appex/Info.plist" "$SHORT_VERSION"
stamp_plist_version "$PAYLOAD_APP/Frameworks/SnirectCoreGo.framework/Info.plist" "$SHORT_VERSION"

echo "==> Stripping Mach-O binaries (${STRIP} -x)..."
"$STRIP" -x "$APP_BIN"
"$STRIP" -x "$TUNNEL_BIN"
"$STRIP" -x "$WIDGETS_BIN"
"$STRIP" -x "$FW_BIN"

app_hdr=""
tun_hdr=""
wid_hdr=""
if [[ "$HOST_OS" == "Darwin" ]] && command -v otool >/dev/null 2>&1; then
  echo "==> Verifying @rpath and LC_LOAD_DYLIB (otool)..."
  app_hdr="$(otool -l "$APP_BIN")"
  tun_hdr="$(otool -l "$TUNNEL_BIN")"
  wid_hdr="$(otool -l "$WIDGETS_BIN")"
elif command -v llvm-objdump >/dev/null 2>&1; then
  echo "==> Verifying @rpath and LC_LOAD_DYLIB (llvm-objdump)..."
  app_hdr="$(llvm-objdump --macho --private-headers "$APP_BIN")"
  tun_hdr="$(llvm-objdump --macho --private-headers "$TUNNEL_BIN")"
  wid_hdr="$(llvm-objdump --macho --private-headers "$WIDGETS_BIN")"
fi

if [[ -n "$app_hdr" ]]; then
  grep -Fq "@executable_path/Frameworks" <<<"$app_hdr" || {
    echo "error: Snirect missing LC_RPATH @executable_path/Frameworks" >&2
    exit 1
  }
  grep -Fq "@rpath/SnirectCoreGo.framework/SnirectCoreGo" <<<"$app_hdr" || {
    echo "error: Snirect missing LC_LOAD_DYLIB @rpath/SnirectCoreGo.framework/SnirectCoreGo" >&2
    exit 1
  }
  grep -Fq "@executable_path/../../Frameworks" <<<"$tun_hdr" || {
    echo "error: SnirectTunnel missing LC_RPATH @executable_path/../../Frameworks" >&2
    exit 1
  }
  grep -Fq "@rpath/SnirectCoreGo.framework/SnirectCoreGo" <<<"$tun_hdr" || {
    echo "error: SnirectTunnel missing LC_LOAD_DYLIB @rpath/SnirectCoreGo.framework/SnirectCoreGo" >&2
    exit 1
  }
  grep -Fq "@executable_path/../../Frameworks" <<<"$wid_hdr" || {
    echo "error: SnirectWidgets missing LC_RPATH @executable_path/../../Frameworks" >&2
    exit 1
  }
  grep -Fq "@rpath/SnirectCoreGo.framework/SnirectCoreGo" <<<"$wid_hdr" || {
    echo "error: SnirectWidgets missing LC_LOAD_DYLIB @rpath/SnirectCoreGo.framework/SnirectCoreGo" >&2
    exit 1
  }
fi

IPA_NAME="snirect-ios-arm64-${VERSION_TAG}.ipa"
IPA_PATH="$DIST_DIR/$IPA_NAME"
SHA_PATH="${IPA_PATH}.sha256"
CHECKSUMS_PATH="$DIST_DIR/checksums.txt"

mkdir -p "$DIST_DIR"
rm -f "$IPA_PATH" "$SHA_PATH" "$CHECKSUMS_PATH"

echo "==> Packaging zip-9 IPA: $IPA_PATH"
(cd "$STAGE_DIR" && zip -9qr "$IPA_PATH" Payload)
(cd "$DIST_DIR" && sha256_file "$IPA_NAME" | tee "${IPA_NAME}.sha256" > checksums.txt)

APP_BYTES="$(file_size "$APP_BIN")"
TUNNEL_BYTES="$(file_size "$TUNNEL_BIN")"
WIDGETS_BYTES="$(file_size "$WIDGETS_BIN")"
FW_BYTES="$(file_size "$FW_BIN")"
BUNDLE_BYTES="$(dir_size "$PAYLOAD_APP")"
IPA_BYTES="$(file_size "$IPA_PATH")"

echo "==> Packaged successfully (tag=${TAG}, short_version=${SHORT_VERSION}, asset=${IPA_NAME}):"
echo "  Snirect:        ${APP_BYTES} bytes"
echo "  SnirectTunnel:  ${TUNNEL_BYTES} bytes"
echo "  SnirectWidgets: ${WIDGETS_BYTES} bytes"
echo "  SnirectCoreGo:  ${FW_BYTES} bytes"
echo "  Snirect.app:    ${BUNDLE_BYTES} bytes"
echo "  IPA (zip -9):   ${IPA_BYTES} bytes"
echo "  Output:         $IPA_PATH"
echo "  Checksums:      $CHECKSUMS_PATH"
echo "  SHA256:         $(cat "$SHA_PATH")"
