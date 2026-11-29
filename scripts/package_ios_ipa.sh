#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
APP_DIR="$REPO_ROOT/ios/SnirectApp"
BUNDLE_PATH="$APP_DIR/xtool/Snirect.app"
DIST_DIR="$REPO_ROOT/dist"

TAG="${TAG:-ios-v0.1.0-beta.1}"
SKIP_CORE="${SKIP_CORE:-0}"

usage() {
  cat <<EOF
Usage: $(basename "$0") [--skip-core] [tag]

Builds SnirectCoreGo.xcframework, compiles Snirect.app in release configuration
with xtool, strips Mach-O binaries with llvm-strip -x, verifies single embedded
SnirectCoreGo.framework + @rpath load commands, and creates a zip-9 .ipa + .sha256
in dist/.

Defaults:
  tag: ios-v0.1.0-beta.1 (env: TAG; leading 'ios-' is stripped for the asset filename)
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

for cmd in xtool llvm-strip zip sha256sum; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "error: required tool '$cmd' not found in PATH" >&2
    exit 1
  fi
done

if [[ "$SKIP_CORE" != "1" ]]; then
  "$SCRIPT_DIR/build_ios_core.sh"
elif [[ ! -d "$APP_DIR/Frameworks/SnirectCoreGo.xcframework" ]]; then
  echo "error: SnirectCoreGo.xcframework missing; run without --skip-core" >&2
  exit 1
fi

echo "==> Building Snirect.app (release) with xtool..."
(cd "$APP_DIR" && xtool dev build -c release)

if [[ ! -d "$BUNDLE_PATH" || ! -d "$BUNDLE_PATH/PlugIns/SnirectTunnel.appex" ]]; then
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
FW_BIN="$PAYLOAD_APP/Frameworks/SnirectCoreGo.framework/SnirectCoreGo"
DUP_FW="$PAYLOAD_APP/PlugIns/SnirectTunnel.appex/Frameworks/SnirectCoreGo.framework"

if [[ ! -f "$FW_BIN" ]]; then
  echo "error: SnirectCoreGo.framework not embedded in Snirect.app/Frameworks/" >&2
  exit 1
fi
if [[ -e "$DUP_FW" ]]; then
  echo "error: duplicate SnirectCoreGo.framework found in SnirectTunnel.appex/Frameworks/" >&2
  exit 1
fi

echo "==> Stripping Mach-O binaries (llvm-strip -x)..."
llvm-strip -x "$APP_BIN"
llvm-strip -x "$TUNNEL_BIN"
llvm-strip -x "$FW_BIN"

if command -v llvm-objdump >/dev/null 2>&1; then
  echo "==> Verifying @rpath and LC_LOAD_DYLIB..."
  app_hdr="$(llvm-objdump --macho --private-headers "$APP_BIN")"
  tun_hdr="$(llvm-objdump --macho --private-headers "$TUNNEL_BIN")"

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
fi

VERSION_TAG="${TAG#ios-}"
IPA_NAME="snirect-ios-arm64-${VERSION_TAG}.ipa"
IPA_PATH="$DIST_DIR/$IPA_NAME"
SHA_PATH="${IPA_PATH}.sha256"

mkdir -p "$DIST_DIR"
rm -f "$IPA_PATH" "$SHA_PATH"

echo "==> Packaging zip-9 IPA: $IPA_PATH"
(cd "$STAGE_DIR" && zip -9qr "$IPA_PATH" Payload)
(cd "$DIST_DIR" && sha256sum "$IPA_NAME" > "${IPA_NAME}.sha256")

APP_BYTES="$(stat -c%s "$APP_BIN")"
TUNNEL_BYTES="$(stat -c%s "$TUNNEL_BIN")"
FW_BYTES="$(stat -c%s "$FW_BIN")"
BUNDLE_BYTES="$(du -sb "$PAYLOAD_APP" | awk '{print $1}')"
IPA_BYTES="$(stat -c%s "$IPA_PATH")"

echo "==> Packaged successfully (tag=${TAG}, asset=${IPA_NAME}):"
echo "  Snirect:       ${APP_BYTES} bytes"
echo "  SnirectTunnel: ${TUNNEL_BYTES} bytes"
echo "  SnirectCoreGo: ${FW_BYTES} bytes"
echo "  Snirect.app:   ${BUNDLE_BYTES} bytes"
echo "  IPA (zip -9):  ${IPA_BYTES} bytes"
echo "  Output:        $IPA_PATH"
echo "  SHA256:        $(cat "$SHA_PATH")"
