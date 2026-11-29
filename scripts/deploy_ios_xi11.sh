#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="$ROOT_DIR/ios/SnirectApp"
BUNDLE_PATH="$APP_DIR/xtool/Snirect.app"
XCFRAMEWORK_PATH="$APP_DIR/Frameworks/SnirectCoreGo.xcframework"

CONFIG="${CONFIG:-release}"
SKIP_BUILD="${SKIP_BUILD:-0}"
UDID="${UDID:-}"
LOCAL_PORT="${LOCAL_PORT:-13379}"

usage() {
  cat <<EOF
Usage: $(basename "$0") [--skip-build] [--config release|debug] [--udid <udid>]

Builds Snirect.app + SnirectTunnel.appex with xtool (unsigned, default release),
pushes the bundle to xi11 over USB (AFC), signs SnirectCoreGo.framework,
SnirectTunnel.appex, and Snirect.app with on-device /var/jb/usr/bin/ldid
preserving entitlements, installs into /var/jb/Applications/Snirect.app, and runs
/var/jb/usr/bin/uicache.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    -c|--config)
      CONFIG="$2"
      shift 2
      ;;
    -u|--udid)
      UDID="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

for cmd in xtool afcclient iproxy tar python3 idevice_id; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Error: required host tool '$cmd' not found in PATH" >&2
    exit 1
  fi
done

if [[ -z "$UDID" ]]; then
  UDID="$(idevice_id -l | head -n 1 | tr -d '\r\n')"
fi
if [[ -z "$UDID" ]]; then
  echo "Error: no connected iOS device found via idevice_id -l" >&2
  exit 1
fi
echo "==> Target device UDID: $UDID"

if [[ "$SKIP_BUILD" != "1" ]]; then
  if [[ ! -d "$XCFRAMEWORK_PATH" ]]; then
    echo "Error: Go iOS core framework missing ($XCFRAMEWORK_PATH)." >&2
    echo "Run ./scripts/build_ios_core.sh first." >&2
    exit 1
  fi
  echo "==> Building Snirect.app ($CONFIG) with xtool..."
  (cd "$APP_DIR" && xtool dev build --configuration "$CONFIG")
fi

if [[ ! -d "$BUNDLE_PATH" || ! -d "$BUNDLE_PATH/PlugIns/SnirectTunnel.appex" ]]; then
  echo "Error: built bundle not found at $BUNDLE_PATH (expected PlugIns/SnirectTunnel.appex)" >&2
  exit 1
fi

if [[ ! -f "$BUNDLE_PATH/Frameworks/SnirectCoreGo.framework/SnirectCoreGo" ]]; then
  echo "Error: embedded framework missing at $BUNDLE_PATH/Frameworks/SnirectCoreGo.framework/SnirectCoreGo" >&2
  exit 1
fi

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

cp -R "$BUNDLE_PATH" "$STAGE_DIR/Snirect.app"
cp "$APP_DIR/Config/App.entitlements" "$STAGE_DIR/App.entitlements"
cp "$APP_DIR/Config/Tunnel.entitlements" "$STAGE_DIR/Tunnel.entitlements"

if [[ "$CONFIG" == "release" ]] && command -v llvm-strip >/dev/null 2>&1; then
  llvm-strip -x "$STAGE_DIR/Snirect.app/Snirect"
  llvm-strip -x "$STAGE_DIR/Snirect.app/PlugIns/SnirectTunnel.appex/SnirectTunnel"
  llvm-strip -x "$STAGE_DIR/Snirect.app/Frameworks/SnirectCoreGo.framework/SnirectCoreGo"
fi

# Remove any unsigned/placeholder _CodeSignature dirs before on-device ldid signing.
rm -rf "$STAGE_DIR/Snirect.app/_CodeSignature" \
       "$STAGE_DIR/Snirect.app/PlugIns/SnirectTunnel.appex/_CodeSignature" \
       "$STAGE_DIR/Snirect.app/Frameworks/SnirectCoreGo.framework/_CodeSignature"

TAR_PATH="$STAGE_DIR/snirect-deploy.tar"
echo "==> Packaging bundle archive..."
tar -cf "$TAR_PATH" -C "$STAGE_DIR" Snirect.app App.entitlements Tunnel.entitlements

echo "==> Uploading archive to device via AFC..."
afcclient -u "$UDID" <<EOF >/dev/null
mkdir /SnirectStaging
put -f $TAR_PATH /SnirectStaging/snirect-deploy.tar
quit
EOF

echo "==> Signing with on-device ldid and installing via uicache (iDownload port 1337)..."
python3 - "$UDID" "$LOCAL_PORT" <<'PYEOF'
import socket
import subprocess
import sys
import time

udid = sys.argv[1]
local_port = int(sys.argv[2])

iproxy = subprocess.Popen(
    ["iproxy", "-u", udid, f"{local_port}:1337"],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)

def read_until_prompt(sock, timeout=60.0):
    sock.settimeout(timeout)
    buf = b""
    deadline = time.time() + timeout
    while time.time() < deadline:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        if buf.endswith(b"iDownload> "):
            break
    return buf.decode("utf-8", "replace")

def run_cmd(sock, cmd, check=True, timeout=60.0):
    sock.sendall((cmd + "\n").encode("utf-8"))
    out = read_until_prompt(sock, timeout=timeout)
    cleaned = out.replace("iDownload> ", "").strip()
    if check and "Exit status:" in cleaned:
        raise RuntimeError(f"Command failed: {cmd}\n{cleaned}")
    return cleaned

try:
    time.sleep(0.6)
    sock = socket.create_connection(("127.0.0.1", local_port), timeout=5)
    banner = read_until_prompt(sock, timeout=5)
    if "iDownload" not in banner:
        raise RuntimeError(f"Unexpected iDownload banner: {banner!r}")

    commands = [
        "/var/jb/usr/bin/rm -rf /tmp/snirect-deploy",
        "/var/jb/usr/bin/mkdir -p /tmp/snirect-deploy",
        "/var/jb/usr/bin/tar -xf /var/mobile/Media/SnirectStaging/snirect-deploy.tar -C /tmp/snirect-deploy",
        "/var/jb/usr/bin/ldid -S -Icom.xihale.snirect.corego /tmp/snirect-deploy/Snirect.app/Frameworks/SnirectCoreGo.framework/SnirectCoreGo",
        "/var/jb/usr/bin/ldid -S/tmp/snirect-deploy/Tunnel.entitlements -Icom.xihale.snirect.tunnel /tmp/snirect-deploy/Snirect.app/PlugIns/SnirectTunnel.appex/SnirectTunnel",
        "/var/jb/usr/bin/ldid -S/tmp/snirect-deploy/App.entitlements -Icom.xihale.snirect /tmp/snirect-deploy/Snirect.app/Snirect",
        "/var/jb/usr/bin/rm -rf /var/jb/Applications/Snirect.app",
        "/var/jb/usr/bin/mv /tmp/snirect-deploy/Snirect.app /var/jb/Applications/Snirect.app",
        "/var/jb/usr/bin/chown -R root:wheel /var/jb/Applications/Snirect.app",
        "/var/jb/usr/bin/chmod -R 755 /var/jb/Applications/Snirect.app",
        "/var/jb/usr/bin/uicache -p /var/jb/Applications/Snirect.app",
        "/var/jb/usr/bin/rm -rf /tmp/snirect-deploy /var/mobile/Media/SnirectStaging/snirect-deploy.tar",
    ]
    for cmd in commands:
        print(f"  [xi11] {cmd}")
        out = run_cmd(sock, cmd, check=True, timeout=90.0)
        if out:
            print(out)

    print("==> Verifying signed entitlements on device:")
    app_ent = run_cmd(sock, "/var/jb/usr/bin/ldid -e /var/jb/Applications/Snirect.app/Snirect")
    tun_ent = run_cmd(sock, "/var/jb/usr/bin/ldid -e /var/jb/Applications/Snirect.app/PlugIns/SnirectTunnel.appex/SnirectTunnel")
    for label, ent in [("Snirect.app", app_ent), ("SnirectTunnel.appex", tun_ent)]:
        if "packet-tunnel-provider" not in ent or "group.com.xihale.snirect" not in ent:
            raise RuntimeError(f"Missing expected entitlements on {label}:\n{ent}")
        print(f"  [ok] {label}: packet-tunnel-provider + group.com.xihale.snirect verified")

    sock.sendall(b"exit\n")
    sock.close()
finally:
    iproxy.terminate()
    iproxy.wait()
PYEOF

echo "==> Deploy complete! Snirect is installed at /var/jb/Applications/Snirect.app"
