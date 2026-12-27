#!/usr/bin/env bash
# setup-android@v3 已不可用（其内部跑已移除的 `sdkmanager tools`），改为手动
# 定位镜像预装的 SDK：导出 ANDROID_HOME 与 sdkmanager 进 PATH（后续 NDK
# 安装、gradle、gomobile 都依赖），再接受全部 license。
set -euo pipefail

sdk="${ANDROID_HOME:-/usr/local/lib/android/sdk}"
if [ ! -d "$sdk" ]; then
  echo "Android SDK missing at $sdk" >&2
  exit 1
fi

bin="$(command -v sdkmanager || true)"
if [ -z "$bin" ]; then
  for candidate in "$sdk"/cmdline-tools/latest/bin/sdkmanager "$sdk"/cmdline-tools/*/bin/sdkmanager; do
    if [ -x "$candidate" ]; then
      bin="$candidate"
      break
    fi
  done
fi

if [ -z "$bin" ] || [ ! -x "$bin" ]; then
  echo "sdkmanager not found under $sdk" >&2
  exit 1
fi

if [ -z "${GITHUB_ENV:-}" ] || [ -z "${GITHUB_PATH:-}" ]; then
  echo "GITHUB_ENV and GITHUB_PATH must be set" >&2
  exit 1
fi

echo "ANDROID_HOME=$sdk" >> "$GITHUB_ENV"
dirname "$bin" >> "$GITHUB_PATH"
(yes 2>/dev/null || true) | "$bin" --licenses >/dev/null
