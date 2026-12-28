#!/usr/bin/env bash
# Scoped unit tests for scripts/validate_release_tag.sh.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VALIDATOR="${SCRIPT_DIR}/validate_release_tag.sh"

failures=0

assert_valid() {
  local mode="$1"
  local tag="$2"
  local expected_version="$3"
  local expected_prerelease="$4"

  local output
  if ! output="$(bash "$VALIDATOR" "$mode" "$tag" 2>&1)"; then
    echo "FAIL [valid]: mode=${mode} tag=${tag} exited non-zero: ${output}" >&2
    failures=$((failures + 1))
    return
  fi

  local expected
  expected="$(printf 'RELEASE_VERSION=%s\nIS_PRERELEASE=%s' "$expected_version" "$expected_prerelease")"
  if [ "$output" != "$expected" ]; then
    echo "FAIL [valid]: mode=${mode} tag=${tag}" >&2
    echo "  expected: ${expected}" >&2
    echo "  got:      ${output}" >&2
    failures=$((failures + 1))
  fi
}

assert_invalid() {
  local mode="$1"
  local tag="$2"

  local output
  if output="$(bash "$VALIDATOR" "$mode" "$tag" 2>&1)"; then
    echo "FAIL [invalid]: mode=${mode} tag=${tag} unexpectedly succeeded with: ${output}" >&2
    failures=$((failures + 1))
  fi
}

# Valid Android tags
assert_valid android "android-v0.5.0" "v0.5.0" "false"
assert_valid android "android-v1.23.456" "v1.23.456" "false"
assert_valid android "android-v0.5.0-alpha" "v0.5.0-alpha" "true"
assert_valid android "android-v0.5.0-alpha.1" "v0.5.0-alpha.1" "true"
assert_valid android "android-v0.5.0-beta" "v0.5.0-beta" "true"
assert_valid android "android-v0.5.0-beta.2" "v0.5.0-beta.2" "true"
assert_valid android "android-v0.5.0-rc" "v0.5.0-rc" "true"
assert_valid android "android-v0.5.0-rc.1" "v0.5.0-rc.1" "true"

# Valid CLI tags
assert_valid cli "v0.5.2" "v0.5.2" "false"
assert_valid cli "v10.20.30" "v10.20.30" "false"
assert_valid cli "v0.5.2-alpha" "v0.5.2-alpha" "true"
assert_valid cli "v0.5.2-alpha.0" "v0.5.2-alpha.0" "true"
assert_valid cli "v0.5.2-beta" "v0.5.2-beta" "true"
assert_valid cli "v0.5.2-beta.12" "v0.5.2-beta.12" "true"
assert_valid cli "v0.5.2-rc" "v0.5.2-rc" "true"
assert_valid cli "v0.5.2-rc.1" "v0.5.2-rc.1" "true"

# Invalid Android tags
assert_invalid android "android-v0.5.0/hotfix"
assert_invalid android "v0.5.0"
assert_invalid android "android-vnext"
assert_invalid android "android-v0.5.0-dev"
assert_invalid android "android-v0.5.0-rc."
assert_invalid android "android-v0.5.0-rc1"
assert_invalid android "android-v0.5.0-RC.1"
assert_invalid android "android-v0.5.0;id"
assert_invalid android "android-v0.5.0\$(id)"
assert_invalid android "android-v0.5.0\`id\`"
assert_invalid android "android-v0.5.0'foo"
assert_invalid android $'android-v0.5.0\nfoo'

# Invalid CLI tags
assert_invalid cli "v0.5.2/hotfix"
assert_invalid cli "android-v0.5.2"
assert_invalid cli "vnext"
assert_invalid cli "v0.5.2-dev"
assert_invalid cli "v0.5.2-alpha.1-dirty"
assert_invalid cli "v0.5.2-beta."
assert_invalid cli "v0.5.2-beta1"
assert_invalid cli "v0.5.2-BETA.1"
assert_invalid cli "v0.5.2;id"
assert_invalid cli "v0.5.2\$(id)"
assert_invalid cli "v0.5.2\`id\`"
assert_invalid cli "v0.5.2'foo"
assert_invalid cli $'v0.5.2\nfoo'

# Invalid mode / argument counts
assert_invalid ios "ios-v0.1.0"
if bash "$VALIDATOR" >/dev/null 2>&1; then
  echo "FAIL [args]: missing args unexpectedly succeeded" >&2
  failures=$((failures + 1))
fi
if bash "$VALIDATOR" cli >/dev/null 2>&1; then
  echo "FAIL [args]: single arg unexpectedly succeeded" >&2
  failures=$((failures + 1))
fi
if bash "$VALIDATOR" cli "v0.5.2" "extra" >/dev/null 2>&1; then
  echo "FAIL [args]: extra arg unexpectedly succeeded" >&2
  failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
  echo "validate_release_tag.sh tests failed (${failures} failures)" >&2
  exit 1
fi

echo "All validate_release_tag.sh tests passed."
