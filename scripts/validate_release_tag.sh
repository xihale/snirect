#!/usr/bin/env bash
# Validate release tags for Android and CLI release workflows and emit
# normalized RELEASE_VERSION and IS_PRERELEASE key=value pairs on stdout.
#
# Usage: scripts/validate_release_tag.sh <android|cli> <tag>

set -euo pipefail

usage() {
  echo "::error::Usage: $0 <android|cli> <tag>" >&2
}

if [ "$#" -ne 2 ]; then
  usage
  exit 1
fi

mode="$1"
tag="$2"

case "$mode" in
  android)
    tag_regex='^android-v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)(\.[0-9]+)?)?$'
    expected_desc='android-vX.Y.Z or android-vX.Y.Z-(alpha|beta|rc)[.N]'
    ;;
  cli)
    tag_regex='^v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)(\.[0-9]+)?)?$'
    expected_desc='vX.Y.Z or vX.Y.Z-(alpha|beta|rc)[.N]'
    ;;
  *)
    echo "::error::Unsupported release tag validation mode '${mode}' (expected 'android' or 'cli')" >&2
    exit 1
    ;;
esac

if [[ ! "$tag" =~ $tag_regex ]]; then
  echo "::error::Invalid ${mode} release tag '${tag}' (expected ${expected_desc})" >&2
  exit 1
fi

if [ "$mode" = "android" ]; then
  release_version="${tag#android-}"
else
  release_version="${tag}"
fi

prerelease_regex='-(alpha|beta|rc)(\.[0-9]+)?$'
if [[ "$release_version" =~ $prerelease_regex ]]; then
  is_prerelease="true"
else
  is_prerelease="false"
fi

printf 'RELEASE_VERSION=%s\n' "$release_version"
printf 'IS_PRERELEASE=%s\n' "$is_prerelease"
