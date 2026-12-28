#!/bin/bash
# Sync the AUR packages (snirect, snirect-bin) to a released version.
# Called by the Release workflow once the release assets are uploaded.
#
# Usage: aur-update.sh <version> [aur-repo ...]   # version without leading v
# Env:  AUR_PUSH=0        dry run: edit + commit, never push
#       GITHUB_REPOSITORY upstream slug (default xihale/snirect)
set -euo pipefail

ver="${1:?usage: aur-update.sh <version-without-v> [aur-repo ...]}"
if [[ ! "$ver" =~ ^[0-9]+(\.[0-9]+)+$ ]]; then
  echo "error: invalid or prerelease version '${ver}' (expected stable numeric version like 1.2.3)" >&2
  exit 1
fi
shift || true
[ $# -gt 0 ] || set -- snirect snirect-bin

repo_slug="${GITHUB_REPOSITORY:-xihale/snirect}"
base="https://github.com/${repo_slug}"

export GIT_AUTHOR_NAME="xihale" GIT_AUTHOR_EMAIL="i@xihale.top"
export GIT_COMMITTER_NAME="xihale" GIT_COMMITTER_EMAIL="i@xihale.top"

sha() { sha256sum "$1" | cut -d' ' -f1; }

# Download to disk with retries so a truncated stream fails loudly instead of
# producing a silently wrong checksum (curl exit code is checked by set -e).
fetch() { curl -fsSL --retry 3 --retry-all-errors "$1" -o "$2"; }

# Extract the two Linux binary entries from checksums.txt (supporting both
# standard two-space and leading '*' binary markers) and verify the downloaded
# files in ${work} before touching PKGBUILD.
verify_release_binaries() {
  local checksums_file="$1"
  local subset_file="${work}/linux-checksums.txt"
  local bin matches match_count

  : > "$subset_file"
  for bin in snirect-linux-amd64 snirect-linux-arm64; do
    matches="$(awk -v target="$bin" '
      {
        sub(/\r$/, "")
        if (NF == 2) {
          f = $2
          sub(/^\*/, "", f)
          if (f == target) print $0
        }
      }
    ' "$checksums_file")"
    if [ -z "$matches" ]; then
      echo "error: checksums.txt is missing entry for ${bin}" >&2
      exit 1
    fi
    match_count="$(printf '%s\n' "$matches" | wc -l)"
    if [ "$match_count" -ne 1 ]; then
      echo "error: checksums.txt has ${match_count} entries for ${bin} (expected 1)" >&2
      exit 1
    fi
    printf '%s\n' "$matches" >> "$subset_file"
  done

  if ! (cd "$work" && sha256sum -c "$subset_file"); then
    echo "error: downloaded Linux binaries failed checksum verification against checksums.txt" >&2
    exit 1
  fi
}

# Update a single-line assignment in PKGBUILD and verify the exact expected line
# is present so silent sed mismatches abort before .SRCINFO or git commit.
set_pkgbuild_field() {
  local field="$1"
  local pattern="$2"
  local replacement="$3"
  local count

  sed -i "s|${pattern}|${replacement}|" PKGBUILD
  count="$(grep -Fxc -- "$replacement" PKGBUILD || true)"
  if [ "$count" -ne 1 ]; then
    echo "error: aur/${repo}: failed to update ${field} in PKGBUILD (expected 1 exact match for: ${replacement}, found ${count})" >&2
    exit 1
  fi
}

work="$(mktemp -d)"
chmod 755 "$work" # traversable for the unprivileged makepkg run under CI root
trap 'rm -rf "$work"' EXIT

for repo in "$@"; do
  # Read via https (no key needed), push via ssh so only writes need auth.
  git clone -q "https://aur.archlinux.org/${repo}.git" "${work}/${repo}"
  git -C "${work}/${repo}" remote set-url --push origin "ssh://aur@aur.archlinux.org/${repo}.git"
  cd "${work}/${repo}"

  if [ "$repo" = "snirect" ]; then
    fetch "${base}/archive/refs/tags/v${ver}.tar.gz" "${work}/src.tar.gz"
    set_pkgbuild_field pkgver '^pkgver=.*$' "pkgver=${ver}"
    set_pkgbuild_field pkgrel '^pkgrel=.*$' "pkgrel=1"
    set_pkgbuild_field sha256sums "^sha256sums=('.*')\$" "sha256sums=('$(sha "${work}/src.tar.gz")')"
  else
    fetch "https://raw.githubusercontent.com/${repo_slug}/v${ver}/LICENSE" "${work}/LICENSE"
    fetch "${base}/releases/download/v${ver}/checksums.txt" "${work}/checksums.txt"
    fetch "${base}/releases/download/v${ver}/snirect-linux-amd64" "${work}/snirect-linux-amd64"
    fetch "${base}/releases/download/v${ver}/snirect-linux-arm64" "${work}/snirect-linux-arm64"
    verify_release_binaries "${work}/checksums.txt"
    set_pkgbuild_field pkgver '^pkgver=.*$' "pkgver=${ver}"
    set_pkgbuild_field pkgrel '^pkgrel=.*$' "pkgrel=1"
    set_pkgbuild_field sha256sums "^sha256sums=('.*')\$" "sha256sums=('$(sha "${work}/LICENSE")')"
    set_pkgbuild_field sha256sums_x86_64 "^sha256sums_x86_64=('.*')\$" "sha256sums_x86_64=('$(sha "${work}/snirect-linux-amd64")')"
    set_pkgbuild_field sha256sums_aarch64 "^sha256sums_aarch64=('.*')\$" "sha256sums_aarch64=('$(sha "${work}/snirect-linux-arm64")')"
  fi

  # makepkg refuses to run as root (CI container). Hand the tree to an
  # unprivileged user for the run, then take it back for the git ops.
  if [ "$(id -u)" -eq 0 ]; then
    useradd -m builduser 2>/dev/null || true
    chown -R builduser .
    runuser -u builduser -- makepkg --printsrcinfo > .SRCINFO
    chown -R root .
  else
    makepkg --printsrcinfo > .SRCINFO
  fi

  if git diff --quiet; then
    echo "aur/${repo}: already at ${ver}, nothing to do"
  else
    git add PKGBUILD .SRCINFO
    git commit -qm "Update to ${ver}"
    if [ "${AUR_PUSH:-1}" = "1" ]; then
      git push -q
      echo "aur/${repo}: updated to ${ver}"
    else
      echo "aur/${repo}: AUR_PUSH=0, keeping local commit"
      git --no-pager show --stat --oneline HEAD | head -5
      git --no-pager diff HEAD~1 -- PKGBUILD
    fi
  fi
done
