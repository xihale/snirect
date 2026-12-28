#!/usr/bin/env bash
set -euo pipefail

cr="$(printf '\r')"
pattern="^(<{7}([[:space:]]|$)|\\|{7}([[:space:]]|$)|={7}${cr}?$|>{7}([[:space:]]|$))"

if [ "$#" -gt 0 ]; then
  files=()
  for path in "$@"; do
    if [ -f "$path" ]; then
      files+=("$path")
    fi
  done
  if [ "${#files[@]}" -eq 0 ]; then
    exit 0
  fi
  status=0
  out="$(LC_ALL=C grep -nHI -E "$pattern" -- "${files[@]}")" || status=$?
else
  status=0
  out="$(LC_ALL=C git grep -nI -E "$pattern")" || status=$?
fi

if [ "$status" -eq 0 ]; then
  printf 'ERROR: Unresolved Git merge conflict markers found:\n%s\n' "$out" >&2
  exit 1
elif [ "$status" -eq 1 ]; then
  exit 0
else
  exit "$status"
fi
