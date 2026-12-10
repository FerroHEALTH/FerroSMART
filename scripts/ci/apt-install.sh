#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# Installs Ubuntu packages on a GitHub-hosted runner. Some AWS-hosted
# ubuntu-26.04 machines boot with an empty Ubuntu deb822 source, so apt reads
# only packages.microsoft.com and no Ubuntu package resolves
# (https://github.com/actions/runner-images/issues/15501). When the source is
# there and empty this writes the archive's source for the release back,
# signed by the archive keyring the image ships, so apt still verifies every
# index; a healthy runner's sources are left untouched. No specification
# governs this: our own design.
#
#   scripts/ci/apt-install.sh <package>...   restore the source if empty, then
#                                            apt-get update and install
#   scripts/ci/apt-install.sh --self-test
set -euo pipefail

die() {
  echo "apt-install: $*" >&2
  exit 1
}

# write FILE: copies stdin to FILE, through sudo when its directory is not
# writable by the caller.
write() {
  if [[ -w "$(dirname "$1")" ]]; then
    cat > "$1"
  else
    sudo tee "$1" > /dev/null
  fi
}

# restore ROOT ARCH: writes the Ubuntu archive's deb822 source under ROOT when
# ROOT/etc/apt/sources.list.d/ubuntu.sources exists and is empty; exits 0
# when it wrote the file, 1 when the file needed nothing, and dies when the
# release or the keyring cannot be read.
restore() {
  local root="$1" arch="$2"
  local source="$root/etc/apt/sources.list.d/ubuntu.sources"
  [[ -f "$source" && ! -s "$source" ]] || return 1
  local codename keyring="" candidate archive security
  codename="$(sed -n 's/^VERSION_CODENAME=//p' "$root/etc/os-release" | tr -d '"')"
  [[ -n "$codename" ]] || die "$root/etc/os-release names no VERSION_CODENAME"
  for candidate in ubuntu-archive-keyring.pgp ubuntu-archive-keyring.gpg; do
    if [[ -s "$root/usr/share/keyrings/$candidate" ]]; then
      keyring="/usr/share/keyrings/$candidate"
      break
    fi
  done
  [[ -n "$keyring" ]] || die "no Ubuntu archive keyring under $root/usr/share/keyrings"
  if [[ -s "$root/etc/apt/apt-mirrors.txt" ]]; then
    archive="mirror+file:/etc/apt/apt-mirrors.txt"
    security="$archive"
  elif [[ "$arch" == amd64 || "$arch" == i386 ]]; then
    archive="http://archive.ubuntu.com/ubuntu/"
    security="http://security.ubuntu.com/ubuntu/"
  else
    archive="http://ports.ubuntu.com/ubuntu-ports/"
    security="$archive"
  fi
  write "$source" << SOURCES
Types: deb
URIs: $archive
Suites: $codename $codename-updates $codename-backports
Components: main restricted universe multiverse
Signed-By: $keyring

Types: deb
URIs: $security
Suites: $codename-security
Components: main restricted universe multiverse
Signed-By: $keyring
SOURCES
}

install() {
  [[ $# -gt 0 ]] || die "usage: apt-install.sh <package>... | --self-test"
  if restore / "$(dpkg --print-architecture)"; then
    echo "::warning title=apt sources::/etc/apt/sources.list.d/ubuntu.sources was empty and is restored (actions/runner-images#15501)"
  fi
  sudo apt-get update
  sudo apt-get install --yes --no-install-recommends "$@"
}

self_test() {
  local work failed=0
  work="$(mktemp -d)"
  # shellcheck disable=SC2064 # the path is fixed when the trap is set
  trap "rm -rf '$work'" EXIT
  check() {
    local what="$1" expected="$2" actual="$3"
    if [[ "$expected" == "$actual" ]]; then
      echo "  ok: $what"
    else
      echo "  FAIL: $what: expected [$expected], got [$actual]" >&2
      failed=1
    fi
  }
  # tree NAME: a root with an empty Ubuntu source, a release and a keyring.
  tree() {
    local root="$work/$1"
    mkdir -p "$root/etc/apt/sources.list.d" "$root/usr/share/keyrings"
    : > "$root/etc/apt/sources.list.d/ubuntu.sources"
    printf 'NAME="Ubuntu"\nVERSION_CODENAME=resolute\n' > "$root/etc/os-release"
    echo key > "$root/usr/share/keyrings/ubuntu-archive-keyring.gpg"
    echo "$root"
  }
  local root code

  root="$(tree mirrored)"
  echo "http://us-west-2.ec2.archive.ubuntu.com/ubuntu/" > "$root/etc/apt/apt-mirrors.txt"
  code=0; restore "$root" amd64 || code=$?
  check "an empty source is restored" 0 "$code"
  check "the restored source reads the image's mirror list" 2 \
    "$(grep -c '^URIs: mirror+file:/etc/apt/apt-mirrors.txt$' "$root/etc/apt/sources.list.d/ubuntu.sources")"
  check "the restored source names the release's suites" 1 \
    "$(grep -c '^Suites: resolute resolute-updates resolute-backports$' "$root/etc/apt/sources.list.d/ubuntu.sources")"
  check "the restored source is signed by the archive keyring" 2 \
    "$(grep -c '^Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg$' "$root/etc/apt/sources.list.d/ubuntu.sources")"

  root="$(tree amd64)"
  restore "$root" amd64
  check "without a mirror list amd64 reads the archive and the security host" \
    "http://archive.ubuntu.com/ubuntu/ http://security.ubuntu.com/ubuntu/" \
    "$(sed -n 's/^URIs: //p' "$root/etc/apt/sources.list.d/ubuntu.sources" | paste -sd' ' -)"

  root="$(tree arm64)"
  rm "$root/usr/share/keyrings/ubuntu-archive-keyring.gpg"
  echo key > "$root/usr/share/keyrings/ubuntu-archive-keyring.pgp"
  restore "$root" arm64
  check "arm64 reads the ports archive" \
    "http://ports.ubuntu.com/ubuntu-ports/ http://ports.ubuntu.com/ubuntu-ports/" \
    "$(sed -n 's/^URIs: //p' "$root/etc/apt/sources.list.d/ubuntu.sources" | paste -sd' ' -)"
  check "a .pgp keyring is named when the image ships one" 2 \
    "$(grep -c '^Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.pgp$' "$root/etc/apt/sources.list.d/ubuntu.sources")"

  root="$(tree healthy)"
  echo "Types: deb" > "$root/etc/apt/sources.list.d/ubuntu.sources"
  code=0; restore "$root" amd64 || code=$?
  check "a source with content is left alone" 1 "$code"
  check "a source with content is unchanged" "Types: deb" "$(cat "$root/etc/apt/sources.list.d/ubuntu.sources")"

  root="$(tree absent)"
  rm "$root/etc/apt/sources.list.d/ubuntu.sources"
  code=0; restore "$root" amd64 || code=$?
  check "an image without the deb822 source is left alone" 1 "$code"
  check "no source is created where none was" no "$([[ -e "$root/etc/apt/sources.list.d/ubuntu.sources" ]] && echo yes || echo no)"

  root="$(tree keyless)"
  rm "$root/usr/share/keyrings/ubuntu-archive-keyring.gpg"
  code=0; (restore "$root" amd64) 2> /dev/null || code=$?
  check "a missing keyring is refused" 1 "$code"
  check "a refused restore writes nothing" "" "$(cat "$root/etc/apt/sources.list.d/ubuntu.sources")"

  root="$(tree nameless)"
  printf 'NAME="Ubuntu"\n' > "$root/etc/os-release"
  code=0; (restore "$root" amd64) 2> /dev/null || code=$?
  check "a release without a codename is refused" 1 "$code"

  code=0; (install) 2> /dev/null || code=$?
  check "no package is a usage error" 1 "$code"

  [[ "$failed" -eq 0 ]] || exit 1
  echo "apt-install: self-test passed"
}

case "${1:-}" in
  --self-test) self_test ;;
  *) install "$@" ;;
esac
