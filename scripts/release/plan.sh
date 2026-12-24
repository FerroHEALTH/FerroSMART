#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
#
# The release facts the `plan` job of .github/workflows/release.yml verifies
# at the tagged commit, as ONE ordered list (no specification governs the list
# or its order: our own design). The plan job runs it in CI and
# scripts/release/preflight.sh runs it on a release branch before the tag is
# pushed, so the two cannot check different things.
#
# Three crates release from this workspace, each on its own version line and
# its own tag: `ferrohealth-smart-vX.Y.Z` releases ferrohealth-smart (the
# [workspace.package] version, crates/ferrohealth-smart/CHANGELOG.md), and
# `ferrohealth-authz-vX.Y.Z` and `ferrohealth-session-vX.Y.Z` release
# ferrohealth-authz and ferrohealth-session (each its own [package] version and
# crates/<crate>/CHANGELOG.md). The `vX.Y.Z` tags of
# ferrohealth-smart 0.1.0 to 0.6.0 stay as they were and count as its earlier
# releases. Beside them `ferrosmart-vX.Y.Z` releases the FerroSMART server
# (the [package] version of app/ferrosmart/Cargo.toml,
# app/ferrosmart/CHANGELOG.md) as an image and release artefacts
# (.github/workflows/release-ferrosmart.yml): it has no Rust API and no
# crates.io page, so its plan pins the quickstart's image in place of the
# semver check and the install lines.
#
#   plan.sh checks <tag> [--notes <file>]
#       Runs every check below at the working tree, in order, and writes the
#       release notes to <file> (default release-notes.md). A failing check is
#       named and the list goes on, so one run reports every finding; checks
#       that read the notes are skipped when the notes could not be composed.
#       Exit 1 when any check failed.
#   plan.sh prev-tag <tag>
#       Prints the release tag of the same crate before <tag> by version
#       order, read from `git ls-remote` of origin: a pushed tag counts
#       whether or not its release published, and ancestry plays no part.
#   plan.sh latest <tag>
#       Prints `true` when the release of <tag> becomes the repository's
#       latest: FerroSMART's, no pre-release, and no higher FerroSMART version
#       among the tags of origin. Prints `false` for any other, so a crate
#       never takes the place of the product.
#   plan.sh crate <tag>
#       Prints the crate or the server <tag> releases.
#   plan.sh changelog <tag>
#       Prints the changelog file of the crate <tag> releases.
#   plan.sh notes <tag> <file>
#       Writes the release notes for <tag>: its changelog section and the
#       support period.
#   plan.sh support-end <YYYY-MM-DD>
#       Prints the month the support period of a release of that date ends.
#   plan.sh --self-test
#       Proves prev-tag's ordering, latest's choice, support-end's arithmetic and the reading
#       of a README install line offline.
#
# The milestone check reads the tracker through gh (GH_TOKEN in CI, the
# logged-in gh locally). Exit 2 on a usage error.
set -euo pipefail

readonly TAG_RE='^(ferrohealth-(smart|authz|session)|ferrosmart)-v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
# The support period in years from the release date: the minimum of
# Regulation (EU) 2024/2847 Art 13(8), as SECURITY.md states it.
readonly SUPPORT_YEARS=5
readonly SECURITY_URL='https://github.com/FerroHEALTH/FerroSMART/blob/main/SECURITY.md#supported-versions'

usage() {
  echo "usage: plan.sh checks <tag> [--notes <file>] | prev-tag <tag> | latest <tag> | crate <tag> | changelog <tag> | notes <tag> <file> | support-end <YYYY-MM-DD> | --self-test" >&2
  exit 2
}

valid_tag() {
  local tag="$1"
  [[ "$tag" =~ $TAG_RE ]] || {
    echo "::error::plan: '$tag' is not a ferrohealth-smart-vX.Y.Z, ferrohealth-authz-vX.Y.Z, ferrohealth-session-vX.Y.Z or ferrosmart-vX.Y.Z tag" >&2
    exit 2
  }
}

# The crate a tag releases, the prefix of its tags, and its changelog.
tag_prefix() {
  case "$1" in
  ferrohealth-authz-v*) echo "ferrohealth-authz-" ;;
  ferrohealth-session-v*) echo "ferrohealth-session-" ;;
  ferrohealth-smart-v*) echo "ferrohealth-smart-" ;;
  ferrosmart-v*) echo "ferrosmart-" ;;
  *) echo "" ;;
  esac
}

crate_of() {
  case "$1" in
  ferrohealth-authz-v*) echo "ferrohealth-authz" ;;
  ferrohealth-session-v*) echo "ferrohealth-session" ;;
  ferrosmart-v*) echo "ferrosmart" ;;
  *) echo "ferrohealth-smart" ;;
  esac
}

changelog_of() {
  case "$1" in
  ferrohealth-authz-v*) echo "crates/ferrohealth-authz/CHANGELOG.md" ;;
  ferrohealth-session-v*) echo "crates/ferrohealth-session/CHANGELOG.md" ;;
  ferrosmart-v*) echo "app/ferrosmart/CHANGELOG.md" ;;
  *) echo "crates/ferrohealth-smart/CHANGELOG.md" ;;
  esac
}

# The version a tag names: the text after its `v`.
version_of() {
  local tag="$1"
  echo "${tag#"$(tag_prefix "$tag")"v}"
}

# The previous release.

# order_prev TAG: reads tag names on stdin and prints the release tag of the
# same crate directly below TAG's release (its pre-release suffix dropped) by
# version order. A ferrohealth-smart release counts the legacy `vX.Y.Z` tags
# as its own.
order_prev() {
  local prefix version want
  prefix="$(tag_prefix "$1")"
  version="$(version_of "$1")"
  want="${version%%-*}"
  awk -v prefix="$prefix" '
    {
      tag = $0; v = ""
      if (index(tag, prefix "v") == 1) v = substr(tag, length(prefix) + 2)
      else if (prefix == "ferrohealth-smart-" && tag ~ /^v/) v = substr(tag, 2)
      if (v ~ /^[0-9]+\.[0-9]+\.[0-9]+$/) print v "\t" tag
    }' | awk -F'\t' -v want="$want" '$1 != want' |
    {
      cat
      printf '%s\t%s\n' "$want" "@"
    } | sort -V -k1,1 | awk -F'\t' '$2 == "@" { print p; exit } { p = $2 }'
}

prev_tag() {
  local tag="$1" prev
  prev="$(git ls-remote --tags --refs origin | sed 's#.*refs/tags/##' | order_prev "$tag")"
  [[ -n "$prev" ]] || {
    echo "::error::plan: no release tag below $tag" >&2
    return 1
  }
  printf '%s\n' "$prev"
}

# The repository's latest release.

# is_latest TAG: reads tag names on stdin and prints whether TAG's release is
# the repository's latest.
is_latest() {
  local tag="$1" version top
  version="$(version_of "$tag")"
  if [[ "$tag" != ferrosmart-v* || "$version" == *-* ]]; then
    echo false
    return
  fi
  top="$({
    sed -nE 's/^ferrosmart-v([0-9]+\.[0-9]+\.[0-9]+)$/\1/p'
    printf '%s\n' "$version"
  } | sort -V | tail -n1)"
  if [[ "$top" == "$version" ]]; then echo true; else echo false; fi
}

latest() {
  local tag="$1" tags
  tags="$(git ls-remote --tags --refs origin | sed 's#.*refs/tags/##')" || {
    echo "::error::plan: the tags of origin cannot be read, so whether $tag is the latest release is unknown" >&2
    return 1
  }
  is_latest "$tag" <<< "$tags"
}

# The support period.

# support_end YYYY-MM-DD: the month and year SUPPORT_YEARS after the date, as
# GNU `date -d "<date> +5 years" '+%B %Y'` gives it (a 29 February rolls into
# March), computed here so the preflight runs on BSD date too.
support_end() {
  local d="$1" y m day ey em
  local -a months=(January February March April May June July August September October November December)
  local -a mdays=(31 28 31 30 31 30 31 31 30 31 30 31)
  [[ "$d" =~ ^([0-9]{4})-([0-9]{2})-([0-9]{2})$ ]] || return 1
  y=$((10#${BASH_REMATCH[1]}))
  m=$((10#${BASH_REMATCH[2]}))
  day=$((10#${BASH_REMATCH[3]}))
  ((m >= 1 && m <= 12 && day >= 1)) || return 1
  leap() {
    local year="$1"
    ((year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)))
  }
  if ((m == 2)) && leap "$y"; then ((day <= 29)) || return 1; else ((day <= mdays[m - 1])) || return 1; fi
  ey=$((y + SUPPORT_YEARS))
  em=$m
  if ((m == 2 && day == 29)) && ! leap "$ey"; then em=3; fi
  printf '%s %s\n' "${months[em - 1]}" "$ey"
}

# The release notes.

notes() {
  local out="$2" version changelog released end
  version="$(version_of "$1")"
  changelog="$(changelog_of "$1")"
  if [[ ! -f "$changelog" ]]; then
    echo "::error::$changelog is missing, so $version has no release notes." >&2
    return 1
  fi
  if ! grep -q "^## \[$version\]" "$changelog"; then
    echo "::error::$changelog has no '## [$version]' section. Cut the release section before tagging." >&2
    return 1
  fi
  # Everything under the version heading, stopping at the next version
  # heading or at the trailing link-reference block, whichever comes first.
  awk -v ver="$version" '
    $0 ~ "^## \\[" ver "\\]" { found = 1; next }
    found && /^## \[/ { exit }
    found && /^\[[^]]+\]:/ { exit }
    found { print }
  ' "$changelog" >"$out"
  if ! grep -q '[^[:space:]]' "$out"; then
    echo "::error::the [$version] changelog section is empty." >&2
    return 1
  fi
  # Regulation (EU) 2024/2847 Art 13(19): the end of the support commitment,
  # at least month and year, counted from the release date of the heading.
  released="$(sed -n "s/^## \[$version\] - \([0-9-]*\).*/\1/p" "$changelog" | head -n1)"
  if ! end="$(support_end "$released")"; then
    echo "::error::the [$version] heading carries no release date to count the support period from." >&2
    return 1
  fi
  {
    echo
    echo "### Support period"
    echo
    echo "Only the newest release is supported: there are no maintenance branches, no long-term-support line and no backports, and upgrading is free. Under the Cyber Resilience Act, Cadasto B.V. commits to keep publishing security fixes for at least five years after each release (Art 13(8)) and ships them only in the newest release (Art 13(10)). For this release that commitment runs until the end of $end (Regulation (EU) 2024/2847 Art 13(19)); see [SECURITY.md]($SECURITY_URL)."
  } >>"$out"
}

# The checks, one function each, run in the order of `list`.

# A release is cut only when its milestone is empty.
check_milestone() { bash scripts/release/milestone.sh check "$TAG"; }

# The tag names the version of the crate it releases: ferrohealth-smart's is
# the [workspace.package] version of the root Cargo.toml, ferrohealth-authz's
# and ferrohealth-session's the [package] version of their own manifests, and
# FerroSMART's the [package] version of app/ferrosmart/Cargo.toml and of its
# console's app/ferrosmart-console/Cargo.toml, which release together.
check_version() {
  local manifest table file files
  case "$CRATE" in
  ferrohealth-authz | ferrohealth-session)
    files=("crates/$CRATE/Cargo.toml")
    table="[package]"
    ;;
  ferrosmart)
    files=(app/ferrosmart/Cargo.toml app/ferrosmart-console/Cargo.toml)
    table="[package]"
    ;;
  *)
    files=(Cargo.toml)
    table="[workspace.package]"
    ;;
  esac
  for file in "${files[@]}"; do
    manifest="$(awk -v table="$table" '
    /^[[:space:]]*\[/ { h = $0; gsub(/[[:space:]]/, "", h); f = (h == table); next }
    f && $0 ~ /^[[:space:]]*version[[:space:]]*=/ {
      if (match($0, /"[^"]*"/)) { print substr($0, RSTART + 1, RLENGTH - 2); exit }
    }
  ' "$file")"
    if [[ "$manifest" != "$VERSION" ]]; then
      echo "::error::tag $TAG declares version $VERSION, but $file says ${manifest:-nothing}." >&2
      return 1
    fi
    echo "OK: $file declares $VERSION"
  done
}

check_changelog_structure() { bash scripts/checks/changelog-structure.sh "$CHANGELOG"; }

# The cut assembled every fragment of the crate into its section
# (scripts/release/changelog.sh --assemble), so none is left at the tag.
check_changelog_fragments() {
  local left="" path
  # Git keeps no empty directory, so the cut that removes the last fragment
  # removes the directory too.
  if [[ -d "changelog.d/$CRATE" ]]; then
    left="$(find "changelog.d/$CRATE" -maxdepth 1 -type f | sort)"
  fi
  if [[ -n "$left" ]]; then
    echo "::error::changelog.d/$CRATE/ still holds fragments the cut did not assemble; run scripts/release/changelog.sh --assemble $CRATE $VERSION <date> on the release branch:" >&2
    while IFS= read -r path; do echo "  $path"; done <<<"$left" >&2
    return 1
  fi
  echo "changelog.d/$CRATE/ holds no fragment"
}

# The crate's public API and its public dependencies against its newest
# version on crates.io: a break needs a minor bump
# (https://doc.rust-lang.org/cargo/reference/semver.html), which keeps a
# caret requirement on this crate safe. A crate with no release yet is named
# and passes. The server is no library and is never on crates.io.
check_semver() {
  if [[ "$CRATE" == ferrosmart ]]; then
    echo "ferrosmart is a server with no Rust API, so no semver check applies"
    return 0
  fi
  bash scripts/checks/semver.sh "$CRATE"
}

# The cut refreshes the link references: [Unreleased] compares from the tag
# being cut and the cut version has a link of its own (Keep a Changelog 1.1.0
# writes each version heading as a link). A pre-release cuts no section.
check_changelog_links() {
  local base="https://github.com/FerroHEALTH/FerroSMART" failed=0
  if [[ "$VERSION" == *-* ]]; then
    echo "a pre-release cuts no changelog section"
    return 0
  fi
  if ! grep -qxF "[Unreleased]: $base/compare/$TAG...HEAD" "$CHANGELOG"; then
    echo "::error::$CHANGELOG: the [Unreleased] link does not compare from $TAG; write '[Unreleased]: $base/compare/$TAG...HEAD'." >&2
    failed=1
  fi
  if ! grep -q "^\[$VERSION\]: $base/" "$CHANGELOG"; then
    echo "::error::$CHANGELOG: the [$VERSION] heading has no link reference; add '[$VERSION]: $base/compare/<previous tag>...$TAG'." >&2
    failed=1
  fi
  [[ "$failed" -eq 0 ]] && echo "the [Unreleased] and [$VERSION] links name $TAG"
}

# Regulation (EU) 2024/2847 Annex I Part II(2), (4) and (8): the section
# being cut says why a security fix ships with functional changes and names
# every advisory.
check_changelog_security() {
  bash scripts/checks/changelog-security.sh --self-test
  VEX_ROOT=. bash scripts/checks/changelog-security.sh --section "$VERSION" "$CHANGELOG"
}

# readme_pins CRATE: reads a README on stdin and prints the version of every
# install line that pins CRATE exactly, one per line: a manifest line
# (`<crate> = "=X.Y.Z"` or `<crate> = { version = "=X.Y.Z", ... }`) or a
# `cargo add <crate>@=X.Y.Z` command.
readme_pins() {
  local crate="$1"
  awk -v crate="$crate" '
    index($0, crate " = ") == 1 && match($0, /"=[^"]*"/) { print substr($0, RSTART + 2, RLENGTH - 3); next }
    index($0, "cargo add " crate "@=") == 1 {
      v = substr($0, length("cargo add " crate "@=") + 1)
      sub(/[[:space:]].*/, "", v)
      print v
    }
  '
}

# The crate README is its crates.io page and the repository README lists
# every crate: each has an install line of the crate, and every one pins the
# version being released. A pre-release keeps the lines of the release before it.
check_readme_pin() {
  local readme="crates/$CRATE/README.md" pins stale failed=0 file
  if [[ "$CRATE" == ferrosmart ]]; then
    echo "ferrosmart installs as an image, which the quickstart pins"
    return 0
  fi
  if [[ "$VERSION" == *-* ]]; then
    echo "a pre-release moves no install line"
    return 0
  fi
  if [[ ! -f "$readme" ]]; then
    echo "::error::$CRATE has no $readme." >&2
    return 1
  fi
  for file in "$readme" README.md; do
    pins="$(readme_pins "$CRATE" <"$file")"
    if [[ -z "$pins" ]]; then
      echo "::error::$file has no install line pinning $CRATE as '$CRATE = \"=$VERSION\"'." >&2
      failed=1
      continue
    fi
    stale="$(grep -vxF "$VERSION" <<<"$pins" || true)"
    if [[ -n "$stale" ]]; then
      echo "::error::$file pins $CRATE at $(paste -sd, - <<<"$stale"); the release is $VERSION." >&2
      failed=1
    fi
  done
  [[ "$failed" -eq 0 ]] && echo "OK: the install lines of $CRATE pin $VERSION"
}

# compose_pin: reads a compose file on stdin and prints, one per line, the
# image and the default tag of every FerroSMART image it names (the server's
# and the console's), as `ferrosmart 0.1.0` or `ferrosmart-console 0.1.0`.
compose_pin() {
  # shellcheck disable=SC2016 # the compose interpolation is matched as text
  sed -n 's#^[[:space:]]*image:[[:space:]]*ghcr\.io/ferrohealth/\(ferrosmart\(-console\)\{0,1\}\):\${FERROSMART_VERSION:-\([^}]*\)}[[:space:]]*$#\1 \3#p'
}

# The quickstart rides along as a release asset and pulls the two images this
# tag publishes, so their default tag is the version being released. The
# console image runs twice, as the console and as its SSR renderer, so an
# image may be named more than once. A pre-release keeps the tag of the
# release before it; a crate ships no image.
check_compose_pin() {
  local pins stale
  if [[ "$CRATE" != ferrosmart ]]; then
    echo "$CRATE ships no image"
    return 0
  fi
  if [[ "$VERSION" == *-* ]]; then
    echo "a pre-release moves no quickstart pin"
    return 0
  fi
  pins="$(compose_pin <compose.yaml)"
  if [[ "$(cut -d' ' -f1 <<<"$pins" | sort -u | paste -sd, -)" != ferrosmart,ferrosmart-console ]]; then
    echo "::error::compose.yaml names no 'image: ghcr.io/ferrohealth/ferrosmart:\${FERROSMART_VERSION:-$VERSION}' and 'image: ghcr.io/ferrohealth/ferrosmart-console:\${FERROSMART_VERSION:-$VERSION}'." >&2
    return 1
  fi
  stale="$(cut -d' ' -f2 <<<"$pins" | grep -vxF "$VERSION" | sort -u || true)"
  if [[ -n "$stale" ]]; then
    echo "::error::compose.yaml pins a FerroSMART image at $(paste -sd, - <<<"$stale"); the release is $VERSION." >&2
    return 1
  fi
  echo "OK: compose.yaml pins the ferrosmart and ferrosmart-console images at $VERSION"
}

check_notes() {
  notes "$TAG" "$NOTES"
  echo "Release notes for $VERSION ($(wc -l <"$NOTES" | tr -d ' ') lines):"
  cat "$NOTES"
}

check_notes_content() {
  if ! grep -q 'commitment runs until the end of [A-Z][a-z]* [0-9]\{4\} ' "$NOTES"; then
    echo "::error::the release notes for $TAG do not state the support period (Regulation (EU) 2024/2847 Art 13(19))." >&2
    return 1
  fi
  echo "the notes carry the support period"
}

# The list: "<function> <title>", in the order the plan job runs them. A
# check that reads the notes comes after check_notes.
list() {
  cat <<'EOF'
check_milestone The milestone titled as the tag holds no open item
check_version The tag matches the version of the crate it releases
check_semver The public API breaks nothing its version does not allow (cargo-semver-checks)
check_changelog_structure Changelog structure (no duplicate subsections, Keep a Changelog types only)
check_changelog_fragments Every changelog fragment of the crate is assembled into its section
check_changelog_links The changelog links compare from the tag being cut
check_changelog_security The Security section of the cut names its advisories and its reason
check_readme_pin The install lines of the crate pin the version being released
check_compose_pin The quickstart pins the image being released
check_notes The changelog section for this tag becomes the release notes
check_notes_content The release notes carry the support period
EOF
}

checks() {
  TAG="$1"
  VERSION="$(version_of "$TAG")"
  CRATE="$(crate_of "$TAG")"
  CHANGELOG="$(changelog_of "$TAG")"
  NOTES="$2"
  local fn title notes_ok=1 rc
  local -a failed=()
  while read -r fn title; do
    if [[ "$fn" == check_notes_content && "$notes_ok" -eq 0 ]]; then
      echo "skipped: $title (no notes were composed)"
      failed+=("$title (skipped: no notes)")
      continue
    fi
    if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then echo "::group::$title"; else echo "-- $title"; fi
    set +e
    (
      set -e
      "$fn"
    )
    rc=$?
    set -e
    [[ "${GITHUB_ACTIONS:-}" != "true" ]] || echo "::endgroup::"
    if [[ "$rc" -ne 0 ]]; then
      echo "::error::plan: refused: $title" >&2
      failed+=("$title")
      [[ "$fn" != check_notes ]] || notes_ok=0
    fi
  done < <(list)
  if [[ "${#failed[@]}" -gt 0 ]]; then
    echo "plan: ${#failed[@]} check(s) refused $TAG:" >&2
    printf '  %s\n' ${failed[@]+"${failed[@]}"} >&2
    return 1
  fi
  echo "plan: every release fact for $TAG verified at this tree"
}

self_test() {
  local fails=0 got refused="refused"
  expect() {
    local name="$1" have="$2" want="$3"
    if [[ "$have" != "$want" ]]; then
      echo "self-test: $name: got '$have', want '$want'" >&2
      fails=$((fails + 1))
    fi
  }
  local smart=ferrohealth-smart-v
  got="$(printf '%s\n' ${smart}0.0.9 ${smart}0.1.0 ${smart}0.0.10 ${smart}0.0.8 ${smart}0.0.11-rc.1 ${smart}0.0.11 | order_prev ${smart}0.0.11)"
  expect "version order, not lexical" "$got" "${smart}0.0.10"
  got="$(printf '%s\n' ${smart}0.0.9 ${smart}0.0.10 ${smart}0.0.11 | order_prev ${smart}0.0.10)"
  expect "the tag itself is skipped" "$got" "${smart}0.0.9"
  got="$(printf '%s\n' ${smart}0.0.10 ${smart}0.0.11 | order_prev ${smart}0.0.11-rc.1)"
  expect "a pre-release compares as its release" "$got" "${smart}0.0.10"
  got="$(printf '%s\n' ${smart}0.0.10 ${smart}0.0.11 | order_prev ${smart}0.0.12)"
  expect "an unpushed tag" "$got" "${smart}0.0.11"
  got="$(printf '%s\n' ${smart}0.9.0 ${smart}1.10.0 ${smart}1.9.0 | order_prev ${smart}1.10.0)"
  expect "a minor above nine" "$got" "${smart}1.9.0"
  got="$(printf '%s\n' ${smart}0.0.11 | order_prev ${smart}0.0.1)"
  expect "no tag below" "$got" ""
  got="$(printf '%s\n' v0.5.1 v0.6.0 ferrohealth-authz-v0.9.0 | order_prev ${smart}0.7.0)"
  expect "the legacy v tags count as ferrohealth-smart's" "$got" "v0.6.0"
  got="$(printf '%s\n' v0.6.0 ${smart}0.7.0 | order_prev ${smart}0.8.0)"
  expect "a per-crate tag after the legacy ones" "$got" "${smart}0.7.0"
  got="$(printf '%s\n' v0.6.0 ferrohealth-authz-v0.1.0 ferrohealth-authz-v0.1.10 ferrohealth-authz-v0.1.9 | order_prev ferrohealth-authz-v0.1.10)"
  expect "a crate's tags order apart from the other crate's" "$got" "ferrohealth-authz-v0.1.9"
  got="$(printf '%s\n' v0.6.0 ferrohealth-authz-v0.1.0 | order_prev ferrohealth-authz-v0.2.0)"
  expect "the legacy v tags are not ferrohealth-authz's" "$got" "ferrohealth-authz-v0.1.0"
  expect "the crate of a smart tag" "$(crate_of ferrohealth-smart-v0.7.0)" "ferrohealth-smart"
  expect "the crate of an authz tag" "$(crate_of ferrohealth-authz-v0.1.0)" "ferrohealth-authz"
  expect "the version of an authz tag" "$(version_of ferrohealth-authz-v0.1.0-rc.1)" "0.1.0-rc.1"
  expect "the changelog of an authz tag" "$(changelog_of ferrohealth-authz-v0.1.0)" "crates/ferrohealth-authz/CHANGELOG.md"
  expect "the crate of a session tag" "$(crate_of ferrohealth-session-v0.1.0)" "ferrohealth-session"
  expect "the prefix of a session tag" "$(tag_prefix ferrohealth-session-v0.1.0)" "ferrohealth-session-"
  expect "the changelog of a session tag" "$(changelog_of ferrohealth-session-v0.1.0)" "crates/ferrohealth-session/CHANGELOG.md"
  expect "the changelog of a smart tag" "$(changelog_of ferrohealth-smart-v0.8.0)" "crates/ferrohealth-smart/CHANGELOG.md"
  expect "the changelog of a legacy v tag" "$(changelog_of v0.6.0)" "crates/ferrohealth-smart/CHANGELOG.md"
  expect "a plain date" "$(support_end 2026-10-23)" "October 2031"
  expect "a leap day into a common year" "$(support_end 2028-02-29)" "March 2033"
  expect "a leap day in a common year" "$(support_end 2027-02-29 || echo "$refused")" "$refused"
  expect "the last day of a month" "$(support_end 2026-12-31)" "December 2031"
  expect "an empty date" "$(support_end "" || echo "$refused")" "$refused"
  expect "a month out of range" "$(support_end 2026-13-01 || echo "$refused")" "$refused"
  expect "a day out of range" "$(support_end 2026-04-31 || echo "$refused")" "$refused"
  got="$(printf '%s\n' '```toml' '[dependencies]' 'ferrohealth-authz = "=0.2.0"' '```' | readme_pins ferrohealth-authz)"
  expect "a plain install line" "$got" "0.2.0"
  got="$(printf '%s\n' 'ferrohealth-smart = { version = "=0.8.0", features = ["axum"] }' | readme_pins ferrohealth-smart)"
  expect "an install line with features" "$got" "0.8.0"
  got="$(printf '%s\n' 'cargo add ferrohealth-smart@=0.8.0 --features axum,openehr' | readme_pins ferrohealth-smart)"
  expect "a cargo add line" "$got" "0.8.0"
  got="$(printf '%s\n' 'ferrohealth-smart = "=0.8.0"' 'ferrohealth-authz = "=0.2.0"' | readme_pins ferrohealth-authz)"
  expect "another crate's line is not this crate's" "$got" "0.2.0"
  got="$(printf '%s\n' ferrosmart-v0.1.0 ferrosmart-v0.1.10 ferrosmart-v0.1.9 v0.6.0 ferrohealth-smart-v0.9.0 | order_prev ferrosmart-v0.1.10)"
  expect "the server's tags order apart from the crates'" "$got" "ferrosmart-v0.1.9"
  got="$(printf '%s\n' v0.6.0 ferrohealth-smart-v0.9.0 | order_prev ferrosmart-v0.1.0)"
  expect "the legacy v tags are not the server's" "$got" ""
  local server=ferrosmart-v tags
  tags="$(printf '%s\n' ${server}0.9.0 ${server}0.10.0 ${server}0.11.0-rc.1 ferrohealth-smart-v0.45.0 v0.6.0)"
  expect "the server's highest version is the latest" "$(is_latest ${server}0.10.0 <<< "$tags")" "true"
  expect "a server version above every tag" "$(is_latest ${server}0.10.1 <<< "$tags")" "true"
  expect "an older server version, published again" "$(is_latest ${server}0.9.0 <<< "$tags")" "false"
  expect "a pre-release of the server" "$(is_latest ${server}0.11.0-rc.1 <<< "$tags")" "false"
  expect "a crate, however high" "$(is_latest ferrohealth-smart-v0.45.0 <<< "$tags")" "false"
  expect "another crate" "$(is_latest ferrohealth-session-v0.46.0 <<< "$tags")" "false"
  expect "the crate of a server tag" "$(crate_of ferrosmart-v0.1.0)" "ferrosmart"
  expect "the version of a server tag" "$(version_of ferrosmart-v0.1.0-rc.1)" "0.1.0-rc.1"
  expect "the changelog of a server tag" "$(changelog_of ferrosmart-v0.1.0)" "app/ferrosmart/CHANGELOG.md"
  # shellcheck disable=SC2016 # the compose interpolation is the input text
  got="$(printf '%s\n' '    image: ghcr.io/ferrohealth/ferrosmart:${FERROSMART_VERSION:-0.1.0}' '    image: postgres:19.0@sha256:00' | compose_pin)"
  expect "the quickstart's image pin" "$got" "ferrosmart 0.1.0"
  # shellcheck disable=SC2016 # the compose interpolation is the input text
  got="$(printf '%s\n' '    image: ghcr.io/ferrohealth/ferrosmart:${FERROSMART_VERSION:-0.1.0}' '    image: ghcr.io/ferrohealth/ferrosmart-console:${FERROSMART_VERSION:-0.0.9}' | compose_pin | paste -sd, -)"
  expect "the quickstart's console image pin" "$got" "ferrosmart 0.1.0,ferrosmart-console 0.0.9"
  # shellcheck disable=SC2016 # the compose interpolation is the input text
  got="$(printf '%s\n' '    image: ghcr.io/ferrohealth/ferrosmart-viewer:${FERROSMART_VERSION:-0.1.0}' | compose_pin)"
  expect "another image of the name is no quickstart pin" "$got" ""
  # shellcheck disable=SC2016 # the compose interpolation is the input text
  got="$(printf '%s\n' '    image: ghcr.io/ferrohealth/ferrosmart:0.1.0' '# image: ghcr.io/ferrohealth/ferrosmart:${FERROSMART_VERSION:-9.9.9}' | compose_pin)"
  expect "a fixed tag and a comment are no quickstart pin" "$got" ""
  got="$(printf '%s\n' 'Pin ferrohealth-smart = "=9.9.9" in prose.' 'ferrohealth-smart = "0.8"' 'cargo add ferrohealth-smart' | readme_pins ferrohealth-smart)"
  expect "prose and an inexact requirement are no install line" "$got" ""
  local stub
  stub="$(mktemp -d)"
  mkdir -p "$stub/changelog.d/ferrosmart" "$stub/changelog.d/ferrohealth-authz"
  echo '- Another crate.' > "$stub/changelog.d/ferrohealth-authz/1-other.added.md"
  got="$(cd "$stub" && CRATE=ferrosmart VERSION=0.2.0 check_changelog_fragments 2> /dev/null || echo "$refused")"
  expect "another crate's fragment leaves the cut alone" "$got" "changelog.d/ferrosmart/ holds no fragment"
  rmdir "$stub/changelog.d/ferrosmart"
  got="$(cd "$stub" && CRATE=ferrosmart VERSION=0.2.0 check_changelog_fragments 2> /dev/null || echo "$refused")"
  expect "the cut removed the crate's directory with its last fragment" "$got" "changelog.d/ferrosmart/ holds no fragment"
  mkdir "$stub/changelog.d/ferrosmart"
  echo '- Left behind.' > "$stub/changelog.d/ferrosmart/2-left.added.md"
  got="$(cd "$stub" && CRATE=ferrosmart VERSION=0.2.0 check_changelog_fragments 2> /dev/null || echo "$refused")"
  expect "a fragment the cut left behind" "$got" "$refused"
  # shellcheck disable=SC2016 # the compose interpolation is the input text
  printf '%s\n' '    image: ghcr.io/ferrohealth/ferrosmart:${FERROSMART_VERSION:-0.2.0}' '    image: ghcr.io/ferrohealth/ferrosmart-console:${FERROSMART_VERSION:-0.2.0}' '    image: ghcr.io/ferrohealth/ferrosmart-console:${FERROSMART_VERSION:-0.2.0}' > "$stub/compose.yaml"
  got="$(cd "$stub" && CRATE=ferrosmart VERSION=0.2.0 check_compose_pin 2> /dev/null || echo "$refused")"
  expect "the console image named twice, both at the version" "$got" "OK: compose.yaml pins the ferrosmart and ferrosmart-console images at 0.2.0"
  # shellcheck disable=SC2016 # the compose interpolation is the input text
  printf '%s\n' '    image: ghcr.io/ferrohealth/ferrosmart:${FERROSMART_VERSION:-0.2.0}' '    image: ghcr.io/ferrohealth/ferrosmart-console:${FERROSMART_VERSION:-0.2.0}' '    image: ghcr.io/ferrohealth/ferrosmart-console:${FERROSMART_VERSION:-0.1.0}' > "$stub/compose.yaml"
  got="$(cd "$stub" && CRATE=ferrosmart VERSION=0.2.0 check_compose_pin 2> /dev/null || echo "$refused")"
  expect "one console pin left at the previous version" "$got" "$refused"
  # shellcheck disable=SC2016 # the compose interpolation is the input text
  printf '%s\n' '    image: ghcr.io/ferrohealth/ferrosmart:${FERROSMART_VERSION:-0.2.0}' '    image: ghcr.io/ferrohealth/ferrosmart:${FERROSMART_VERSION:-0.2.0}' > "$stub/compose.yaml"
  got="$(cd "$stub" && CRATE=ferrosmart VERSION=0.2.0 check_compose_pin 2> /dev/null || echo "$refused")"
  expect "a quickstart without the console image" "$got" "$refused"
  rm -r -- "$stub"
  if [[ "$fails" -gt 0 ]]; then
    echo "plan.sh self-test FAILED ($fails case(s))" >&2
    exit 1
  fi
  echo "plan.sh self-test OK"
}

main() {
  case "${1:-}" in
  checks)
    local tag="${2:-}" flag="${3:-}" notes_file="${4:-}"
    [[ "$#" -eq 2 || ("$#" -eq 4 && "$flag" == "--notes" && -n "$notes_file") ]] || usage
    valid_tag "$tag"
    notes_file="${notes_file:-release-notes.md}"
    [[ "$notes_file" == /* ]] || notes_file="$PWD/$notes_file"
    cd "$(dirname "$0")/../.."
    checks "$tag" "$notes_file"
    ;;
  prev-tag)
    local tag="${2:-}"
    [[ "$#" -eq 2 ]] || usage
    valid_tag "$tag"
    prev_tag "$tag"
    ;;
  latest)
    local tag="${2:-}"
    [[ "$#" -eq 2 ]] || usage
    valid_tag "$tag"
    latest "$tag"
    ;;
  crate)
    local tag="${2:-}"
    [[ "$#" -eq 2 ]] || usage
    valid_tag "$tag"
    crate_of "$tag"
    ;;
  changelog)
    local tag="${2:-}"
    [[ "$#" -eq 2 ]] || usage
    valid_tag "$tag"
    changelog_of "$tag"
    ;;
  notes)
    local tag="${2:-}" out="${3:-}"
    [[ "$#" -eq 3 ]] || usage
    valid_tag "$tag"
    [[ "$out" == /* ]] || out="$PWD/$out"
    cd "$(dirname "$0")/../.."
    notes "$tag" "$out"
    ;;
  support-end)
    local date="${2:-}"
    [[ "$#" -eq 2 ]] || usage
    support_end "$date" || {
      echo "::error::plan: '$date' is not a YYYY-MM-DD date" >&2
      exit 1
    }
    ;;
  --self-test)
    [[ "$#" -eq 1 ]] || usage
    self_test
    ;;
  *) usage ;;
  esac
}

main "$@"
