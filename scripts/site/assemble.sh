#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
#
# assemble.sh: build the site the way GitHub Pages serves it, from its own
# pages and the book, into one directory (no specification governs this: our
# own design). Both are drawn with @ferrohealth/site, the package
# website/package.json pins.
#
#   scripts/site/assemble.sh OUT
#
# The pages of website/site/ stand at the site root and the book under /docs/,
# which is what book.toml's site-url declares. The pages read their figures
# from the badges in conformance/badges/ and the release from the server's
# changelog. Three things are rendered on the way:
#
#   * the version markers of the book, from the manifests, so it states no
#     version the tree has moved past: {{version:<crate>}} is the version
#     of crates/<crate>/Cargo.toml, {{version:ferrosmart}} the server's
#     version in app/ferrosmart/Cargo.toml, and {{dep:<name>}} the
#     requirement the root [workspace.dependencies] gives <name>. A marker that names nothing
#     fails the assembly.
#   * the book's theme: mdBook reads it and the favicon from the book's theme
#     directory, so the book is built from a staged copy that adds the
#     package's theme and the favicons of assets/brand/, and the repository
#     keeps one copy of the artwork.
#   * each page of the book gets its own hashed Content-Security-Policy
#     (scripts/site/book-csp.sh).
#
# The assembled site is checked at the end: no page of the package runs a
# script or loads from another host, and every address of
# website/site/addresses.txt answers. The assembly reads nothing from the
# network.
#
# The script leaves the source tree untouched: the book is staged and built
# in temporary directories.

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

readonly OUT="${1:?usage: $0 OUT}"
readonly SITE=website/site
readonly TOOL=website/node_modules/.bin/ferrohealth-site

if [[ ! -x "$TOOL" ]]; then
  echo "assemble: run 'npm ci --prefix website --ignore-scripts' first" >&2
  exit 1
fi

# shellcheck source=scripts/site/toolchain.sh
# shellcheck disable=SC1091 # shellcheck is not run with -x; the library is checked on its own
. scripts/site/toolchain.sh
if ! command -v mdbook > /dev/null 2>&1; then
  echo "assemble: mdbook not found; install mdbook $MDBOOK_VERSION (docs/VERSIONS.md)" >&2
  exit 1
fi
mdbook_seen="$(mdbook --version)"
if [[ "$mdbook_seen" != "mdbook v$MDBOOK_VERSION" ]]; then
  echo "assemble: found $mdbook_seen, but the book is pinned to mdbook v$MDBOOK_VERSION (docs/VERSIONS.md)" >&2
  exit 1
fi

# package_version MANIFEST: the version of the [package] or
# [workspace.package] table of MANIFEST.
package_version() {
  local manifest="$1"
  awk '/^\[(workspace\.)?package\]/ { p = 1; next } /^\[/ { p = 0 }
    p && $1 == "version" { if (match($0, /"[^"]*"/)) { print substr($0, RSTART + 1, RLENGTH - 2); exit } }' "$manifest"
}

# workspace_requirement NAME: the version requirement the root manifest's
# [workspace.dependencies] gives NAME.
workspace_requirement() {
  local name="$1"
  awk -v name="$name" '/^\[workspace\.dependencies\]/ { p = 1; next } /^\[/ { p = 0 }
    p && $1 == name { if (match($0, /version = "[^"]*"/)) { print substr($0, RSTART + 11, RLENGTH - 12); exit }
                      else if (match($0, /"[^"]*"/)) { print substr($0, RSTART + 1, RLENGTH - 2); exit } }' Cargo.toml
}

# render FILE: replace every version marker of FILE in place, and fail
# naming a marker no manifest answers.
render() {
  local file=$1 marker kind name value
  while IFS= read -r marker; do
    kind="${marker#\{\{}"
    kind="${kind%%:*}"
    name="${marker#*:}"
    name="${name%\}\}}"
    value=""
    case "$kind" in
      version)
        if [[ "$name" == ferrosmart ]]; then
          value="$(package_version app/ferrosmart/Cargo.toml)"
        elif [[ -f "crates/$name/Cargo.toml" ]]; then
          value="$(package_version "crates/$name/Cargo.toml")"
        fi
        ;;
      dep) value="$(workspace_requirement "$name")" ;;
      *) ;;
    esac
    if [[ -z "$value" ]]; then
      echo "assemble: $file: $marker names no manifest entry" >&2
      return 1
    fi
    MARKER="$marker" VALUE="$value" perl -pi -e 's/\Q$ENV{MARKER}\E/$ENV{VALUE}/g' "$file"
  done < <(grep -o -E '\{\{(version|dep):[A-Za-z0-9_-]+\}\}' "$file" | sort -u)
}

stage="$(mktemp -d)"
book="$(mktemp -d)"
trap 'rm -rf "$stage" "$book"' EXIT

# The staged tree mirrors the repository's layout, so the book's
# {{#include}} of the server's changelog and compose.yaml resolves as it
# does in the checkout.
mkdir -p "$stage/website" "$stage/app/ferrosmart"
cp -R website/book "$stage/website/book"
rm -rf "$stage/website/book/book"
cp app/ferrosmart/CHANGELOG.md "$stage/app/ferrosmart/"
cp compose.yaml "$stage/"
"$TOOL" book "$SITE" "$stage/website/book/theme" ../../assets/brand/ferrosmart-icon.svg
cp assets/brand/favicon.svg "$stage/website/book/theme/favicon.svg"
cp assets/brand/favicon-32.png "$stage/website/book/theme/favicon.png"
while IFS= read -r page; do
  render "$page"
done < <(find "$stage/website/book/src" -name '*.md')

mdbook build "$stage/website/book" --dest-dir "$book"
scripts/site/book-csp.sh "$book"

rm -rf "${OUT:?}"
"$TOOL" build "$SITE" "$OUT"
mkdir -p "$OUT/docs"
cp -R "$book"/. "$OUT/docs/"

# The brand directory holds the favicons and the marks the pages and the
# book's stylesheet address from the site root.
cp -R assets/brand "$OUT/assets/"

"$TOOL" check "$SITE" "$OUT"

echo "assemble: site at $OUT"
