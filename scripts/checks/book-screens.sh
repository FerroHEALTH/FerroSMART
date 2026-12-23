#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# The book screens guard: the book shows every screen the console's
# Playwright run captures, and nothing else (#1338). No specification
# governs this: our own design.
#
# A screen is the name of a `capture(page, '<name>')` call under
# app/ferrosmart-console/tests/e2e/. A state of a screen, such as an empty
# list, goes through `captureState` and is for the review alone. For each
# screen the book's image folder website/book/src/integrate/img/ holds
# `<name>.png` (light) and `<name>-dark.png` (dark), and a page under
# website/book/src/ shows the light image with alt text and links the dark
# one as `[Dark theme](...)`.
# A file of the folder no screen names is refused, so a renamed or removed
# screen leaves no stale image. scripts/site/screens.sh copies the images
# from a CI run.
#
#   scripts/checks/book-screens.sh              check the tree
#   scripts/checks/book-screens.sh --self-test  prove each refusal
#
# Exit 0 when the book shows every screen, 1 naming each gap, 2 on a usage
# error.

set -euo pipefail

readonly SPECS=app/ferrosmart-console/tests/e2e
readonly BOOK=website/book/src
readonly IMG=website/book/src/integrate/img

# screens ROOT: the screen names the console's tests capture, one per line,
# sorted. A capture whose name is not a literal fails, since the guard
# could not see it.
screens() {
  local root="$1" calls literal
  calls="$(grep -ho 'capture(' "$root/$SPECS"/*.spec.ts | wc -l | tr -d ' ')"
  literal="$(grep -hoE "capture\(page, '[a-z0-9-]+'" "$root/$SPECS"/*.spec.ts | wc -l | tr -d ' ')"
  if [[ "$calls" != "$literal" ]]; then
    echo "book-screens: a capture under $SPECS names its screen by other than a literal of lowercase letters, digits and hyphens" >&2
    return 1
  fi
  grep -hoE "capture\(page, '[a-z0-9-]+'" "$root/$SPECS"/*.spec.ts |
    sed -E "s/capture\(page, '([a-z0-9-]+)'/\1/" | sort -u
}

check() {
  local root="$1" names name file base gaps=() pages
  names="$(screens "$root")" || return 1
  if [[ -z "$names" ]]; then
    echo "book-screens: no capture found under $SPECS" >&2
    return 1
  fi
  pages="$(find "$root/$BOOK" -name '*.md' -type f)"
  while IFS= read -r name; do
    for file in "$name.png" "$name-dark.png"; do
      [[ -f "$root/$IMG/$file" ]] || gaps+=("$IMG/$file is missing")
    done
    # shellcheck disable=SC2086 # the page list splits on whitespace; no book path holds a space
    grep -qE "!\[[^]]+\]\(([./a-z-]*/)?img/$name\.png\)" $pages ||
      gaps+=("no book page shows img/$name.png with alt text")
    # shellcheck disable=SC2086 # as above
    grep -qE "\[Dark theme\]\(([./a-z-]*/)?img/$name-dark\.png\)" $pages ||
      gaps+=("no book page links img/$name-dark.png as [Dark theme]")
  done <<<"$names"
  while IFS= read -r file; do
    base="$(basename "$file")"
    base="${base%.png}"
    base="${base%-dark}"
    if [[ "$file" != *.png ]] || ! grep -qxF -- "$base" <<<"$names"; then
      gaps+=("$IMG/$(basename "$file") is no screen the console captures")
    fi
  done < <(find "$root/$IMG" -type f | sort)
  if ((${#gaps[@]} > 0)); then
    echo "book-screens: the book does not show the console's screens:" >&2
    printf '  %s\n' "${gaps[@]}" >&2
    echo "take the images from a CI run with scripts/site/screens.sh and show each on a book page." >&2
    return 1
  fi
  echo "book-screens: OK, the book shows each of the $(wc -l <<<"$names" | tr -d ' ') screens the console captures, light and dark."
}

self_test() {
  local work tree
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' RETURN
  fail() {
    echo "book-screens: self-test FAILED: $*" >&2
    exit 1
  }
  # sound TREE: a tree whose book shows its one screen, `consent`.
  sound() {
    local tree="$1"
    mkdir -p "$tree/$SPECS" "$tree/$IMG" "$tree/$BOOK/configure"
    printf "test('a', async ({ page }) => {\n    await capture(page, 'consent');\n});\n" >"$tree/$SPECS/screens.spec.ts"
    printf 'png' >"$tree/$IMG/consent.png"
    printf 'png' >"$tree/$IMG/consent-dark.png"
    printf '![The consent page](../integrate/img/consent.png)\n\n[Dark theme](../integrate/img/consent-dark.png).\n' >"$tree/$BOOK/configure/consent.md"
  }
  # refused CASE TREE PATTERN: the check of TREE fails naming PATTERN.
  refused() {
    if check "$2" >/dev/null 2>"$work/err"; then
      fail "$1 passed"
    fi
    grep -qF -- "$3" "$work/err" || fail "$1 was refused without naming '$3': $(cat "$work/err")"
  }
  tree="$work/sound"
  sound "$tree"
  check "$tree" >/dev/null 2>&1 || fail "a sound book was refused"

  tree="$work/new-screen"
  sound "$tree"
  printf "    await capture(page, 'picker');\n" >>"$tree/$SPECS/screens.spec.ts"
  refused "a screen with no image" "$tree" "img/picker.png is missing"

  tree="$work/no-dark"
  sound "$tree"
  rm "$tree/$IMG/consent-dark.png"
  refused "a screen with no dark image" "$tree" "img/consent-dark.png is missing"

  tree="$work/not-shown"
  sound "$tree"
  printf '[Dark theme](../integrate/img/consent-dark.png).\n' >"$tree/$BOOK/configure/consent.md"
  refused "an image no page shows" "$tree" "shows img/consent.png"

  tree="$work/no-alt"
  sound "$tree"
  printf '![](../integrate/img/consent.png)\n\n[Dark theme](../integrate/img/consent-dark.png).\n' >"$tree/$BOOK/configure/consent.md"
  refused "an image with no alt text" "$tree" "shows img/consent.png with alt text"

  tree="$work/no-dark-link"
  sound "$tree"
  printf '![The consent page](../integrate/img/consent.png)\n' >"$tree/$BOOK/configure/consent.md"
  refused "a dark image no page links" "$tree" "links img/consent-dark.png"

  tree="$work/stale"
  sound "$tree"
  printf 'png' >"$tree/$IMG/chooser.png"
  refused "an image of no screen" "$tree" "img/chooser.png is no screen"

  tree="$work/stray"
  sound "$tree"
  printf '0.1.0\n' >"$tree/$IMG/captured-version.txt"
  refused "a file that is no image" "$tree" "img/captured-version.txt is no screen"

  tree="$work/variable"
  sound "$tree"
  printf '    await capture(page, name);\n' >>"$tree/$SPECS/screens.spec.ts"
  refused "a capture named by a variable" "$tree" "other than a literal"
  echo "book-screens: self-test OK (a sound book passed; a missing light or dark image, a page without the image or its alt text or its dark link, a stale image, a stray file and a capture named by a variable were refused)."
}

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
case "${1:-}" in
  "") check "$root" ;;
  --self-test) self_test ;;
  *)
    echo "usage: $0 [--self-test]" >&2
    exit 2
    ;;
esac
