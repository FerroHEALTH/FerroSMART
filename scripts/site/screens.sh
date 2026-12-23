#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# Takes the book's screens from the `console-screens` artifact of a CI run
# (#1338): each desktop capture becomes website/book/src/integrate/img/<name>.png
# and each desktop-dark capture <name>-dark.png, and an image the run did
# not capture is deleted. A state of a page, `state-<name>.png`, is for
# the review alone and stays out. The README's picture reads two of these images,
# so it moves with them. No browser runs here: CI's `console` job takes the
# screens. No specification governs this: our own design.
#
#   scripts/site/screens.sh            the newest successful CI run on main
#   scripts/site/screens.sh RUN_ID     that run
#
# Then look at every changed image, check that each page's alt text still
# says what its screen shows, and run scripts/checks/book-screens.sh.
# Needs gh, signed in with read access to the repository.
set -euo pipefail
cd "$(dirname "$0")/../.."

readonly IMG=website/book/src/integrate/img

case "${1:-}" in
  "")
    run="$(gh run list --workflow ci.yml --branch main --event push --status success \
      --limit 1 --json databaseId --jq '.[0].databaseId')"
    if [[ -z "$run" ]]; then
      echo "screens: no successful CI run on main to take the screens from" >&2
      exit 1
    fi
    ;;
  *[!0-9]*)
    echo "usage: $0 [RUN_ID]" >&2
    exit 2
    ;;
  *) run="$1" ;;
esac

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
gh run download "$run" --name console-screens --dir "$work"

shopt -s nullglob
light=()
for file in "$work"/screens/desktop/*.png; do
  # A state of a page is captured for the review alone (`captureState`).
  [[ "$(basename "$file")" == state-* ]] || light+=("$file")
done
if ((${#light[@]} == 0)); then
  echo "screens: run $run holds no desktop screen" >&2
  exit 1
fi
mkdir -p "$IMG"
for file in "${light[@]}"; do
  name="$(basename "$file" .png)"
  dark="$work/screens/desktop-dark/$name.png"
  if [[ ! -f "$dark" ]]; then
    echo "screens: run $run holds no dark capture of $name" >&2
    exit 1
  fi
  cp "$file" "$IMG/$name.png"
  cp "$dark" "$IMG/$name-dark.png"
done
for file in "$IMG"/*; do
  base="$(basename "$file")"
  base="${base%.png}"
  base="${base%-dark}"
  if [[ ! -f "$work/screens/desktop/$base.png" ]]; then
    rm "$file"
    echo "screens: deleted $file, a screen run $run did not capture"
  fi
done
echo "screens: the book holds the ${#light[@]} screens of run $run, light and dark."
