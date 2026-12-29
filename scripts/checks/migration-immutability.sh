#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# Migration guard: every migration the newest FerroSMART release carries is in
# the tree byte for byte, every other one is numbered after them, and each one
# runs in a transaction.
#
# sqlx keeps the checksum of each file a database applied and refuses to start
# on a database whose file changed, so an edit, a rename or a removal locks a
# deployment out of its own database at the upgrade. A change to the schema is
# a new file with the next number. A file no release carries yet may still
# change: no deployment has applied it.
#
# sqlx runs a file that opens with `-- no-transaction` outside a transaction
# (sqlx 0.9, `migrate!`), so a failure halfway leaves the database half
# changed, where the book's upgrade page says that it is as it was.
#
# The newest release is the highest ferrosmart-vX.Y.Z tag. A checkout with no
# such tag fails the guard, since nothing then says what was released. No
# specification governs this: our own design, as FerroEHR's guard of this name.
#
# Usage:
#   scripts/checks/migration-immutability.sh
#   scripts/checks/migration-immutability.sh --self-test
#
# Exit 0 = every released migration is as it was released. Exit 1 = one is
# not, a new one is numbered among them, one runs outside a transaction, or no
# release tag is here.
set -euo pipefail

readonly MIGRATIONS="app/ferrosmart/migrations"

# The highest release tag of the repository at $1, or nothing.
newest_release() {
  local root="$1"
  git -C "$root" tag --list 'ferrosmart-v*' |
    sed -nE 's/^ferrosmart-v([0-9]+\.[0-9]+\.[0-9]+)$/\1/p' | sort -V | tail -n1 |
    sed 's/^/ferrosmart-v/'
}

# The number a migration file's name $1 starts with, without leading zeros.
number() {
  local name="${1##*/}"
  echo "$((10#${name%%_*}))"
}

# Checks the tree of the repository at $1.
check() {
  local root="$1" tag file blob last=0 bad=0
  tag="$(newest_release "$root")"
  if [[ -z "$tag" ]]; then
    echo "migration-immutability: no ferrosmart-vX.Y.Z tag here; run git fetch --tags" >&2
    return 1
  fi
  local -a released=()
  while IFS= read -r file; do
    released+=("$file")
  done < <(git -C "$root" ls-tree -r --name-only "$tag" -- "$MIGRATIONS/")
  if [[ ${#released[@]} -eq 0 ]]; then
    echo "migration-immutability: $tag holds no file under $MIGRATIONS" >&2
    return 1
  fi
  for file in "${released[@]}"; do
    if (($(number "$file") > last)); then
      last="$(number "$file")"
    fi
    if [[ ! -f "$root/$file" ]]; then
      echo "migration-immutability: $file is gone, and $tag released it" >&2
      bad=1
      continue
    fi
    blob="$(git -C "$root" rev-parse "$tag:$file")"
    if [[ "$(git hash-object --no-filters "$root/$file")" != "$blob" ]]; then
      echo "migration-immutability: $file differs from the one $tag released" >&2
      bad=1
    fi
  done
  while IFS= read -r file; do
    if ! grep -qxF "$MIGRATIONS/${file##*/}" <<<"$(printf '%s\n' "${released[@]}")" &&
      (($(number "$file") <= last)); then
      echo "migration-immutability: ${file##*/} is new and must be numbered after $last" >&2
      bad=1
    fi
    if [[ "$(head -c 17 "$file")" == "-- no-transaction" ]]; then
      echo "migration-immutability: ${file##*/} runs outside a transaction; a failure would leave the database half changed" >&2
      bad=1
    fi
  done < <(find "$root/$MIGRATIONS" -type f -name '[0-9]*_*.sql' | sort)
  if ((bad)); then
    echo "Put the released file back (git checkout $tag -- $MIGRATIONS/<file>) and write the change as a new file with the next number." >&2
    return 1
  fi
  echo "migration-immutability: the ${#released[@]} migrations of $tag are as it released them."
}

self_test() {
  local tmp failed=0
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064 # expand $tmp now, while it is in scope
  trap "rm -rf '$tmp'" EXIT
  local git=(git -C "$tmp" -c user.email=t@example.invalid -c user.name=t
    -c commit.gpgsign=false -c tag.gpgsign=false)
  git init -q --initial-branch=main "$tmp"
  mkdir -p "$tmp/$MIGRATIONS"
  printf 'SELECT 1;\n' >"$tmp/$MIGRATIONS/0001_one.sql"
  "${git[@]}" add "$MIGRATIONS/0001_one.sql"
  "${git[@]}" commit -qm "one"

  # Runs the check on the tree as it is: $1 the case, $2 pass or fail.
  expect() {
    local got=pass
    check "$tmp" >/dev/null 2>&1 || got=fail
    if [[ "$got" != "$2" ]]; then
      echo "migration-immutability: self-test: $1: wanted $2, got $got" >&2
      failed=1
    fi
  }

  expect "a checkout with no release tag" fail
  "${git[@]}" tag ferrosmart-v0.9.0
  printf 'SELECT 1, 1;\n' >"$tmp/$MIGRATIONS/0001_one.sql"
  printf 'SELECT 2;\n' >"$tmp/$MIGRATIONS/0002_two.sql"
  "${git[@]}" add "$MIGRATIONS/0001_one.sql" "$MIGRATIONS/0002_two.sql"
  "${git[@]}" commit -qm "two"
  "${git[@]}" tag ferrosmart-v0.10.0
  "${git[@]}" tag ferrohealth-smart-v9.0.0
  expect "the files of the highest version, 0.10.0 above 0.9.0" pass
  printf 'SELECT 3;\n' >"$tmp/$MIGRATIONS/0003_three.sql"
  expect "a new file with the next number" pass
  printf 'SELECT 3, 3;\n' >"$tmp/$MIGRATIONS/0003_three.sql"
  expect "a change to a file no release carries" pass
  printf 'SELECT 0;\n' >"$tmp/$MIGRATIONS/0002_between.sql"
  expect "a new file numbered among the released ones" fail
  printf -- '-- no-transaction\nSELECT 3;\n' >"$tmp/$MIGRATIONS/0003_three.sql"
  unlink "$tmp/$MIGRATIONS/0002_between.sql"
  expect "a new file that runs outside a transaction" fail
  printf 'SELECT 3;\n-- no-transaction\n' >"$tmp/$MIGRATIONS/0003_three.sql"
  expect "the same words on another line, which sqlx does not read" pass
  printf 'SELECT 2; -- a word\n' >"$tmp/$MIGRATIONS/0002_two.sql"
  expect "a released file with another comment" fail
  "${git[@]}" checkout -q -- "$MIGRATIONS/0002_two.sql"
  expect "a released file put back" pass
  mv "$tmp/$MIGRATIONS/0002_two.sql" "$tmp/$MIGRATIONS/0002_deux.sql"
  expect "a released file with another name" fail
  unlink "$tmp/$MIGRATIONS/0002_deux.sql"
  expect "a released file that is gone" fail

  ((failed == 0)) || return 1
  echo "migration-immutability: self-test passed."
}

case "${1:-}" in
--self-test) self_test ;;
"") check "$(git rev-parse --show-toplevel)" ;;
*)
  echo "usage: $0 [--self-test]" >&2
  exit 2
  ;;
esac
