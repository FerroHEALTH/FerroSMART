#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# scripts/vendor/ferrobridge-family.sh
#
# Vendors the list of what FerroBRIDGE needs in FerroEHR per lane of its
# family demo, e2e/family/rights.tsv, into docs/specs/ferrobridge-family/,
# from FerroHEALTH/FerroBRIDGE at the commit the "FerroBRIDGE rights at
# FerroEHR" row of docs/VERSIONS.md pins. The Inferno lane (#1480) gives its
# FerroBRIDGE the rights of one row, so this repository keeps no list of its
# own. Each file is checked against the commit's git blob id.
#
# Redistribution: FerroBRIDGE is BUSL-1.1 under the same Licensor as this
# repository, and the files are copied verbatim with their SPDX headers.
#
# Usage:
#   scripts/vendor/ferrobridge-family.sh
#
# Requires: curl, shasum, jq.

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

# shellcheck source=scripts/vendor/lib/corpus.sh
# shellcheck disable=SC1091 # shellcheck is not run with -x; the library is checked on its own
. "$root/scripts/vendor/lib/corpus.sh"

corpus_require curl shasum jq

dest="docs/specs/ferrobridge-family"
paths=(LICENSE e2e/family/rights.tsv)

pin="$(corpus_pin_cell "FerroBRIDGE rights at FerroEHR")"
repo="$(corpus_pin_repo "$pin")"
commit="$(corpus_pin_commit "$pin")"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

committed="$(corpus_commit_date "$repo" "$commit")"
[[ -n "$committed" ]] || die "cannot read the date of $commit"
corpus_take_raw "$repo" "$commit" "$tmp/tree" "${paths[@]}"
grep -q 'Business Source License 1.1' "$tmp/tree/LICENSE" || die "LICENSE is not the Business Source License 1.1"

rm -rf "$dest"
mkdir -p "$dest"
cp -R "$tmp/tree/." "$dest/"

rows=""
while IFS= read -r file; do
  path="${file#"$dest"/}"
  rows="$rows
| \`$path\` | \`$(corpus_sha256 "$file")\` | \`$(corpus_blob_id "$file")\` |"
done < <(find "$dest" -type f ! -name PROVENANCE.md | LC_ALL=C sort)

files="$(corpus_file_count "$dest")"
digest="$(corpus_tree_digest "$dest")"
fetched="$(corpus_fetched)"

cat > "$dest/PROVENANCE.md" << PROV
<!-- This file describes vendored material; the bytes beside it are copied
     verbatim and keep the licence their headers and LICENSE name. -->

# Provenance: the FerroBRIDGE rights at FerroEHR

Vendored verbatim by \`scripts/vendor/ferrobridge-family.sh\`. Never
edit a file here: change the pin in docs/VERSIONS.md and re-run the script.

- Source: <https://github.com/$repo>
- Pin: commit \`$commit\` ($committed)
- Fetched: $fetched, each file from raw.githubusercontent.com at the commit
  and checked against the git blob id the commit records
- Licence: the Business Source License 1.1 (\`LICENSE\`), the Licensor of
  this repository; the files are unmodified
- Layout: the upstream paths, unchanged
- Files: $files
- Tree digest (sha256 over the sorted per-file \`sha256  path\` listing,
  \`PROVENANCE.md\` excluded): \`$digest\`
- Read by: the Inferno lane (#1480), which gives its FerroBRIDGE the scopes
  and the FerroEHR grants of the row \`summary\`

| File | sha256 | git blob id |
|---|---|---|$rows
PROV

say "$files files, tree digest $digest"
say "done"
