#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# scripts/vendor/cds-hooks.sh
#
# Vendors the CDS Hooks 2.0.1 specification page (STU2 Release, Technical
# Correction 1, package hl7.fhir.uv.cds-hooks 2.0.1) into
# docs/specs/cds-hooks/, at the commit of the v2.0.1 tag of HL7/cds-hooks.
# The CDS Hooks client JWT profile of ferrohealth-smart (#1187) reads its
# Trusting CDS Clients section, and the onward exchange of an asserted user
# (#1188) its Calling a CDS Service and FHIR Resource Access sections.
#
# Redistribution: the page states its licence in its Intellectual Property
# Statements, Creative Commons Attribution 4.0 International. The script
# fails if the page stops saying so.
#
# Usage:
#   scripts/vendor/cds-hooks.sh
#
# Requires: curl, tar, shasum, jq.

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

# shellcheck source=scripts/vendor/lib/corpus.sh
# shellcheck disable=SC1091 # shellcheck is not run with -x; the library is checked on its own
. "$root/scripts/vendor/lib/corpus.sh"

corpus_require curl tar shasum jq

dest="docs/specs/cds-hooks"
document="input/pagecontent/index.md"
request="publication-request.json"
statement='The specification is licensed under a Creative Commons Attribution 4.0 International License.'

pin="$(corpus_pin_cell "CDS Hooks 2.0.1")"
repo="$(corpus_pin_repo "$pin")"
commit="$(corpus_pin_commit "$pin")"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

say "$repo at $commit"
committed="$(corpus_commit_date "$repo" "$commit")"
[[ -n "$committed" ]] || die "cannot read the date of $commit"
tree_root="$(corpus_fetch "$repo" "$commit" "$tmp")"

rm -rf "$dest"
mkdir -p "$dest"
corpus_take "$tree_root" "$dest" "$document"
corpus_take "$tree_root" "$dest" "$request"
grep -qF "$statement" "$dest/$document" ||
  die "$document no longer states the CC BY 4.0 licence in its Intellectual Property Statements"
[[ "$(jq -r .version "$dest/$request")" == "2.0.1" ]] ||
  die "$request does not name version 2.0.1"

page_sha="$(corpus_sha256 "$dest/$document")"
page_blob="$(corpus_blob_id "$dest/$document")"
request_sha="$(corpus_sha256 "$dest/$request")"
request_blob="$(corpus_blob_id "$dest/$request")"
files="$(corpus_file_count "$dest")"
digest="$(corpus_tree_digest "$dest")"
fetched="$(corpus_fetched)"

cat > "$dest/PROVENANCE.md" << PROV
<!-- This file describes vendored third-party material; the bytes beside it
     keep their upstream licence, not the licence of this repository. -->

# Provenance: CDS Hooks 2.0.1

Vendored verbatim by \`scripts/vendor/cds-hooks.sh\`. Never edit a file here:
change the pin in docs/VERSIONS.md and re-run the script.

- Source: <https://github.com/$repo>, the specification page
  \`$document\` and the publication request \`$request\`
- Pin: tag \`v2.0.1\` commit \`$commit\` ($committed), the STU2 Release
  Technical Correction 1 that HL7 publishes as package
  \`hl7.fhir.uv.cds-hooks\` 2.0.1 at <https://cds-hooks.hl7.org/STU2/>
- Fetched: $fetched
- Upstream licence: the page states its licence in its Intellectual Property
  Statements, verbatim: "$statement"
  (<https://creativecommons.org/licenses/by/4.0/legalcode>). The files are
  redistributed unmodified, with that statement.
- Layout: the upstream paths, unchanged
- Files: $files
- Tree digest (sha256 over the sorted per-file \`sha256  path\` listing,
  \`PROVENANCE.md\` excluded): \`$digest\`
- Read by: #1187 (Trusting CDS Clients, JWT Signing Algorithm) and #1188
  (Calling a CDS Service, FHIR Resource Access)

| File | sha256 | git blob id |
|---|---|---|
| \`$document\` | \`$page_sha\` | \`$page_blob\` |
| \`$request\` | \`$request_sha\` | \`$request_blob\` |
PROV

say "$files files, tree digest $digest"
say "done"
