# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# shellcheck shell=bash
# Shared helpers for the corpus vendor scripts.
#
# Every corpus script sources this file, reads its pin from a table in
# docs/VERSIONS.md, fetches exactly that pin (a GitHub commit as a tarball
# from codeload.github.com, whose top directory names the commit, or one file
# by URL checked against its recorded sha256), and writes the bytes verbatim
# under docs/specs/<name>/ beside a PROVENANCE.md. Re-running with an
# unchanged pin reproduces the tree byte for byte; only the fetch date in
# PROVENANCE.md moves.
#
# Requires: curl, tar, shasum, jq.
#
# No specification governs this file; it is FerroSMART's own design.

corpus_ua="ferrohealth-smart-vendor (scripts/vendor)"
corpus_matrix="docs/VERSIONS.md"
# The sourcing script names every message, so a failure says which corpus it
# belongs to without each script repeating its own name.
corpus_script="$(basename "${BASH_SOURCE[1]:-${BASH_SOURCE[0]}}" .sh)"

die() {
  printf '%s: %s\n' "$corpus_script" "$*" >&2
  exit 1
}

say() { printf '%s: %s\n' "$corpus_script" "$*"; }

corpus_require() {
  local tool
  for tool in "$@"; do
    command -v "$tool" > /dev/null 2>&1 || die "missing required tool: $tool"
  done
}

# The Pin cell of the docs/VERSIONS.md row whose Item cell is $1, backticks
# removed. This is the single source of truth for every pin.
corpus_pin_cell() {
  local item="$1" cell
  cell="$(awk -F'|' -v item="$item" '
    NF >= 3 {
      k = $2; v = $3
      gsub(/`/, "", k); gsub(/`/, "", v)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", k)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
      if (k == item) { print v; exit }
    }
  ' "$corpus_matrix")"
  [[ -n "$cell" ]] || die "$corpus_matrix has no '$item' row"
  printf '%s\n' "$cell"
}

# Every Item cell of docs/VERSIONS.md that opens with the prefix $1, one per
# line, backticks removed.
corpus_pin_items() {
  local prefix="$1"
  awk -F'|' -v prefix="$prefix" '
    NF >= 3 {
      k = $2
      gsub(/`/, "", k)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", k)
      if (index(k, prefix) == 1) print k
    }
  ' "$corpus_matrix"
}

# The owner/repo a pin cell names: its first token.
corpus_pin_repo() {
  local pin="$1" repo
  repo="$(awk '{ print $1; exit }' <<< "$pin")"
  case "$repo" in
    */*) printf '%s\n' "$repo" ;;
    *) die "the pin '$pin' does not open with an owner/repo" ;;
  esac
}

# The commit a pin cell names: its first 40-hex token.
corpus_pin_commit() {
  local pin="$1" commit
  commit="$(grep -oE '[0-9a-f]{40}' <<< "$pin" | head -n1)"
  [[ -n "$commit" ]] || die "the pin '$pin' names no commit"
  printf '%s\n' "$commit"
}

# The tag a pin cell names: the token after the word `tag`.
corpus_pin_tag() {
  local pin="$1" tag
  tag="$(corpus_pin_field tag "$pin")"
  [[ -n "$tag" ]] || die "the pin '$pin' names no tag"
  printf '%s\n' "$tag"
}

# The token after the word $1 in the pin cell $2, without trailing
# punctuation.
corpus_pin_field() {
  local key="$1" pin="$2"
  awk -v key="$key" '{
    for (i = 1; i < NF; i++) {
      if ($i == key) { t = $(i + 1); gsub(/[,.;:]+$/, "", t); print t; exit }
    }
  }' <<< "$pin"
}

# Prints the body URL $1 answers.
corpus_get() {
  local url="$1"
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -A "$corpus_ua" "$url"
}

# Downloads the one file at URL $1 to $2.
corpus_download() {
  local url="$1" file="$2"
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -A "$corpus_ua" -o "$file" "$url"
}

corpus_api() {
  local url="$1"
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -A "$corpus_ua" \
    -H 'Accept: application/vnd.github+json' "$url"
}

# The commit a tag of $1 resolves to. A tag is mutable, so the provenance
# records the commit; an annotated tag needs the extra dereference hop.
corpus_resolve_tag() {
  local repo="$1" tag="$2" ref kind sha url
  ref="$(corpus_api "https://api.github.com/repos/$repo/git/ref/tags/$tag")" ||
    die "cannot resolve tag $tag of $repo"
  kind="$(jq -r '.object.type // empty' <<< "$ref")"
  sha="$(jq -r '.object.sha // empty' <<< "$ref")"
  if [[ "$kind" = "tag" ]]; then
    url="$(jq -r '.object.url // empty' <<< "$ref")"
    sha="$(corpus_api "$url" | jq -r '.object.sha // empty')"
  fi
  grep -qE '^[0-9a-f]{40}$' <<< "$sha" || die "tag $tag of $repo resolves to no commit"
  printf '%s\n' "$sha"
}

# The committer date of commit $2 of $1, as GitHub records it.
corpus_commit_date() {
  local repo="$1" commit="$2"
  corpus_api "https://api.github.com/repos/$repo/commits/$commit" |
    jq -r '.commit.committer.date // empty'
}

# Downloads $1 at commit $2 into the scratch directory $3 and prints the
# extracted root. The archive's top directory carries the commit, which is the
# proof that the bytes on disk are the pinned ones.
corpus_fetch() {
  local repo="$1" commit="$2" into="$3" root
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -A "$corpus_ua" \
    -o "$into/corpus.tar.gz" "https://codeload.github.com/$repo/tar.gz/$commit" ||
    die "download of $repo at $commit failed"
  mkdir -p "$into/tree"
  tar -xzf "$into/corpus.tar.gz" -C "$into/tree"
  root="$into/tree/${repo##*/}-$commit"
  [[ -d "$root" ]] || die "the archive of $repo does not carry commit $commit"
  printf '%s\n' "$root"
}

# Copies each named path from the archive root $1 to $2, keeping the upstream
# layout so a vendored file can be compared with its source by path.
corpus_take() {
  local src="$1" dest="$2" path
  shift 2
  for path in "$@"; do
    [[ -e "$src/$path" ]] || die "the archive has no $path"
    mkdir -p "$dest/$(dirname "$path")"
    cp -R "$src/$path" "$dest/$path"
  done
}

# Copies each named path of $1 at commit $2 into $3, one file at a time from
# raw.githubusercontent.com, for a repository too large to fetch whole. A path
# ending in `/` takes every file under that directory. Each file's git blob id
# is checked against the tree GitHub records for the commit, which is the
# proof that the bytes on disk are the pinned ones.
corpus_take_raw() {
  local repo="$1" commit="$2" dest="$3" path dir listing file want
  shift 3
  local scratch
  scratch="$(mktemp -d)"
  for path in "$@"; do
    case "$path" in
      */)
        dir="${path%/}"
        listing="$(corpus_api "https://api.github.com/repos/$repo/git/trees/$commit:$dir?recursive=1")" ||
          die "$repo at $commit has no directory $dir"
        [[ "$(jq -r '.truncated' <<< "$listing")" = "false" ]] || die "the tree of $dir is truncated"
        while IFS=$'\t' read -r file want; do
          corpus_take_raw_one "$repo" "$commit" "$dest" "$dir/$file" "$want"
        done < <(jq -r '.tree[] | select(.type == "blob") | [.path, .sha] | @tsv' <<< "$listing")
        ;;
      *)
        dir="$(dirname "$path")"
        if [[ ! -f "$scratch/$dir.tsv" ]]; then
          mkdir -p "$(dirname "$scratch/$dir.tsv")"
          listing="$(corpus_api "https://api.github.com/repos/$repo/git/trees/$commit:$([[ "$dir" = . ]] || printf '%s' "$dir")")" ||
            die "$repo at $commit has no directory $dir"
          jq -r '.tree[] | select(.type == "blob") | [.path, .sha] | @tsv' <<< "$listing" > "$scratch/$dir.tsv"
        fi
        want="$(awk -F'\t' -v f="$(basename "$path")" '$1 == f { print $2; exit }' "$scratch/$dir.tsv")"
        [[ -n "$want" ]] || die "$repo at $commit has no file $path"
        corpus_take_raw_one "$repo" "$commit" "$dest" "$path" "$want"
        ;;
    esac
  done
  rm -rf "$scratch"
}

# Downloads one file of corpus_take_raw and checks its blob id against $5.
corpus_take_raw_one() {
  local repo="$1" commit="$2" dest="$3" path="$4" want="$5" got
  mkdir -p "$dest/$(dirname "$path")"
  corpus_download "https://raw.githubusercontent.com/$repo/$commit/$path" "$dest/$path" ||
    die "download of $path failed"
  got="$(corpus_blob_id "$dest/$path")"
  [[ "$got" = "$want" ]] || die "$path has blob id $got, the commit records $want"
}

# The git blob id of the file $1: sha1 over `blob <size>\0` and the bytes.
corpus_blob_id() {
  local file="$1" size
  size="$(wc -c < "$file" | tr -d '[:space:]')"
  {
    printf 'blob %s\0' "$size"
    cat "$file"
  } | shasum -a 1 | cut -d' ' -f1
}

corpus_sha256() {
  local file="$1"
  shasum -a 256 "$file" | cut -d' ' -f1
}

corpus_sha1() {
  local file="$1"
  shasum -a 1 "$file" | cut -d' ' -f1
}

# One digest over a whole vendored tree: sha256 of the sorted per-file
# `sha256  path` listing, with the provenance stamp itself left out so the
# digest covers only upstream bytes.
corpus_tree_digest() {
  local tree="$1"
  (
    cd "$tree" || exit 1
    find . -type f ! -name PROVENANCE.md -print0 | LC_ALL=C sort -z |
      xargs -0 shasum -a 256 |
      shasum -a 256 | cut -d' ' -f1
  )
}

corpus_file_count() {
  local tree="$1"
  find "$tree" -type f ! -name PROVENANCE.md | wc -l | tr -d '[:space:]'
}

corpus_fetched() { date -u +%Y-%m-%d; }
