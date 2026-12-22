#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# Which workspace members a change reaches, and so which CI lanes it needs
# (#1410). The `detect` job of ci.yml reads it. No specification governs
# this: our own design.
#
# Usage:
#   scripts/checks/affected.sh --base <rev> [--head <rev> | --worktree]
#   scripts/checks/affected.sh --all
#   scripts/checks/affected.sh --self-test
#
#   --base <rev>   the revision the change is measured from
#   --head <rev>   the revision the change ends at (default HEAD)
#   --worktree     measure to the working tree, untracked files included
#                  (the local gate, scripts/checks/fast.sh)
#   --all          every member, every lane (a push to main, a dispatch)
#   --self-test    checks the classification of synthetic changes against
#                  the real workspace graph
#
# Output: key=value lines on stdout, the form $GITHUB_OUTPUT reads:
#   all          true when a changed path reaches everything
#   build        the members whose code the change reaches, space-separated
#   test         the members whose tests the change reaches: build, their
#                dev-dependants, and the members whose sources name a
#                changed file they read
#   build_args   cargo's package arguments for build (--workspace when all)
#   test_args    cargo's package arguments for test (--workspace when all)
#   doc_args     cargo's package arguments for the doctests: the members of
#                test with a library target (--workspace when all)
#   rust         true when any member's code is reached (rustfmt, clippy,
#                rustdoc)
#   tests        true when any member's tests are reached (the test lane)
#   server       ferrosmart's tests are reached, through code or a file they
#                read (the PostgreSQL 18 store lane)
#   console      ferrosmart-console is reached (the console's Node lane)
#   library      a member under crates/ is reached (the feature sets of the
#                library crates)
#   dependencies a Cargo manifest or the lockfile changed (cargo-deny, the
#                fuzz lockfile, the dependency review)
#   packages     an npm manifest or lockfile changed (the dependency review)
#   lanes        the end-to-end lanes of ci.yml the change reaches, as a JSON
#                array in the order of their steps
#   quickstart   true when the change reaches the quickstart
#   perf         true when the change reaches the performance gate (perf.yml)
#
# A path under a member's directory reaches that member's code. A path
# outside every member reaches everything, unless it is documentation (the
# book, the docs other than the vendored specifications and the pin matrix,
# the changelog and its fragments, the agent rules under .claude and .agents,
# and the Markdown files at the root): such
# a path reaches the tests of every member whose Rust source names it, or a
# directory above it, in a string literal, and the code of a member whose
# build script names it; a bare directory name counts, so a member can count
# as a reader when it is not, never the reverse. A member whose code is
# reached reaches the code of its normal and build dependants, transitively,
# and the tests of their dev-dependants; a member whose tests read a file
# reaches no other member. A script directly under scripts/checks that only
# the lint and guards jobs name, and no other file but documentation, reaches
# nothing; the guards job runs it.
# A changed row of the pin matrix, docs/VERSIONS.md, reaches the code of the
# member whose file it names, the file that holds the pin (versions.sh holds
# the two equal); a row that names no member's file, and any other changed
# line of the matrix, reaches everything.
# An end-to-end lane, the quickstart and the performance gate are reached when
# the change reaches the code of a member their steps, and the scripts those
# steps run, build (-p NAME), start (target/PROFILE/NAME) or read (a path
# under the member); a job that names no member fails the script.
# CI configuration, the manifests' root, the lockfile, the toolchain and any
# other script reach everything, so an unknown input is never unguarded.
#
# Needs git, jq, yq and cargo (cargo metadata --no-deps reads no registry).
# Exit 0 on success, 1 on a failed self-test or a graph it cannot read, 2 on a
# usage error.
set -euo pipefail
export LC_ALL=C

die() {
  echo "affected: $*" >&2
  exit 1
}

usage() {
  sed -n '/^# Usage:/,/^# Output:/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//' >&2
  exit 2
}


readonly CI=.github/workflows/ci.yml
readonly PERF=.github/workflows/perf.yml
# A path literal: an optional run of leading / and ../, then path segments.
readonly LITERAL='"(/|\.\./)*[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*/?"'

# graph: one line per member, "name<TAB>dir<TAB>deps<TAB>lib", deps the
# workspace members it depends on as name:kind, kind normal, build or dev,
# and lib true when the member has a library target.
graph() {
  local root
  root="$(pwd -P)/"
  cargo metadata --no-deps --format-version 1 --offline 2>/dev/null |
    jq -r --arg root "$root" '
      [.packages[].name] as $members
      | .packages[]
      | [ .name,
          (.manifest_path | sub("/Cargo.toml$"; "") | ltrimstr($root)),
          ([ .dependencies[]
             | select(.path != null and (.name as $n | $members | index($n)))
             | "\(.name):\(.kind // "normal")" ] | join(" ")),
          (any(.targets[]; any(.kind[]; . == "lib")) | tostring) ]
      | @tsv' || die "cargo metadata could not read the workspace graph"
}

# members: the member names in workspace order, space-separated.
members() {
  awk -F'\t' '{ printf "%s%s", sep, $1; sep = " " } END { print "" }' <<< "$GRAPH"
}

# owner: the member whose directory holds path $1, or nothing.
owner() {
  awk -F'\t' -v path="$1" 'index(path, $2 "/") == 1 { print $1; exit }' <<< "$GRAPH"
}

# documentation: whether path $1 is documentation (see the header).
documentation() {
  case "$1" in
  docs/specs/* | docs/VERSIONS.md) return 1 ;;
  website/* | docs/* | changelog.d/* | .claude/* | .agents/*) return 0 ;;
  */*) return 1 ;;
  *.md) return 0 ;;
  *) return 1 ;;
  esac
}

# normal: the literals on stdin, their quotes, leading / and ../ and trailing
# / taken off, the empty ones dropped.
normal() {
  awk '{
    gsub(/"/, "")
    while (sub(/^(\.\.\/|\/)/, "")) {}
    sub(/\/$/, "")
    if ($0 != "") print
  }'
}

# read_table: every path literal of the members' Rust sources, one a line as
# member:kind<TAB>literal, kind build in a build script, e2e in a container
# test module and test otherwise.
read_table() {
  { git grep -o -E -- "$LITERAL" -- '*.rs' || true; } |
    awk -F"\t" '
      NR == FNR { n++; name[n] = $1; dir[n] = $2; next }
      {
        cut = index($0, ":")
        file = substr($0, 1, cut - 1)
        literal = substr($0, cut + 1)
        for (i = 1; i <= n; i++) {
          if (index(file, dir[i] "/") == 1) {
            kind = "test"
            if (file == dir[i] "/build.rs") kind = "build"
            else if (file ~ /\/tests\/it\/e2e(\/|\.rs$)/) kind = "e2e"
            gsub(/"/, "", literal)
            while (sub(/^(\.\.\/|\/)/, "", literal)) {}
            sub(/\/$/, "", literal)
            if (literal != "") print name[i] ":" kind "\t" literal
            break
          }
        }
      }' <(printf "%s\n" "$GRAPH") - | sort -u
}

# pin_members: the members the changed lines of the pin matrix on stdin
# reach, or the word all.
# shellcheck disable=SC2016 # the backticks of a Markdown code span
pin_members() {
  local line token member found
  while IFS= read -r line; do
    line="${line#[-+]}"
    [[ -n "${line// /}" ]] || continue
    if [[ "$line" != "|"* ]]; then
      echo all
      return
    fi
    found=""
    while IFS= read -r token; do
      member="$(owner "$token")"
      [[ -n "$member" ]] && found="$member" && echo "$member"
    done < <(grep -o -E '`[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)+`' <<< "$line" | tr -d '`')
    if [[ -z "$found" ]]; then
      echo all
      return
    fi
  done
}

# guard_only: whether the script $1 is named only by the guards job of
# ci.yml, by documentation and by this script's self-test, so no other lane
# reads it.
guard_only() {
  local name file
  name="$(basename "$1")"
  if grep -Fq -- "$name" <<< "$(yq '.jobs | del(.guards)' "$CI")"; then
    return 1
  fi
  while IFS= read -r file; do
    [[ "$file" == "$1" || "$file" == "$CI" || "$file" == scripts/checks/affected.sh ]] && continue
    documentation "$file" && continue
    return 1
  done < <(git grep -l -F -- "$name" || true)
  return 0
}

# matching: the first fields of the table on stdin whose literal names path
# $1: the literal is the path, or a directory above it.
matching() {
  awk -F'\t' -v path="$1" '
    path == $NF || index(path, $NF "/") == 1 { print $1 }' | sort -u
}

# dependants: the members that depend on member $1 with a dependency of the
# kinds matching the regex $2.
dependants() {
  awk -F'\t' -v member="$1" -v kinds="$2" '
    {
      n = split($3, deps, " ")
      for (i = 1; i <= n; i++) {
        split(deps[i], dep, ":")
        if (dep[1] == member && dep[2] ~ kinds && $1 != member) { print $1; break }
      }
    }' <<< "$GRAPH"
}

# close: the members on stdin with their normal and build dependants,
# transitively.
close() {
  local set next member
  set="$(sed '/^$/d' | sort -u)"
  while :; do
    next="$( {
      printf '%s\n' "$set"
      while read -r member; do
        [[ -n "$member" ]] && dependants "$member" '^(normal|build)$'
      done <<< "$set"
    } | sed '/^$/d' | sort -u)"
    [[ "$next" == "$set" ]] && break
    set="$next"
  done
  printf '%s\n' "$set"
}

# with_dev: the members on stdin and their dev-dependants.
with_dev() {
  local member
  while read -r member; do
    [[ -n "$member" ]] || continue
    echo "$member"
    dependants "$member" '^dev$'
  done
}

# ordered: the members on stdin in workspace order, space-separated.
ordered() {
  local set member out=()
  set="$(sed '/^$/d' | sort -u)"
  for member in $(members); do
    grep -Fxq -- "$member" <<< "$set" && out+=("$member")
  done
  echo "${out[*]:-}"
}

# args: cargo's package arguments for the members $1, --workspace for all.
args() {
  local member out=()
  if [[ "$1" == "$(members)" ]]; then
    echo --workspace
    return
  fi
  for member in $1; do
    out+=(-p "$member")
  done
  echo "${out[*]:-}"
}

# libraries: the members of $1 with a library target, space-separated.
libraries() {
  awk -F'\t' -v set=" $1 " '$4 == "true" && index(set, " " $1 " ") { print $1 }' <<< "$GRAPH" |
    ordered
}

has() {
  [[ " $1 " == *" $2 "* ]]
}

# run_text: the run blocks of the steps on stdin (a YAML sequence of steps),
# with the run blocks of each local composite action they use.
run_text() {
  local steps action
  steps="$(cat)"
  yq '.[] | select(has("run")) | .run' <<< "$steps"
  while IFS= read -r action; do
    [[ -f "$action/action.yml" ]] || die "no local action at $action"
    yq '.runs.steps // [] | .[] | select(has("run")) | .run' "$action/action.yml"
  done < <(yq '.[] | select(.uses // "" | test("^\./")) | .uses' <<< "$steps" | sed 's|^\./||' | sort -u)
}

# scripts_of: the repository scripts the text on stdin runs, and the scripts
# they run, transitively: a literal scripts/... path, or a sibling named
# through $(dirname "$0") or $(dirname "${BASH_SOURCE[0]}").
# shellcheck disable=SC2016 # the $ of a script's own dirname call, matched literally
scripts_of() {
  local text seen="" next script found
  text="$(cat)"
  next="$(grep -o -E 'scripts/[A-Za-z0-9_./-]+\.sh' <<< "$text" | sort -u || true)"
  while [[ -n "$next" ]]; do
    found=""
    while IFS= read -r script; do
      [[ -n "$script" && -f "$script" ]] || continue
      grep -Fxq -- "$script" <<< "$seen" && continue
      seen="$(printf '%s\n%s' "$seen" "$script" | sed '/^$/d')"
      found="$(
        printf '%s\n' "$found"
        grep -o -E 'scripts/[A-Za-z0-9_./-]+\.sh' "$script" || true
        grep -o -E 'dirname "\$(0|\{BASH_SOURCE\[0\]\})"\)/[A-Za-z0-9_.-]+\.sh' "$script" |
          sed -E "s|.*\)/|$(dirname "$script")/|" || true
      )"
    done <<< "$next"
    next="$(sed '/^$/d' <<< "$found" | sort -u)"
  done
  printf '%s\n' "$seen"
}

# runs_members: the members whose code the text on stdin, and every script it
# runs, exercises: a member it builds (-p NAME), a binary of it it starts
# (target/PROFILE/NAME), or a file under its directory it reads.
runs_members() {
  local text all_text name dir _
  text="$(cat)"
  all_text="$(
    printf '%s\n' "$text"
    while IFS= read -r script; do
      [[ -n "$script" ]] && cat "$script"
    done < <(scripts_of <<< "$text")
  )"
  while IFS=$'\t' read -r name dir _; do
    if grep -q -E -- "(^|[^A-Za-z0-9_-])-p ${name}([^A-Za-z0-9_-]|$)|target/[A-Za-z0-9_-]+/${name}([^A-Za-z0-9_-]|$)|(^|[^A-Za-z0-9_-])${dir}/" <<< "$all_text"; then
      echo "$name"
    fi
  done <<< "$GRAPH"
}

# lane_names: the end-to-end lanes of ci.yml, in the order their steps run.
lane_names() {
  yq '.jobs.lanes.steps[].if // ""' "$CI" | grep -o -E "matrix\.lane == '[a-z0-9-]+'" |
    sed -E "s/.*'(.*)'/\1/" | awk '!seen[$0]++'
}

# job_members: the members each job that runs the product exercises, one line
# per job as "job<TAB>members": each end-to-end lane as lane:NAME, the
# quickstart and the performance gate. A job that names no member is a graph
# this script cannot read, so it fails rather than skip the job.
job_members() {
  local lane members
  {
    while IFS= read -r lane; do
      members="$(yq ".jobs.lanes.steps | map(select(.if // \"\" | test(\"matrix.lane == '${lane}'\")))" "$CI" |
        run_text | runs_members | ordered)"
      printf 'lane:%s\t%s\n' "$lane" "$members"
    done < <(lane_names)
    printf 'quickstart\t%s\n' "$(yq '.jobs.quickstart.steps' "$CI" | run_text | runs_members | ordered)"
    printf 'perf\t%s\n' "$(yq '[.jobs[].steps // [] | .[]]' "$PERF" | run_text | runs_members | ordered)"
  } | awk -F'\t' '$2 == "" { print "affected: " $1 " exercises no member" > "/dev/stderr"; bad = 1 } { print } END { exit bad }' ||
    die "a job that runs the product names no member it exercises"
}

# jobs_reached: the lanes, quickstart and perf outputs for the members whose
# code a change reaches, space-separated in $1.
jobs_reached() {
  local job members member lanes=() quickstart=false perf=false hit
  while IFS=$'\t' read -r job members; do
    hit=false
    for member in $members; do
      has "$1" "$member" && hit=true
    done
    [[ "$hit" == true ]] || continue
    case "$job" in
    lane:*) lanes+=("${job#lane:}") ;;
    quickstart) quickstart=true ;;
    perf) perf=true ;;
    esac
  done <<< "$JOBS"
  echo "lanes=$(printf '%s\n' ${lanes[@]+"${lanes[@]}"} | jq -R . | jq -cs 'map(select(. != ""))')"
  echo "quickstart=$quickstart"
  echo "perf=$perf"
}

emit_all() {
  local everyone
  everyone="$(members)"
  cat << EOF
all=true
build=$everyone
test=$everyone
build_args=--workspace
test_args=--workspace
doc_args=--workspace
rust=true
tests=true
server=true
console=true
library=true
dependencies=true
packages=true
EOF
  echo "lanes=$(lane_names | jq -R . | jq -cs .)"
  echo "quickstart=true"
  echo "perf=true"
}

# classify: the outputs for the changed paths on stdin.
classify() {
  local path member kind changed=() code=() data=() dependencies=false
  local packages=false container=false pins
  local reads="" tabled=false
  while IFS= read -r path; do
    [[ -n "$path" ]] && changed+=("$path")
  done
  for path in ${changed[@]+"${changed[@]}"}; do
    case "$path" in
    */Cargo.toml | Cargo.lock) dependencies=true ;;
    */package.json | */package-lock.json) packages=true ;;
    esac
    member="$(owner "$path")"
    if [[ -n "$member" ]]; then
      code+=("$member")
      continue
    fi
    if [[ "$path" == docs/VERSIONS.md ]]; then
      pins="$(pin_members <<< "$PIN_LINES")"
      if [[ -z "$pins" ]] || grep -Fxq all <<< "$pins"; then
        emit_all
        return
      fi
      while IFS= read -r member; do
        code+=("$member")
      done <<< "$pins"
      continue
    fi
    # The selection itself: a change to it runs everything it selects.
    if [[ "$path" == scripts/checks/affected.sh ]]; then
      emit_all
      return
    fi
    if [[ "$path" == scripts/checks/*.sh && "$path" != scripts/checks/*/* ]] && guard_only "$path"; then
      continue
    fi
    if ! documentation "$path"; then
      emit_all
      return
    fi
    if [[ "$tabled" == false ]]; then
      reads="$(read_table)"

      tabled=true
    fi
    while IFS=: read -r member kind; do
      [[ -n "$member" ]] || continue
      case "$kind" in
      build) code+=("$member") ;;
      e2e)
        data+=("$member")
        container=true
        ;;
      *) data+=("$member") ;;
      esac
    done < <(matching "$path" <<< "$reads")

  done
  local build tested test_set
  build="$(printf '%s\n' ${code[@]+"${code[@]}"} | close | ordered)"
  tested="$(printf '%s\n' ${code[@]+"${code[@]}"} | close | with_dev | ordered)"
  test_set="$( {
    tr ' ' '\n' <<< "$tested"
    printf '%s\n' ${data[@]+"${data[@]}"}
  } | ordered)"
  local rust=false tests=false server=false console=false library=false
  [[ -n "$build" ]] && rust=true
  [[ -n "$test_set" ]] && tests=true
  has "$test_set" ferrosmart-console && console=true
  if has "$test_set" ferrosmart || [[ "$container" == true ]]; then
    server=true
  fi
  local name dir _
  while IFS=$'\t' read -r name dir _; do
    [[ "$dir" == crates/* ]] && has "$build" "$name" && library=true
  done <<< "$GRAPH"
  cat << EOF
all=false
build=$build
test=$test_set
build_args=$(args "$build")
test_args=$(args "$test_set")
doc_args=$(if [[ "$test_set" == "$(members)" ]]; then echo --workspace; else args "$(libraries "$test_set")"; fi)
rust=$rust
tests=$tests
server=$server
console=$console
library=$library
dependencies=$dependencies
packages=$packages
EOF
  jobs_reached "$build"
}

# shellcheck disable=SC2016 # the backticks of the pin rows' Markdown code spans
self_test() {
  local failed=0
  # expect NAME KEY=VALUE... -- PATH...: the classification of the paths
  # holds every KEY=VALUE.
  expect() {
    local name="$1" want=() got pair
    shift
    while [[ "$1" != -- ]]; do
      want+=("$1")
      shift
    done
    shift
    got="$(printf '%s\n' "$@" | classify)"
    for pair in ${want[@]+"${want[@]}"}; do
      if ! grep -Fxq -- "$pair" <<< "$got"; then
        echo "affected: self-test failed: $name: wanted $pair, got:" >&2
        printf '  %s\n' "${got//$'\n'/$'\n'  }" >&2
        failed=1
      fi
    done
  }
  expect "a console-only change" \
    all=false build=ferrosmart-console test=ferrosmart-console "test_args=-p ferrosmart-console" \
    rust=true server=false console=true library=false dependencies=false \
    'lanes=["upstream","oidf","verifier","inferno"]' quickstart=true perf=false \
    -- app/ferrosmart-console/resources/js/pages/Help.tsx
  expect "a console page and its locked npm dependencies" \
    server=false console=true dependencies=false packages=true \
    -- app/ferrosmart-console/resources/js/pages/Help.tsx app/ferrosmart-console/package-lock.json
  expect "a changelog fragment" \
    all=false rust=false console=false library=false \
    lanes=[] quickstart=false perf=false \
    -- changelog.d/ferrosmart/1410-ci-selection.changed.md
  expect "a Markdown file at the root no test reads" \
    all=false build= test= rust=false tests=false \
    lanes=[] quickstart=false perf=false \
    -- CODE_OF_CONDUCT.md
  expect "a server source" \
    all=false build=ferrosmart server=true console=false library=false \
    'lanes=["upstream","oidf","verifier","inferno"]' quickstart=true perf=true \
    -- app/ferrosmart/src/assurance.rs
  expect "the library every app builds on" \
    "build=ferrohealth-authz ferrohealth-smart ferrohealth-session ferrosmart ferrosmart-console" \
    server=true console=true library=true \
    -- crates/ferrohealth-smart/src/audit.rs
  expect "a tool with no library target" \
    all=false test=zitadel-fhir-user "test_args=-p zitadel-fhir-user" doc_args= \
    'lanes=["upstream"]' quickstart=false perf=false \
    -- tools/zitadel-fhir-user/src/main.rs
  expect "a console page and a server source" \
    server=true console=true \
    -- app/ferrosmart-console/resources/js/pages/Help.tsx app/ferrosmart/src/assurance.rs
  PIN_LINES="$(printf '%s\n' \
    '-| FerroUI (`@ferrohealth/ui`) | `0.25.0` | `app/ferrosmart-console/package.json` |' \
    '+| FerroUI (`@ferrohealth/ui`) | `0.26.0` | `app/ferrosmart-console/package.json` |')"
  expect "the console's pin in the pin matrix" \
    all=false build=ferrosmart-console console=true server=false \
    -- docs/VERSIONS.md
  PIN_LINES='+| Rust toolchain | 1.100.1 | `rust-toolchain.toml` |'
  expect "the toolchain's pin in the pin matrix" all=true -- docs/VERSIONS.md
  PIN_LINES='+The pins below are read by the release lane.'
  expect "the prose of the pin matrix" all=true -- docs/VERSIONS.md
  PIN_LINES=""
  expect "a change of the pin matrix with no changed line" all=true -- docs/VERSIONS.md
  expect "the CI workflow" all=true build_args=--workspace \
    'lanes=["upstream","oidf","verifier","inferno"]' quickstart=true perf=true \
    -- .github/workflows/ci.yml
  expect "the performance workflow" all=true perf=true -- .github/workflows/perf.yml
  expect "a script a lane runs" all=true 'lanes=["upstream","oidf","verifier","inferno"]' \
    -- scripts/idp/console.sh
  expect "the lockfile" all=true quickstart=true perf=true -- Cargo.lock
  expect "the toolchain" all=true -- rust-toolchain.toml
  expect "the compose file" all=true -- compose.yaml
  expect "a vendored specification" all=true -- docs/specs/cds-hooks/PROVENANCE.md
  expect "a script a Rust lane runs" all=true -- scripts/checks/advisory-exceptions.sh
  expect "the selection itself" all=true -- scripts/checks/affected.sh
  expect "an agent rule" all=false rust=false tests=false -- .claude/rules/ci-cd.md
  expect "a guard only the guards job runs" \
    all=false build= test= rust=false tests=false server=false console=false \
    lanes=[] quickstart=false perf=false \
    -- scripts/checks/conflict-markers.sh
  expect "no change" all=false rust=false tests=false --
  if ((failed)); then
    exit 1
  fi
  echo "affected: self-test passed."
}

cd "$(git rev-parse --show-toplevel)"
base="" head=HEAD mode="" worktree=false
while (($# > 0)); do
  case "$1" in
  --base)
    base="${2:?}"
    mode="diff"
    shift 2
    ;;
  --head)
    head="${2:?}"
    shift 2
    ;;
  --worktree)
    worktree=true
    shift
    ;;
  --all)
    mode=all
    shift
    ;;
  --self-test)
    mode=self-test
    shift
    ;;
  *) usage ;;
  esac
done
# pin_lines: the changed lines of the pin matrix from $1 to $2, or to the
# working tree when $2 is empty.
pin_lines() {
  { git diff -U0 "$1" ${2:+"$2"} -- docs/VERSIONS.md || true; } |
    grep -E '^[-+]' | grep -v -E '^(\+\+\+|---) ' || true
}
PIN_LINES=""
GRAPH="$(graph)"
[[ -n "$GRAPH" ]] || die "the workspace has no member"
readonly GRAPH
JOBS="$(job_members)"
readonly JOBS
case "$mode" in
all) emit_all ;;
diff)
  if [[ "$worktree" == true ]]; then
    PIN_LINES="$(pin_lines "$base" "")"
    {
      git diff --name-only "$base" --
      git ls-files --others --exclude-standard
    } | sort -u | classify
  else
    PIN_LINES="$(pin_lines "$base" "$head")"
    git diff --name-only "$base" "$head" | classify
  fi
  ;;
self-test) self_test ;;
*) usage ;;
esac
