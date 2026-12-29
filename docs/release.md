<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# Cutting a release

No specification governs the release procedure: our own design. Three crates
release from this workspace, each on its own version line:

| Crate | Tag | Version | Changelog |
|---|---|---|---|
| `ferrohealth-smart` | `ferrohealth-smart-vX.Y.Z` | `[workspace.package]` of `Cargo.toml` | `crates/ferrohealth-smart/CHANGELOG.md` |
| `ferrohealth-authz` | `ferrohealth-authz-vX.Y.Z` | `[package]` of `crates/ferrohealth-authz/Cargo.toml` | `crates/ferrohealth-authz/CHANGELOG.md` |
| `ferrohealth-session` | `ferrohealth-session-vX.Y.Z` | `[package]` of `crates/ferrohealth-session/Cargo.toml` | `crates/ferrohealth-session/CHANGELOG.md` |

A release is the signed tag on the merge commit of the release pull request
on `main`; `.github/workflows/release.yml` does the rest for the crate the
tag names (`.claude/rules/ci-cd.md`, `.claude/rules/crates-publishing.md`).
FerroSMART, the authorization server under `app/ferrosmart`, releases beside
the crates on its own version line and tag, with its console under
`app/ferrosmart-console` on the same version, as signed tarballs and OCI
images of both (§ The FerroSMART release):

| Server | Tag | Version | Changelog |
|---|---|---|---|
| FerroSMART | `ferrosmart-vX.Y.Z` | `[package]` of `app/ferrosmart/Cargo.toml` and `app/ferrosmart-console/Cargo.toml` | `app/ferrosmart/CHANGELOG.md` |
Below, `<tag>` is that tag and the steps name the crate's own version and
changelog. `ferrohealth-smart` 0.1.0 to 0.6.0 were tagged `vX.Y.Z`; those
tags stay, the plan counts them as its earlier releases, and from 0.7.0 on
each crate is tagged with its name (owner decision of 2026-10-25).

## The release pull request

On the branch `release/<tag>`:

1. **The milestone is empty.** Every issue and pull request of the milestone
   titled as the tag is closed or moved; the release refuses the tag
   otherwise (`scripts/release/milestone.sh check <tag>`).
2. **Bump the version.** Set the crate's version and run `cargo update -w`,
   unless a breaking pull request already moved it (§ When the version
   moves). A `ferrohealth-smart` release that `ferrohealth-authz` or
   `ferrohealth-session` must follow also moves the `ferrohealth-smart`
   requirement in `[workspace.dependencies]`.
   Move the crate's install line in `crates/<crate>/README.md`, its
   crates.io page, and any `cargo add <crate>@=` line of the repository
   `README.md` to the new version. The install lines move here and in no
   earlier pull request, since they name a version a product can install.
3. **Cut the changelog.** Run
   `scripts/release/changelog.sh --assemble <crate> X.Y.Z YYYY-MM-DD`
   (`<crate>` is `ferrosmart` for the server). It writes
   `## [X.Y.Z] - YYYY-MM-DD` under a fresh, empty `## [Unreleased]` from the
   fragments under `changelog.d/<crate>/` and the entries of a pending
   `## [X.Y.Z] - Unreleased` section, in the Keep a Changelog order, moves
   the `[Unreleased]` link to compare from the new tag, adds the `[X.Y.Z]`
   link from the previous tag, and `git rm`s the fragments
   (`changelog.d/README.md`). The date is the day of the cut: the release
   notes count the support period from it, and the plan refuses a heading
   without one. Write the release summary under the heading where one
   helps, read the section as the release notes, and reread the reason of
   a Security section (§ Security entries).
4. **The gates pass.** The crate-version guard checks that the version, the
   lock and the changelog section agree.

## Changelog fragments

A pull request never edits `[Unreleased]` or a pending section: it adds a
fragment, `changelog.d/<crate>/<issue>-<kebab-slug>.<section>.md`, so two
open pull requests never conflict on a changelog (`changelog.d/README.md`).
No specification governs the fragments: our own design, the one the
FerroHEALTH products share. CI checks every fragment, runs the structure and
Security checks over each changelog with its fragments folded in, asks a
change to a user-visible surface for a fragment (`no-changelog` waives it),
and refuses a change that writes under `[Unreleased]` or a pending section.
The one changelog edit a pull request makes is the release cut (step 3) or
the heading of a pending section (§ When the version moves).

### The release window

From the merge of a release pull request until its tag is pushed,
`scripts/checks/release-window.sh` refuses a tree that holds a fragment of
that crate: the tag goes on the release pull request's merge commit, and a
fragment there would describe a change the notes leave out, which the plan
refuses. A pull request with a fragment of that crate waits for the tag;
fragments of the other crates pass. A release pull request whose merge group
carries a fragment of its crate that landed after the cut merges `main` in,
moves that entry into the dated section and deletes the fragment. Push the
tag soon after the merge, so the window stays short.

## When the version moves

A version moves in the pull request that first needs it. The first change
after a release that breaks a public API moves the minor version (`0.x.y`
to `0.(x+1).0`) in its own pull request, because
`scripts/checks/semver.sh` refuses the break otherwise, and opens the
pending section `## [X.Y.Z] - Unreleased` under an empty `## [Unreleased]`,
with no entry: its own entry and every later one are fragments, and the
release pull request assembles and dates it (step 3). Every other release moves its version in the
release pull request. `scripts/checks/crate-version-guard.sh` requires a
section for the manifest version and reads a pending one and a dated one
alike, and refuses a section a pull request dates or adds with a date
unless its tag exists or the pull request is on that tag's
`release/<tag>` branch. `scripts/checks/changelog-security.sh` reads a
pending section with `[Unreleased]` on every pull request, and the release
plan refuses a section whose heading carries no date.

## Security entries

Two rules of Regulation (EU) 2024/2847 hold every Security section, and
`scripts/checks/changelog-security.sh` checks both: CI runs it on every pull
request over `[Unreleased]` and a pending section with the fragments folded
in (`scripts/release/changelog.sh --check-preview`), and the release `plan`
job over the section it cuts (`scripts/release/plan.sh`). A section
released before the rules is never checked again.

- **Every entry names its advisory** (Annex I Part II(4), (8)). A Security
  entry carries the `GHSA-` id of the FerroSMART security advisory drafted
  for the fix and published with the release (`SECURITY.md`, Security
  advisories), or, for a dependency finding an OpenVEX statement shows does
  not affect FerroSMART, the path of that statement under `security/vex/`,
  which must exist. A RUSTSEC id alone is not enough: name it beside the
  advisory.
- **A security fix ships alone, or says why not** (Annex I Part II(2)). A
  release whose Security section sits beside any other section opens that
  section with one paragraph, `Shipped with functional changes because:`
  and the reason on the same line, naming why a security-only patch of the
  newest release was not the way to ship it. Whoever adds the first
  Security entry beside other pending changes writes it, and whoever cuts
  the release rereads it.

`scripts/checks/changelog-structure.sh` holds every section to the six Keep a
Changelog types, each at most once.

## Preflight

The `plan` job verifies every release fact at the tagged commit before
anything is built or published. Its checks are one list,
`scripts/release/plan.sh`, and `scripts/release/preflight.sh` runs the same
list on your machine:

```sh
scripts/release/preflight.sh <tag>
scripts/release/preflight.sh <tag> --notes /tmp/notes.md   # keep the notes
```

Run it on `release/<tag>` once the cut is committed, and again on `main`
after the merge, at the commit you are about to tag.

The two runs differ in one check. The milestone check counts every open
issue and every open pull request of the milestone titled as the tag
(`scripts/release/milestone.sh check`), and the release pull request is one
of them once it is opened in that milestone. So run the branch preflight
before you open the release pull request, or open the pull request without
the milestone: on the branch, an open release pull request in the milestone
is refused like any other open item. At the tag the release pull request is
merged, so it is closed and no longer counts. Every other check reads the
tree, and the semver check crates.io too, so each holds alike on the branch
and at the merge commit.

At the tag, the `plan` job of `release.yml` runs the same list as the
preflight, at the tagged commit, before any build or publish: the milestone
titled as the tag holds no open item, the crate's manifest version is the
tag's, `cargo-semver-checks` finds no break the version does not allow
against the newest version on crates.io, the changelog holds Keep a
Changelog types once each, its links compare from the tag, a Security
section names its advisories and its reason, the install lines pin the
version, and the notes are composed from the section with the support
period appended (`scripts/release/plan.sh list`). It exits 0 when the
`plan` job would pass, names every check that refuses, and prints the path
of the release notes it composed, so you read them before they are
published. You need `gh` logged in, because the milestone check reads the
tracker, and the pinned `cargo-semver-checks` installed
(`cargo binstall cargo-semver-checks@<pin>`).

| Check | Script |
|---|---|
| The milestone titled as the tag holds no open item | `scripts/release/milestone.sh check` |
| The crate's version names the tag's version | `plan.sh` |
| The crate's public API breaks nothing its version does not allow, against its newest version on crates.io (`cargo-semver-checks` at the version `docs/VERSIONS.md` pins) | `scripts/checks/semver.sh` |
| Every section of the changelog holds Keep a Changelog types, each once | `scripts/checks/changelog-structure.sh` |
| No fragment of the crate is left under `changelog.d/<crate>/` | `plan.sh` |
| `[Unreleased]` compares from the tag, and the cut version has its link | `plan.sh` |
| The section being cut opens its `### Security` with the reason when it sits beside other changes, and every Security entry names a GHSA id or an existing `security/vex/` path | `scripts/checks/changelog-security.sh --section X.Y.Z` |
| The crate README and the repository README each have an install line of the crate, and every one pins the version being released | `plan.sh` |
| The changelog section becomes the notes, with the support period appended: the month five years after the heading's date (Regulation (EU) 2024/2847 Art 13(19)) | `plan.sh notes` |

`scripts/release/plan.sh prev-tag <tag>` prints the previous release by
version order from the tags of origin, so a tag pushed whose release never
published still counts. To add a release fact, add a function and a line to
`list()` in `scripts/release/plan.sh`; the `plan` job and the preflight
both pick it up.

## The tag

After the release pull request merges and the preflight passes on `main`,
tag its merge commit signed and push the tag:

```sh
git tag -s <tag> -m <tag> <merge-commit>
git push origin <tag>
```

`release.yml` runs the preflight's list at the tag, takes the notes from
the `[X.Y.Z]` section with the support period appended, attests and attaches
each crate, publishes the release, and its `crates` leg waits on the
`crates-io` environment's reviewer. Its last job closes the milestone. A
pushed tag is never moved or deleted; a bad cut ships forward as a new
patch version.

## The FerroSMART release

A `ferrosmart-vX.Y.Z` tag starts `.github/workflows/release-ferrosmart.yml`
in place of `release.yml`. The tag names the server, like each crate's tag
names its crate, so the four version lines never share a tag and
`plan.sh prev-tag` orders each line apart. The release pull request and the
tag follow the steps above with the server's manifest and changelog, and these
differences:

- **No semver check and no install line.** The server has no Rust API and is
  never on crates.io (`publish = false`). In their place the plan checks that
  `compose.yaml` pulls `ghcr.io/ferrohealth/ferrosmart` at the version being
  released (`check_compose_pin`), so the release pull request moves the
  quickstart's default tag with the version.
- **The images are scanned before the tag.** The vulnerability record of step 5
  below runs after the tag is pushed, and a tag never moves, so a finding there
  costs the version. While the version of `app/ferrosmart/Cargo.toml` has no tag,
  CI therefore builds both images for both platforms from the commit under test
  and holds them to the same scan (`release images` in `ci.yml`,
  `.github/workflows/release-images.yml`, `scripts/release/scan.sh`): on the
  release pull request, in its merge group and on its merge commit. Tag a merge
  commit whose `release images` job is green. The database learns new findings
  every day, so when the tag waits longer than a day, run that workflow again
  first (`gh workflow run release-images.yml`).
- **The book shows the console as it ships.** The release pull request
  takes the book's screens from the newest CI run of `main`
  (`scripts/site/screens.sh`), and you look at each changed image and its
  alt text. `scripts/checks/book-screens.sh` holds the book to every screen
  the console's Playwright run captures, light and dark.
- **The artefacts are tarballs and an image of each package**, the server
  `ferrosmart` and its console `ferrosmart-console`. The lane runs:

  1. `plan`: the list of § Preflight at the tagged commit, then `perf`
     (`perf.yml`): the performance gate, the release build judged against
     the previous FerroSMART release on one runner, which stops the release
     before the draft on a regression (#1012).
  2. `github-release`: the draft, with the quickstart's files attached,
     those of `scripts/release/quickstart-files.txt`, which the quickstart
     lane (`scripts/idp/compose-launch.sh`) starts from in an empty folder.
  3. `build-binaries` (`release-ferrosmart-build.yml`, once per package
     and target): `cargo auditable build` for `x86_64` and `aarch64`, each
     for GNU and musl libc, on a native runner and with no cache. The
     console's tarball also carries the pages: `npm ci` and `npm run build:ssr`
     write `public/build/` and the SSR bundle `bootstrap/ssr/`, and the tarball holds `public/`, `resources/views/`
     and `bootstrap/` beside the binary. Per package and target
     the tarball, its `sha256sum`, a CycloneDX source SBOM and a syft SPDX
     build SBOM (over the binary, and for the console its
     `package-lock.json`), the SLSA provenance and both SBOMs attested through Sigstore, and
     the bundles and the in-toto envelope attached to the draft.
  4. `build-image` and `build-console-image`
     (`release-ferrosmart-image.yml`, once per package): the package's two
     musl tarballs verified against the build lane's signer, staged for
     `docker/<package>/Dockerfile` (one static binary on
     `gcr.io/distroless/static-debian13:nonroot`, and for the console on
     `cgr.dev/chainguard/node:latest` without npm, node-gyp and busybox, with
     its pages and SSR bundle under `/app`, each pinned by index digest), pushed to
     `ghcr.io/ferrohealth/<package>` for `linux/amd64` and `linux/arm64` by digest with no tag, with the provenance of the index
     and of each platform and an SBOM per platform pushed as OCI referrers.
  5. `vulnerability-record`: Trivy scans both images on both platforms and
     the eight tarballs at every severity, unfixed findings included, and
     `scripts/checks/vex-coverage.sh` refuses the release while a finding
     has no OpenVEX judgement under `security/vex/` (Regulation (EU)
     2024/2847 Annex I Part I(2)(a)). `scripts/release/trivy-db.sh`
     downloads the vulnerability database first and refuses one made more
     than 24 hours ago; the record carries its date. The record and the raw
     reports are attached to the draft.
  6. `scan-and-tag` and `scan-and-tag-console` (`release-ferrosmart-scan.yml`,
     once per image): the gate of
     `trivy.yaml`, fixable HIGH and CRITICAL findings on both platforms, and
     only then the tags `<version>` and, for a release that is no
     pre-release, `<major>.<minor>` and `latest`, applied to the scanned
     digest.
  7. `finalize-release`: every promised asset is on the draft, then it is
     published. It becomes the repository's latest release when it is no
     pre-release and no higher FerroSMART version is tagged
     (`scripts/release/plan.sh latest`), so `releases/latest/download/` serves
     the newest `compose.yaml`. A crate's release never becomes the latest.
  8. `milestone`: the milestone titled as the tag closes once every leg
     succeeded.

  A consumer verifies a tarball and the image against the lane that built
  it:

  ```sh
  gh attestation verify ferrosmart-X.Y.Z-x86_64-unknown-linux-musl.tar.gz \
    --repo FerroHEALTH/FerroSMART \
    --signer-workflow FerroHEALTH/FerroSMART/.github/workflows/release-ferrosmart-build.yml
  gh attestation verify oci://ghcr.io/ferrohealth/ferrosmart:X.Y.Z \
    --repo FerroHEALTH/FerroSMART \
    --signer-workflow FerroHEALTH/FerroSMART/.github/workflows/release-ferrosmart-image.yml
  gh attestation verify oci://ghcr.io/ferrohealth/ferrosmart-console:X.Y.Z \
    --repo FerroHEALTH/FerroSMART \
    --signer-workflow FerroHEALTH/FerroSMART/.github/workflows/release-ferrosmart-image.yml
  ```

After the release, `.github/workflows/image-scan.yml` scans both published
images at `latest` every Monday with Trivy, the `trivy.yaml` gate and every
OpenVEX document under `security/vex/` applied, and files or comments on one
tracking issue when it finds a fixable HIGH or CRITICAL finding, whose
remedy is a rebuild in a new patch release (Regulation (EU) 2024/2847
Annex I Part II).

The milestone checks hold for the server's tag as for a crate's: the
release refuses `ferrosmart-vX.Y.Z` while the milestone titled
`ferrosmart-vX.Y.Z` is missing or holds an open item, and closes it last.

## The manual publish

`.github/workflows/publish-crates.yml` is a dry run unless it is dispatched
with `publish = true`. Publishing through it is the recovery path for a
release that already exists, when the `crates` leg of `release.yml` failed:
dispatch it at the release's tag, never at a branch. Its `guard`
job (`scripts/release/publish-crates.sh guard`) refuses, before the
`crates-io` approval is asked for, unless the run is at a tag, that tag is
the release tag of the crate it names followed by that crate's manifest version, and a published GitHub release exists
for it, and it names what is missing. A version reaches crates.io only
through a tag and its release, so the manual lane can never publish a
version the changelog and the tag do not carry.

## A security fix

A reported vulnerability gets a private draft GitHub security advisory the
day it is confirmed (`SECURITY.md`, Security advisories). The fix ships in a
patch release of the newest version, alone where that is technically
feasible. Its Security entry names the draft's `GHSA-` id. When the release
carries other changes too, the Security section opens with its reason
(§ Security entries). Publish the advisory, with the release version as its
patched version, in the same hour as the release.

`deny.toml` accepts no advisory today, and `scripts/checks/advisory-exceptions.sh`,
in the `cargo-deny` CI job, fails an exception that has outlived its
finding. The VEX document arrives with the first accepted advisory: that
change adds `security/vex/rust-advisories.toml`, the generated
`security/vex/rust-advisories.openvex.json`, `scripts/security/vex-generate.sh`,
`scripts/checks/vex-advisories.sh` and `scripts/checks/vex-reachability.sh`,
copied from FerroUI or FerroPIX, and a `vex` CI job. An empty document would
fail `vex-advisories.sh`, which requires a statement.
