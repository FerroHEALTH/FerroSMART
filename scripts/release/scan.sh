#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# One Trivy scan for the vulnerability record: every severity, findings with
# no fix included, as a JSON report scripts/checks/vex-coverage.sh reads.
#
# release-ferrosmart.yml scans what it is about to publish with it, and
# release-images.yml the images of a release commit before its tag is set, so
# the two cannot scan differently. No specification governs this: our own
# design, for Regulation (EU) 2024/2847 Annex I Part I(2)(a).
#
# Trivy reads ./trivy.yaml and its ignore file by default, which would put the
# image gate's floor and its exceptions into the record, so both are named
# here as empty files.
#
# Usage:
#   scripts/release/scan.sh <report.json> image|rootfs <trivy arguments>...
#
# Exit 0 = the report is written, whatever it finds. Any other exit is Trivy's
# own, or 2 for a usage error.
set -euo pipefail

if [[ "$#" -lt 3 || ("$2" != image && "$2" != rootfs) ]]; then
  sed -n '/^# Usage:/,/^#$/p' "$0" >&2
  exit 2
fi
report="$1"
kind="$2"
shift 2

empty="$(mktemp -d)"
trap 'rm -rf "$empty"' EXIT
: > "$empty/config.yaml"
: > "$empty/ignore"
trivy "$kind" --config "$empty/config.yaml" --ignorefile "$empty/ignore" \
  --scanners vuln --severity "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL" \
  --ignore-unfixed=false --format json --quiet --output "$report" "$@"
