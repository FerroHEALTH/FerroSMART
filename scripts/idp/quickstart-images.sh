#!/usr/bin/env bash
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# The quickstart's two images of this tree, for the lanes that run
# compose.yaml. A lane sources this file, then:
#
#   quickstart_images TAG  builds ghcr.io/ferrohealth/ferrosmart:TAG and
#                          ghcr.io/ferrohealth/ferrosmart-console:TAG
#
# It stages the files as the release lane does: each binary under
# dist/<os>_<arch>/, and beside the console's its pages, root view and SSR
# bundle, the paths docker/ferrosmart/Dockerfile and
# docker/ferrosmart-console/Dockerfile copy. It expects FERROSMART_BINARY and
# FERROSMART_CONSOLE_BINARY, static Linux builds for the host's architecture,
# the console's pages built (npm run build:ssr in app/ferrosmart-console),
# docker, and no dist/ in the checkout, which it makes and removes.
# No specification governs the staging: our own design.

quickstart_images() (
  set -euo pipefail
  tag="$1"
  tree="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
  console="$tree/app/ferrosmart-console"
  refuse() {
    echo "quickstart-images: $*" >&2
    exit 1
  }
  : "${FERROSMART_BINARY:?the static ferrosmart binary}" "${FERROSMART_CONSOLE_BINARY:?the static ferrosmart-console binary}"
  [[ ! -e "$tree/dist" ]] || refuse "a dist/ directory exists in the checkout; this makes its own"
  [[ -f "$console/public/build/manifest.json" && -f "$console/bootstrap/ssr/app.js" ]] ||
    refuse "the console's pages are not built (npm run build:ssr in app/ferrosmart-console)"
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) refuse "no image architecture for $(uname -m)" ;;
  esac
  trap 'rm -rf "$tree/dist"' EXIT
  staged="$tree/dist/linux_$arch"
  mkdir -p "$staged/resources" "$staged/bootstrap"
  install -m 0755 "$FERROSMART_BINARY" "$staged/ferrosmart"
  install -m 0755 "$FERROSMART_CONSOLE_BINARY" "$staged/ferrosmart-console"
  cp -R "$console/public" "$staged/public"
  cp -R "$console/resources/views" "$staged/resources/views"
  cp -R "$console/bootstrap/ssr" "$staged/bootstrap/ssr"
  for package in ferrosmart ferrosmart-console; do
    docker build --quiet -f "$tree/docker/$package/Dockerfile" \
      -t "ghcr.io/ferrohealth/$package:$tag" "$tree" > /dev/null
  done
  "$tree/scripts/ci/console-image.sh" "ghcr.io/ferrohealth/ferrosmart-console:$tag"
)
