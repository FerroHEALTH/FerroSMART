# syntax=docker/dockerfile:1
# SPDX-FileCopyrightText: Cadasto B.V.
# SPDX-License-Identifier: BUSL-1.1
# The FerroSMART console image: one static binary on Chainguard's Node.js
# without npm, node-gyp and busybox, per platform, with the pages' bundle (public/), the root view
# (resources/views/) and the server-rendering bundle (bootstrap/ssr/) it
# serves beside it under /app. Nothing is compiled here, and nothing of the
# target platform runs, so one runner builds both. The image runs as
# two containers that share one network namespace: the console, its
# entrypoint, and the Inertia SSR server, `node /app/bootstrap/ssr/app.js`
# on 127.0.0.1:13714, which renders every page to HTML before it is sent,
# so a browser that runs no script still gets each form (laravel-rust 0.4
# inertia.md, Server-side rendering). The release lane builds and attests
# the musl tarballs and stages each under dist/<os>_<arch>/ before this file
# is built for linux/amd64 and linux/arm64 (docs/release.md). .dockerignore
# holds the build context to dist/.
#
# Build from a staged dist/ tree, at the repository root:
#   docker buildx build -f docker/ferrosmart-console/Dockerfile --platform linux/arm64 .

# Chainguard's Node.js on Wolfi: the Node runtime of
# app/ferrosmart-console/.node-version's major at /usr/bin/node, glibc,
# ca-certificates, an /etc/passwd carrying the nonroot user (uid 65532) and
# no package manager. Wolfi ships fixed packages within days, so the pinned
# digest scans clean where a Debian base carries findings Debian does not fix
# (FerroHEALTH/FerroSMART#1361). docs/VERSIONS.md pins it, scripts/checks/versions.sh
# holds this file to that row, and Dependabot moves the digest.
# https://images.chainguard.dev/directory/image/node/overview
FROM cgr.dev/chainguard/node:latest@sha256:707831aeb4f176a0acc04436a846375386fed235be646d51828ba1cce53afa52 AS node

# The console's binary and Node.js start no other program, so the packages
# that hold npm, node-gyp and busybox go (FerroHEALTH/FerroSMART#1523). apk of
# Wolfi's own base, on the platform of the runner, takes them out of the
# target's tree with their files, their SBOMs and their rows in the package
# list a scanner reads. It runs no script of theirs and asks no network, and
# what remains is the pinned base's. The links to busybox belong to no package.
FROM --platform=$BUILDPLATFORM cgr.dev/chainguard/wolfi-base:latest@sha256:046a67617955321254c25dcffa15f1e0d237249e244286edebf0e3a4ea526a22 AS trimmed
COPY --from=node / /rootfs
RUN set -eu; \
  apk --root /rootfs info > /tmp/packages; \
  gone="$(grep -E '^(npm(-[0-9]+)?|node-gyp|busybox)$' /tmp/packages)"; \
  apk --root /rootfs --no-network --no-scripts --no-commit-hooks del $gone; \
  for link in /rootfs/usr/bin/*; do \
    if [ "$(readlink "$link")" = /bin/busybox ]; then rm "$link"; fi; \
  done

FROM scratch
COPY --from=trimmed /rootfs /
# The two variables of the base's own configuration a process here reads.
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/bin:/usr/sbin:/sbin:/bin SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

# The platform of the manifest being built, set by buildx per platform.
# https://docs.docker.com/reference/dockerfile/#automatic-platform-args-in-the-global-scope
ARG TARGETOS
ARG TARGETARCH

# Root-owned, executable, and not writable by the runtime user.
COPY --chmod=0555 dist/${TARGETOS}_${TARGETARCH}/ferrosmart-console /usr/local/bin/ferrosmart-console

# The tree Laravel for Rust reads from its working directory, read-only.
COPY --chmod=0555 dist/${TARGETOS}_${TARGETARCH}/public /app/public
COPY --chmod=0555 dist/${TARGETOS}_${TARGETARCH}/resources /app/resources
COPY --chmod=0555 dist/${TARGETOS}_${TARGETARCH}/bootstrap /app/bootstrap
WORKDIR /app

# The image listens on every interface on the documented port. Laravel for
# Rust reads APP_*, SERVER_* and LOG_*; the console's own file is the one
# FERROSMART_CONSOLE_CONFIG names, with FERROSMART_CONSOLE__<SECTION>__<KEY>
# overrides, and every secret is read from the file its `_file` sibling names.
# INERTIA_SSR=true sends each page to the SSR server; a page it cannot
# render falls back to the browser. LOG_FORMAT=json writes one object per line.
ENV APP_ENV=production APP_DEBUG=false LOG_FORMAT=json INERTIA_SSR=true SERVER_HOST=0.0.0.0 SERVER_PORT=3000
EXPOSE 3000/tcp

# Numeric on purpose: the kubelet cannot resolve a user name against an image
# it does not read, so `runAsNonRoot: true` refuses a named USER.
USER 65532:65532

# The base has no shell and no HTTP client, so the probe is the binary's own
# `healthcheck` job: it asks GET /up on SERVER_PORT over loopback and exits 0
# on 200, 1 otherwise. Kubernetes ignores the instruction and keeps its own
# probes.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["/usr/local/bin/ferrosmart-console", "healthcheck"]

# Exec form: the binary is PID 1 and receives SIGTERM itself. The SSR
# container replaces it with /usr/bin/node and /app/bootstrap/ssr/app.js.
ENTRYPOINT ["/usr/local/bin/ferrosmart-console"]

# Build-independent labels only. The release lane sets the version, revision
# and created labels at build time and mirrors every label as an index
# annotation, which is what GHCR reads for the package page.
LABEL org.opencontainers.image.title="FerroSMART Console" \
      org.opencontainers.image.description="The pages of a FerroSMART authorization, sign-in, consent, the launch picker and connected apps, over its interaction API" \
      org.opencontainers.image.source="https://github.com/FerroHEALTH/FerroSMART" \
      org.opencontainers.image.vendor="Cadasto B.V." \
      org.opencontainers.image.licenses="BUSL-1.1" \
      org.opencontainers.image.base.name="cgr.dev/chainguard/node:latest"
