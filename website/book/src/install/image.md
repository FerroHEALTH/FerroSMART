<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# Run the image

**For:** operators who deploy the container image.

FerroSMART ships as `ghcr.io/ferrohealth/ferrosmart`, for `linux/amd64` and
`linux/arm64`. The image is one static
binary on `gcr.io/distroless/static-debian13:nonroot`: no shell, no package
manager, and the user 65532.

| Property | Value |
|---|---|
| Entrypoint | `/usr/local/bin/ferrosmart` |
| Default command | `serve` |
| Listener | `0.0.0.0:8080` (`FERROSMART__SERVER__LISTEN`), plain HTTP |
| User | `65532:65532` |
| Health check | `ferrosmart healthcheck` every 30 seconds, 60 seconds to start |

The listener speaks plain HTTP for a reverse proxy that terminates TLS, or
TLS itself with `[server.tls]`. The issuer is always the `https` URL people
and servers reach FerroSMART by.

## Releases and tags

The release lane tags each image after it is scanned: `<version>`, and for a
release that is no pre-release `<major>.<minor>` and `latest`. Pin the
version or, better, the digest the release notes name. Beside the image,
each release attaches a tarball per target (`x86_64` and `aarch64`, each
for GNU and musl libc), with its checksum, a CycloneDX source SBOM and an
SPDX build SBOM, and `compose.yaml`.

## The console image

The console, FerroSMART's pages, ships beside it as
`ghcr.io/ferrohealth/ferrosmart-console` on the same version and tags. It
is one static binary on Chainguard's Node.js image (Wolfi), with the pages' bundle
(`public/`), the root view (`resources/views/`) and the server-rendering
bundle (`bootstrap/ssr/`) under `/app`. Run the image twice in one network
namespace (one pod, or Compose's `network_mode`): once as the console, and
once as its SSR server with the entrypoint `/usr/bin/node
/app/bootstrap/ssr/app.js`, which listens on `127.0.0.1:13714` only. The
console sends each page there to be rendered, so the browser receives the
complete page and a browser that runs no script can still sign in, consent
and log out. A page the SSR server cannot render is drawn in the browser.
The base scans clean when it is pinned, because Wolfi ships fixed packages
within days. The image holds no npm, no node-gyp, no busybox and so no shell:
neither process starts another program.

| Property | Value |
|---|---|
| Entrypoint | `/usr/local/bin/ferrosmart-console` (the SSR server: `/usr/bin/node /app/bootstrap/ssr/app.js`) |
| Working directory | `/app` |
| Listener | `0.0.0.0:3000` (`SERVER_HOST`, `SERVER_PORT`), plain HTTP for [a proxy in front](../operate/proxy.md); the SSR server `127.0.0.1:13714` |
| User | `65532:65532` |
| Health check | `ferrosmart-console healthcheck` (`GET /up` on loopback) every 30 seconds, 15 seconds to start; turn it off for the SSR server |

The console reads `APP_ENV=production`, `APP_DEBUG=false` and
`INERTIA_SSR=true` from the image;
the deployment sets `APP_KEY`, `APP_URL` and the file
`FERROSMART_CONSOLE_CONFIG` names, with `FERROSMART_CONSOLE__<SECTION>__<KEY>`
overrides. Each release attaches its tarballs as `ferrosmart-console-<version>-<target>.tar.gz`,
with the same checksum, SBOMs and attestations as the server's.

## Verify before you run

Every artefact carries SLSA provenance signed through Sigstore by the lane
that built it. Check the image and a tarball with the GitHub CLI:

```sh
gh attestation verify oci://ghcr.io/ferrohealth/ferrosmart:X.Y.Z \
  --repo FerroHEALTH/FerroSMART \
  --signer-workflow FerroHEALTH/FerroSMART/.github/workflows/release-ferrosmart-image.yml
gh attestation verify oci://ghcr.io/ferrohealth/ferrosmart-console:X.Y.Z \
  --repo FerroHEALTH/FerroSMART \
  --signer-workflow FerroHEALTH/FerroSMART/.github/workflows/release-ferrosmart-image.yml
gh attestation verify ferrosmart-X.Y.Z-x86_64-unknown-linux-musl.tar.gz \
  --repo FerroHEALTH/FerroSMART \
  --signer-workflow FerroHEALTH/FerroSMART/.github/workflows/release-ferrosmart-build.yml
```

## Build it from a checkout

To run a change of your own, build the static
binary and stage it where `docker/ferrosmart/Dockerfile` copies it from,
`dist/<os>_<arch>/ferrosmart`. On an x86_64 Linux host with `musl-tools`:

```sh
cargo build --locked --release -p ferrosmart --target x86_64-unknown-linux-musl
mkdir -p dist/linux_amd64
install -m 0755 target/x86_64-unknown-linux-musl/release/ferrosmart dist/linux_amd64/ferrosmart
docker build -f docker/ferrosmart/Dockerfile -t ghcr.io/ferrohealth/ferrosmart:{{version:ferrosmart}} .
```

The Dockerfile compiles nothing, and the tag lets `compose.yaml` use the
image you built. CI builds and runs the image the same way, with the
Keycloak overlay, on every change that reaches it.
