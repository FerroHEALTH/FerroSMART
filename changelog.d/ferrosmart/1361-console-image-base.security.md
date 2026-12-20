- The console image is built on Chainguard's Node.js image (Wolfi), which
  scans clean when pinned. Its distroless Debian 13 base carried glibc and GCC
  runtime findings that Debian does not fix. The SSR server's entrypoint is
  `/usr/bin/node /app/bootstrap/ssr/app.js`.
