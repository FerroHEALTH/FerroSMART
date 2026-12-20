- The console renders its pages on the server: the console image runs on
  distroless Node.js and, as a second container, the Inertia SSR server on
  `127.0.0.1:13714`, and the quickstart runs it as `ferrosmart-console-ssr`.
  Every decision form carries its `method`, `action` and CSRF token, and the
  console answers a plain form post with a `303 See Other` (RFC 9110
  §15.4.4, RFC 9700 §4.12), so a browser that runs no script can sign in,
  allow or deny, and log out.
