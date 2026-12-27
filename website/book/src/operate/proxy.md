<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# Serve it over HTTPS

**For:** administrators who make FerroSMART reachable from other machines.

A proxy in front of the console ends TLS. The console itself serves plain
HTTP and has no TLS setting of its own. FerroSMART can end TLS itself
([Deploy for production](deploy.md#tls)), and behind the proxy it does not
have to.

## With Docker: the Caddy overlay

Download `compose.caddy.yaml` and `Caddyfile` from the release beside your
`compose.yaml`, and start the [quickstart](../install/quickstart.md) with
both files:

```sh
docker compose -f compose.yaml -f compose.caddy.yaml up
```

The console is at `https://localhost/`, and FerroSMART's issuer is
`https://localhost/smart`. Caddy signs for localhost with a CA of its own,
which your browser does not know. Export its certificate to trust it:

```sh
docker compose -f compose.yaml -f compose.caddy.yaml \
  cp caddy:/data/caddy/pki/authorities/local/root.crt caddy-root.crt
```

For a public name, put these lines in a `.env` file beside the files. Caddy
then obtains the certificate and renews it. The name has to resolve to the
machine, and ports 80 and 443 have to be reachable from the internet.

```sh
FERROSMART_HOST=smart.example.org
FERROSMART_BIND_HOST=0.0.0.0
FERROSMART_ISSUER=https://${FERROSMART_HOST}/smart
FERROSMART_CONSOLE_URL=https://${FERROSMART_HOST}
```

Write the console's client document after you set the name, because it
holds the console's address, and apply it again.

What the overlay sets:

- **Ports.** Caddy publishes 80 and 443, and no other service publishes a
  port. FerroSMART and the console listen on `127.0.0.1` inside Caddy's
  network namespace.
- **Forwarded headers.** Caddy replaces the `X-Forwarded-*` headers a
  client sends with its own. The console alone may name another address, the
  person's, when it calls FerroSMART. FerroSMART and the console believe them from
  `127.0.0.1` alone.
- **Cookies.** The console's cookies are `Secure` and carry the `__Host-`
  prefix.
- **The log.** Caddy writes no access log and no line of a failed request,
  because both name the address of a page.

## With another proxy

An nginx, a load balancer or a Kubernetes ingress has to do the same:

- End TLS, and send `http` on to `https`.
- Pass the `Host` header on unchanged. The console refuses a host that is
  not the one of `APP_URL`.
- Set `X-Forwarded-For` and `X-Forwarded-Proto`, and drop what the client
  sent under those names. The console reads no other
  forwarded header.
- Be the only way in. Keep the console's port and FerroSMART's port off
  every network a client can reach, because the hop behind the proxy is
  plain HTTP and carries session cookies.
- Keep the address of a request out of its log. It can name a record or
  carry an authorization code.

Then name the proxy in both files, by its address or its network:

```toml
# the console's file
[server]
trusted_proxies = ["10.0.0.5"]
```

```toml
# FerroSMART's file
[server]
trusted_proxies = ["10.0.0.5"]
forwarded_header = "x-forwarded-for"
```

FerroSMART's audit record names the address a call came from. The console
calls FerroSMART from its own machine, so it passes the person's address on
in `X-Forwarded-For`. Name the console's address in FerroSMART's list as
well when the two run on different machines. The record then holds what the
console states, and without the entry it holds the console's own address.

Both lists are empty by default, and a forwarded header from any other
address is ignored. Without the console's entry the console takes every
request for plain `http`, and a refused form does not go back to its own
page. Never name a network that clients are in: whoever is in the list can
claim any address.

Set `APP_URL` to the console's `https` address, and keep
`[session] secure_cookie` at its default, `true`.
