- The resource server holds a fetched key set for the freshness its
  response gives (RFC 9111 §4.2: `max-age`, else `Expires` minus `Date`,
  less the `Age` it arrived with; none under `no-store` or `no-cache`),
  kept between `jwks_refresh_interval` and `jwks_max_age`; a response that
  gives none is held for `jwks_max_age` as before. An unknown `kid` reads
  the set again, fresh or not, at most once per interval (OpenID Connect
  Core 1.0 §10.1.1). The fetch feature links `httpdate` to read the
  response's dates (RFC 9110 §5.6.7).
