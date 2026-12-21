- `GET /admin/clients/{client_id}/keys` answers the `kid`, `kty`, `alg`
  and `use` of each key of an asymmetric client's JWK Set, read when the
  request is answered through the cache the token endpoint reads it
  through. A set at a `jwks_uri` that cannot be read answers `502` with
  `jwks_unavailable`, never an empty set, and a client that registers no
  set answers `404`.
- The console's app page has Keys, Grants and Activity views: the app's
  public keys as FerroSMART reads them now, its live grants a page at a
  time with the person, the access and the scopes of each, and the audit
  trail's records of the app with a link to the full trail.
