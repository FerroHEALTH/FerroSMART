- `resource::cds_hooks`, the CDS Hooks 2.0.1 client JWT profile of a CDS
  Service (Trusting CDS Clients): `CdsHooks` built from a
  `CdsHooksSection` checks a CDS client's bearer JWT for `alg`, `kid` and
  `typ` `JWT`, an `iss` on the client allow-list, the key from the key set
  at an allow-listed `jku` or the client's out-of-band `jwks_uri` or
  `jwks_file`, `aud` the URL of the endpoint invoked, `exp`, `iat` and a
  `max_lifetime`, and records each `jti` against replay in the in-memory
  replay store or a product's shared `ReplayStore`. Each refusal is a
  typed `CdsRefusal` answering `401`, or `503` when a key set or the
  replay store fails.
