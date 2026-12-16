- A console authenticates at the token endpoint by `private_key_jwt`
  (SMART App Launch 2.2.0, Client Authentication: Asymmetric): the `[oidc]`
  keys `private_key` or `private_key_file` and `kid` name its key, never
  beside a client secret. Every code exchange, refresh and revocation
  carries a fresh RFC 7523 assertion signed with an algorithm the
  provider's `token_endpoint_auth_signing_alg_values_supported` lists, RSA,
  ECDSA, `EdDSA` or ML-DSA, and the console refuses to start when the
  provider does not list `private_key_jwt` or no algorithm the key signs
  with.
