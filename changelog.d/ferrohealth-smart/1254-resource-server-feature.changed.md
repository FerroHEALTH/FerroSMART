- Breaking: the resource server and its dependencies sit behind the new
  `resource-server` feature, which `fetch`, `axum`, `oidc`, `openehr`,
  `xml`, `ehdsi-assertion`, `server-tls`, `schema` and `test-values` turn
  on. A product that takes the crate with `default-features = false` and
  none of those features adds `features = ["resource-server"]`; a product
  with the default features changes nothing.
