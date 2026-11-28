- A confidential symmetric client's secret that verified admits it for 60
  seconds with no Argon2id derivation, so a resource server that introspects
  by HTTP Basic no longer pays the derivation on every request. Only an HMAC
  of what verified is kept, never the secret and never a secret that failed,
  in `ferrohealth-smart`'s bounded verified-credential cache, one per client;
  a client whose stored secret changes starts with an empty cache.
