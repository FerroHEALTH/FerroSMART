- FerroSMART moves to ferrohealth-server 0.16.2: the revocation check asks
  CRL and OCSP sources over TLS 1.3 alone unless `min_version` is lowered,
  with X25519MLKEM768 first, and `healthcheck` speaks the versions its
  listener speaks. The post-quantum inventory lists the revocation sources.
