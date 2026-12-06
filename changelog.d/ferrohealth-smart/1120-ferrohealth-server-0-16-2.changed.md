- The `server-tls` feature requires ferrohealth-server 0.16.2, where it
  required 0.16.1, so the revocation check asks CRL and OCSP sources over
  TLS 1.3 alone unless `min_version` is lowered; no call changes.
