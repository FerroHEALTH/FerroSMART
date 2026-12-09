- With the `server-tls` feature, `guard::Gate::authenticate_request`
  holds a certificate-bound token (`cnf` `x5t#S256`, RFC 8705 §3) to the
  leaf of the verified client certificate chain `ferrohealth-server`'s
  listener leaves on the request (`tls::PeerCertificates`), so a product on
  that listener writes no step to hand it over. A `sender::ClientCertificate`
  the product inserts, such as one a TLS-terminating proxy forwarded, still
  wins (RFC 8705 §6.5). `sender::ClientCertificate::of_connection` reads the
  same leaf for a product that checks tokens outside the gate.
