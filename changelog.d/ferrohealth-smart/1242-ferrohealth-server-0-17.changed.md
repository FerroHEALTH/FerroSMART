- Breaking: the crate builds on `ferrohealth-server` 0.17, another
  compatibility line than 0.16, so a product moves to both together and
  holds one copy. `sender::ClientCertificate::of_connection` reads the
  `tls::PeerCertificates` its product's listener inserts only when both
  name the same `ferrohealth-server`.
