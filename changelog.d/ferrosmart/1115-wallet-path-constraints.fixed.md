- The EUDI Wallet verifier refuses an issuer's or a status list signer's
  certificate path in which a certificate authority's keyUsage leaves out
  `keyCertSign`, or which is longer than a `pathLenConstraint` admits
  (RFC 5280 §4.2.1.3, §4.2.1.9). ECDSA and ML-DSA paths are held alike.
