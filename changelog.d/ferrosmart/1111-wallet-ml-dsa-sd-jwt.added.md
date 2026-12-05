- The EUDI Wallet verifier accepts an SD-JWT VC, its Key Binding JWT and
  its Token Status List signed with ML-DSA-44, ML-DSA-65 or ML-DSA-87
  (RFC 9964). It verifies the issuer's ML-DSA certificate path to the
  anchor with the same checks as an ECDSA path (RFC 9881), and it lists
  the ML-DSA parameter sets beside ES256 in `vp_formats_supported`. An mdoc
  stays ES256 or ESP256.
