- An upstream OpenID Provider may sign its ID Tokens with ML-DSA-44,
  ML-DSA-65 or ML-DSA-87 (RFC 9964): FerroSMART verifies them by the
  provider's `AKP` key beside RS256 to PS512, ES256, ES384 and EdDSA, and
  the post-quantum inventory counts the ML-DSA upstream ID Token as safe.
