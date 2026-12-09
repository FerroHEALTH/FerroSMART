- The token exchange takes a trusted assertion issuer's signed assertion
  of a professional as its `subject_token` (`urn:ietf:params:oauth:token-type:jwt`),
  off unless a `[[ferrosmart.assertion_issuer]]` names the client, its
  openEHR `audiences`, its scope ceiling (read-only by default), its
  allowed `subjects` and its `max_assertion_lifetime` (at most five
  minutes). The assertion (`typ` `user-assertion+jwt`) must be signed
  with an algorithm a client assertion may use (RS384, ES384, PS256,
  ES256, EdDSA or ML-DSA by an `AKP` key, RFC 9964), verify with the
  client's registered keys, name the token endpoint as `aud`, carry
  a `jti` used once and a `sub` inside the issuer's subjects who holds a
  live grant of their own as a `Practitioner` or `PractitionerRole`;
  patients and proxies are never exchanged. The issued token names the
  subject, carries an RFC 8693 `act` naming the issuer, grants no scope
  beyond the issuer's and the client's ceilings, carries no refresh token
  and never outlives the assertion. Every exchange is logged without
  token content.
