- No segment of a JWS is read into a `serde_json::Value` before its
  signature is checked (`security/vex/serde-json.openvex.json`).
  `jws::compact::decode` reads the header only for the members `Header`
  names, the bearer token's `iss` that routes it to an issuer and the refusal
  log line's `iss`, `client_id`, `azp` and `kid` are read the same way, and
  serde_json skips every other member without recursion. Each segment is
  refused with `JwsError::TooLong` past `jws::SEGMENT_LIMIT`, 16 KiB, before
  it is decoded, and so is each segment of a token an upstream issued or
  verified, which the onward exchange and the federation introspection read
  whole. Through 0.41.2 a caller with no credentials reached
  RUSTSEC-2026-0650 through the `Authorization` header of a product on
  serde_json 1.0.156 or earlier. `Header` gains `jku`, a header whose `jku`
  is no string is refused as malformed, `Unverified::unverified_issuer`
  reads the payload's `iss` alone, and `Unverified::header_members` is
  deprecated: it now holds only the members `Header` reads.
