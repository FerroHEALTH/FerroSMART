- The token endpoint reads a `client_assertion`'s `iss`, and the launch
  route a launch JWT's `iss`, through `ferrohealth-smart`'s typed reader,
  before the signature is checked, never the whole payload into a
  `serde_json::Value`, and takes `jku` from the typed header; a `jku` that is
  no string is refused (`security/vex/serde-json.openvex.json`).
