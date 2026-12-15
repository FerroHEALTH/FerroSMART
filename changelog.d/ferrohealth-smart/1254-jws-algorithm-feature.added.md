- The `jws-algorithm` feature builds `jws::algorithm::Algorithm` alone, with
  its `FromStr`, `Display` and serde form by registered name, and links
  `serde` and nothing else, so a crate of settings or wire types names a
  JWS algorithm by the type the resource server checks with. Reading
  `none`, an HMAC name or an unknown name fails (RFC 8725 §3.1, §3.2).
