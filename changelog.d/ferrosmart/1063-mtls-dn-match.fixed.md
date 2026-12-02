- A `tls_client_auth` client's registered subject DN is compared with the
  certificate's subject by `distinguishedNameMatch` (RFC 8705 §2.1, RFC
  4517 §4.2.15), each value prepared by the LDAP StringPrep of RFC 4518 and
  matched by `caseIgnoreMatch`, as RFC 5280 §7.1 requires: a difference in
  case or in insignificant spaces no longer refuses the client, and the
  AVAs of a multi-valued RDN match in any order. The values were compared
  byte for byte. RFC 4512, RFC 4514, RFC 4517 and RFC 4518 are vendored
  under `docs/specs/rfc/`.
