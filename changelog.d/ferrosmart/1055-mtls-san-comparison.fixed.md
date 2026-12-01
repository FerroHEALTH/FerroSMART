- A `tls_client_auth` client's subject alternative name is compared as
  RFC 5280 §7 says, with RFC 9549's updates: an `rfc822Name` matches with
  its host-part in any case and its local-part exact (§7.5.1), and a
  `uniformResourceIdentifier` matches once its scheme and host are in lower
  case and its percent-encodings, dot-segments, default port and empty
  path are normalized (§7.4, RFC 3987 §5.3). Both were compared byte for
  byte. RFC 5280, RFC 9549, RFC 3987, RFC 4516 and RFC 959 are vendored
  under `docs/specs/rfc/`.
