- The token endpoint takes FerroSMART's own issuer as a `resource` with or
  without its closing slash (RFC 3986 §6.2.3), so a client whose library writes
  the issuer as a parsed URL, as the console's does, gets its token.
