- A resource base is compared as a URL (RFC 3986 §6.2.2 and §6.2.3) wherever a
  request names one: `aud` and `resource` at the authorization endpoint, the
  token endpoint's grants and the launch registration, and a client's
  `resources`. A base without a path is named with or without its closing
  slash, as a client library that parses the URL sends it, and the token's
  `aud` is the base as configured. Two tables naming one URL are refused.
