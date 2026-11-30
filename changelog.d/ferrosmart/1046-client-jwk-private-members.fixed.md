- A client whose JWK Set, registered by value, holds any member of a
  private key (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k` or `priv`) is
  refused when it is loaded or registered, with an error that names the
  client, the key and the member, never its value. Only `d` and `priv` were
  refused before, so an RSA key that kept its other private members was
  stored and failed only when FerroSMART read it to verify an assertion.
