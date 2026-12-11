- Breaking: a requested or granted scope is a `scope::ScopeSet`, the set of
  RFC 6749 §3.3 scope tokens, rendered space-delimited in byte order.
  `ClientCredentials::scope` is an `Option<ScopeSet>` where it was an
  `Option<String>`, and `client::onward::Target::with_scope` takes a
  `ScopeSet` and `Target::scope` returns `Option<&ScopeSet>`, where both
  were strings. A product that sets either builds the value with
  `ScopeSet::parse`, which refuses a token outside the character set.
