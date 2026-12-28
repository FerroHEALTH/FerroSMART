- `Introspector::lazy` and `IssuerSet::with_lazy_introspector`: a product also
  listens before the authorization server of an introspected issuer is up.
  `Candidate::of_lazy` and `Candidate::of_lazy_introspector` offer an unread
  issuer to the discovery document. `ResourceError::is_not_up` and
  `DiscoveryError::is_not_up` tell a server that is not up from a wrong answer.
