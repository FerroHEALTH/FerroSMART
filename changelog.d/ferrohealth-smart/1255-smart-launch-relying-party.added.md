- The relying party speaks SMART App Launch 2.2.0 on the app side:
  `RelyingParty::smart_configuration` reads a FHIR server's
  `.well-known/smart-configuration`, `RelyingParty::launch_request` builds
  the authorization request of an EHR launch (`launch` and the `launch`
  scope) or a standalone launch, with `aud` and the launch context scopes
  asked for, and `oidc::SignedIn::context` carries the token answer's
  launch context (`patient`, `encounter`, `fhirContext`, `ehrId`,
  `episodeId`) as `oidc::launch::LaunchContext`.
