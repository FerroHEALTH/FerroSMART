- Breaking: with more than one `[[ferrosmart.upstream]]`, each
  `[[ferrosmart.role]]` names the providers it counts from in `upstreams`, and
  each `fhir_user_lookup` its provider in `upstream`, or FerroSMART does not
  start (GHSA-45f6-7wp5-wgf2). A role or a number from any other provider counts for
  nothing. Identifiers are escaped in a search. A deployment with one
  provider changes no configuration for this.
