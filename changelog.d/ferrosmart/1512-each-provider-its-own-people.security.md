- Breaking: with more than one `[[ferrosmart.upstream]]`, each
  `[[ferrosmart.role]]` names the providers it counts from in `upstreams`, and
  each `fhir_user_lookup` its provider in `upstream`, or FerroSMART does not
  start (GHSA-45f6-7wp5-wgf2). A role or a number from any other provider counts for
  nothing. An identifier that holds a comma or another FHIR search character is
  searched as one value. Affected: 0.2.0 to 0.25.0; a deployment with one
  provider changes no configuration for this.
