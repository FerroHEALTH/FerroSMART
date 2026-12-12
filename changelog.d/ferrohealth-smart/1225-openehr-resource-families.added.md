- A product registers SMART on openEHR resource families of its own beside
  the draft's `template-`, `composition-` and `aql-`: each is an
  `openehr::smart_scopes::Extension` (a name of lowercase letters and
  digits, whether a `patient/` grant counts on it as EHR data, whether a
  bare `system/` wildcard counts only for a listed backend client, and the
  capability the discovery document lists), collected in `Families`.
  `SmartScope::parse_known` and `parse_all_known` read a registered family's
  scope as `ResourceSelector::Extension`, matched by the draft's pattern
  rules; a family nobody registered stays an inert `SmartScope::Other`.
  `Requirement::OpenEhr` with `ResourceFamily::Extension` enforces it,
  `Caller::openehr_scopes_known` reads a caller's scopes under a registry,
  and `SmartOptions::with_openehr_families` lists each registered
  capability once in the app-launch and the Backend Services document.
