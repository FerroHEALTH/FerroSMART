- The consent, picker and person pages say what is so (#1461). `email`, the
  wildcard and the openEHR resources of a scope have words, and a scope limited
  by a query names its limit. An app that holds access for one visit reads
  "Connected now" where it read "Remembered". A patient without a name reads
  "Name not known", and a launch from the EHR names its patient on the consent
  and the encounter step. A person's sheet shows how many scopes each grant
  holds and at which resource server. The `consent` document of the interaction
  API carries `patient_details`.
- The words of a scope are in Dutch too, and discovery lists `nl` in
  `ui_locales_supported` (#1461).
