- A person opens the record of somebody they act for, at an openEHR server that decides
  who may act for whom. `[ferrosmart.resource.representatives]` turns it on for a server, and
  its `scopes` say what such a person may be granted, reading by default. FerroSMART asks the
  server at the start and at every refresh, and stores no relation. The person sees the
  consent page each time a record opens, with a first-party app too.
- The consent document of the interaction API names `representative`, a lookup can answer
  `429 too_many_lookups`, and `record_refused` is a new fault. A UI of your own needs all three.
