- The patient picker says when a record is inactive, and when it was merged
  into another one. A merged record cannot be chosen any more: the list names
  the record to use in its place and offers it. The interaction API carries
  `active`, `merged` and `merged_into` with each patient, and a patient index
  or a `fhirUser` lookup no longer takes a merged record for the person.
