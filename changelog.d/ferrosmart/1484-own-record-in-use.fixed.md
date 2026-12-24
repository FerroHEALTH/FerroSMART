- A patient whose account names a record that was merged into another gets the
  record in use, when the FHIR server names it with `replaced-by` and it carries
  an identifier of the old one. The app's `patient` and `fhirUser` both name
  that record. Otherwise the patient keeps the old record, and the consent page
  says that it may not be complete; the interaction API carries it as
  `own_record_merged`.
