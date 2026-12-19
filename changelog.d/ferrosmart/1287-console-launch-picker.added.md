- The console's launch picker for a `consent` challenge that needs context:
  the purpose of use first where the server lists several, then the patient
  by name or identifier, from the patients chosen lately or those assigned
  to the person, then the patient's encounter, and the decision with the
  patient named above it. Each patient shows name, birth date and sex; the
  identifier stays masked until the person reveals it, and the console logs
  each reveal. A patient the person may not choose redraws the picker with
  the challenge live.
- The `consent` challenge carries `search_by`, what a patients search may
  name: `name` and `identifier` at a FHIR server, `identifier` alone at an
  openEHR server without a pairing.
