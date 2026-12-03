- An external consent UI now also chooses the patient, the encounter and
  the purpose of use of a standalone launch. The `consent` challenge lists
  in `needs` what the request still lacks, with the base's purposes and the
  person's recent and assigned patients, and says in `consent` whether the
  UI asks the consent at all. `GET .../challenges/{c}/patients` searches as
  the person (by subject id alone at an openEHR base without a pairing, a
  purpose of use first where the base lists several, then kept), and
  `GET .../patients/{id}/encounters` lists a patient's encounters.
  `accept` carries `patient`, `encounter` and `purpose`, each read again as
  the person before it enters the launch context; an accept without an
  encounter takes `launch/encounter` out of the offer. A patient the person
  cannot read or an encounter of another patient is `403 access_denied`,
  and an accept without a needed patient `400 invalid_request`, each
  recorded as `interaction-refused`.
