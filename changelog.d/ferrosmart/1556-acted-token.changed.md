- Access from before this release does not say which login it rests on, so a person signs in
  once more before a server of an onward entry can act for them. Nobody is signed out.
- A logout at FerroSMART ends every login session of the person, on every device. Someone whose
  apps hold only `offline_access` is now sent on to their identity provider's logout too, at a
  site with several providers.
- A logout, and an administrator's end of a person's sessions, also ends the authorization codes
  no app has redeemed yet and the consent pages the person has not answered.
- The exchange of a professional's token at an openEHR server counts the `composition-`,
  `template-` and `aql-` scopes of that token. An app asks for these by name; a scope for FHIR
  resources does not stand for them.
- Introspection answers the launch context, `fhirUser`, roles and `act` an exchanged token itself
  carries. A token with an `act` is refused as the subject token of another exchange.
- The audit record of a token request leaves out the values of `subject_token` and `actor_token`.
