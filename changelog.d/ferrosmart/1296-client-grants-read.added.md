- `GET /admin/clients/{client_id}/grants` answers one app's live grants,
  newest first, each naming the person's subject, and how many consents
  people remembered for it. The person's grant read and this one share the
  OpenAPI schema `Grant`, which now names the person's `sub`.
