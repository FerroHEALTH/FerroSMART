- A server such as FerroTASK can write into the CDR, read a template and register a query there,
  as the professional who is signed in to it. `[[ferrosmart.token_exchange.onward]]` names the
  server, the CDR, the scopes and the roles its tokens may carry, and `roles_left_out` every
  other role: the start refuses an entry that leaves one unnamed. Without an entry an exchanged
  token only reads, as before. The token names the server in `act`, and the exchange is refused
  once the person has signed out.
- The audit log has a line for each refused exchange of a person's token, with the client, the
  person, the `jti` of their token and the reason, and the line of a granted one also names the
  base and the roles.
- The audit record of a refused exchange names the person whose token was presented.
- The start warns of an onward entry whose client is not registered for all of it, with the reason.
