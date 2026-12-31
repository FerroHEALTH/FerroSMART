<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# Changelog
<!-- ANCHOR: book -->

All notable changes to FerroSMART are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.28.2] - 2026-12-31

This release holds one security repair, named under Security. It ends a login that
is still being completed when the person logs out.

**The upgrade**

From 0.28.1 or 0.28.0, replace the replicas one at a time: the database and your
configuration stay as they are, and nobody signs in again. The repair holds once
the last replica runs 0.28.2, so finish the round. With the quickstart, take the new
files. From 0.27.1, 0.27.0 or 0.26.1, back up the database first and follow the
steps to 0.28.0 with 0.28.2 in its place; from an older release the upgrade needs a
stop. The steps are on the book's
[upgrade page](https://github.com/FerroHEALTH/FerroSMART/blob/ferrosmart-v0.28.2/website/book/src/operate/upgrades.md#to-0282).

**Who has to act**

Everybody who runs FerroSMART upgrades. After that nobody has to do or set
anything. If you still run 0.27.1 or older: the score of
[GHSA-xpvh-gcjh-g6f2](https://github.com/FerroHEALTH/FerroSMART/security/advisories/GHSA-xpvh-gcjh-g6f2),
which 0.28.0 repaired, was raised to 7.3, high. Read
[the page of 0.28.0](https://github.com/FerroHEALTH/FerroSMART/releases/tag/ferrosmart-v0.28.0)
too: it says who has to act.

**What people may notice**

The session list of the console also shows a login that was refused, as an ended
session with no person.

### Security

- A logout, a logout at the identity provider and an administrator's end of a person's sessions
  also end a login that is still being completed, and a login that is refused or that nobody
  finishes ends its session (GHSA-3rw2-g6mv-v3xp) (#1565).

## [0.28.1] - 2026-12-31

This release holds one security repair, named under Security. It completes one of
the four repairs of 0.28.0.

**The upgrade**

From 0.28.0, replace the replicas one at a time: the database and your
configuration stay as they are, and nobody signs in again. The repair holds once
the last replica runs 0.28.1, so finish the round. With the quickstart, take the new
files. From 0.27.1, 0.27.0 or 0.26.1, back up the database first and follow the
steps to 0.28.0 with 0.28.1 in its place; from an older release the upgrade needs a
stop. The steps are on the book's
[upgrade page](https://github.com/FerroHEALTH/FerroSMART/blob/ferrosmart-v0.28.1/website/book/src/operate/upgrades.md#to-0281).

**Who has to act**

Everybody who runs FerroSMART upgrades. After that nobody has to do or set
anything. If you come from a release before 0.28.0, read
[its page](https://github.com/FerroHEALTH/FerroSMART/releases/tag/ferrosmart-v0.28.0)
too: it says who has to act.

### Security

- A logout, a logout at the identity provider and an administrator's end of a person's sessions
  also end the code of an approval that is being stored at that moment, and a code is redeemed
  only while its login session lasts (GHSA-wh78-4qj2-9852) (#1562).

## [0.28.0] - 2026-12-31

A server such as FerroTASK can now write into the CDR as the professional who is
signed in to it, and a person can open the record of somebody they act for. Both
are off until you configure them. The release also holds four security repairs,
named under Security, so upgrade also when you use neither.

**The upgrade**

From 0.27.1, 0.27.0 or 0.26.1, back up the database and replace the replicas one
at a time; no stop is needed. The first new replica adds two columns and a table.
Your configuration needs no change, and nobody is signed out. The repairs hold at
a replica once it runs 0.28.0, so finish the round. FerroSMART 0.27.1 does not
start on the upgraded database: the backup is the way back. With the quickstart,
take the new files. From an older release the upgrade needs a stop. The steps are
on the book's
[upgrade page](https://github.com/FerroHEALTH/FerroSMART/blob/ferrosmart-v0.28.0/website/book/src/operate/upgrades.md#to-0280).

**Who has to act**

- You run apps at an openEHR server whose tokens another server exchanges. Look at
  their scopes: `user/*.rs` and the like no longer count there. Such an app has to
  ask for the `composition-`, `template-` and `aql-` scopes by name, and its
  registration and the person's role have to allow them. Until then the exchange
  is refused with `invalid_scope`.
- You want a server to write for a professional. Bring every replica to 0.28.0
  first, then add its `[[ferrosmart.token_exchange.onward]]` entry. It names every
  role you configured, as carried or as left out, or FerroSMART does not start.
- You let servers exchange tokens, and you keep or forward the audit records.
  Records made before 0.28.0 hold the token each exchange presented. A token of
  FerroSMART lives five minutes by default and one hour at most, so a day after
  the last replica runs 0.28.0 all of them have expired, and you need not erase
  anything for this. Until then somebody who reads the records could use one that
  still runs: whoever reads the database or a copy of it, a client with
  `system/AuditEvent.rs`, an operator of the console, and whoever reads the Audit
  Record Repository when `[ferrosmart.audit.feed]` is set. A token of another
  issuer that a server sent there lives as long as that issuer says. The log
  lines never held a token.
- You built your own UI on the interaction API and turn representatives on. It
  needs the three additions named under Added.

**What people may notice**

- A logout ends more: the person's login on every device, a sign-in that waits at
  the consent page and an access an app has not collected yet. Apps with
  `offline_access` keep working, but no server writes for the person until they
  sign in again.
- Somebody with only `offline_access` apps is sent on to their identity
  provider's logout too, at a site with several providers.
- A person who signed in before the upgrade without `online_access` signs in once
  more before a server can write for them.
- A refused exchange now has a line in the log and names the person in its audit
  record, with the reason.

### Added

- A person opens the record of somebody they act for, at an openEHR server that decides
  who may act for whom. `[ferrosmart.resource.representatives]` turns it on for a server, and
  its `scopes` say what such a person may be granted, reading by default. FerroSMART asks the
  server at the start and at every refresh, and stores no relation. The person sees the
  consent page each time a record opens, with a first-party app too (#1513).
- The consent document of the interaction API names `representative`, a lookup can answer
  `429 too_many_lookups`, and `record_refused` is a new fault. A UI of your own needs all three (#1513).
- A server such as FerroTASK can write into the CDR, read a template and register a query there,
  as the professional who is signed in to it. `[[ferrosmart.token_exchange.onward]]` names the
  server, the CDR, the scopes and the roles its tokens may carry, and `roles_left_out` every
  other role: the start refuses an entry that leaves one unnamed. Without an entry an exchanged
  token only reads, as before. The token names the server in `act`, and the exchange is refused
  once the person has signed out (#1556).
- The audit log has a line for each refused exchange of a person's token, with the client, the
  person, the `jti` of their token and the reason, and the line of a granted one also names the
  base and the roles (#1556).
- The audit record of a refused exchange names the person whose token was presented (#1556).
- The start warns of an onward entry whose client is not registered for all of it, with the reason (#1556).

### Changed

- Access from before this release does not say which login it rests on, so a person signs in
  once more before a server of an onward entry can act for them. Nobody is signed out (#1556).
- A logout at FerroSMART ends every login session of the person, on every device. Someone whose
  apps hold only `offline_access` is now sent on to their identity provider's logout too, at a
  site with several providers (#1556).
- A logout, and an administrator's end of a person's sessions, also ends the authorization codes
  no app has redeemed yet and the consent pages the person has not answered (#1556).
- The exchange of a professional's token at an openEHR server counts the `composition-`,
  `template-` and `aql-` scopes of that token. An app asks for these by name; a scope for FHIR
  resources does not stand for them (#1556).
- Introspection answers the launch context, `fhirUser`, roles and `act` an exchanged token itself
  carries. A token with an `act` is refused as the subject token of another exchange (#1556).
- The audit record of a token request leaves out the values of `subject_token` and `actor_token` (#1556).

### Security

Shipped with functional changes because: `main` already held the representatives (#1513) with a new database step, the repairs share their code with the onward entries (#1556), and no maintenance branch of 0.27.1 exists.

- The exchange of a professional's token at an openEHR server no longer counts scopes for FHIR resources (GHSA-pgvf-3vg8-3j7h) (#1556).
- Introspection names no patient that an exchanged token does not name (GHSA-j6gh-chcj-qjcf) (#1556).
- A logout, and an administrator's end of a person's sessions, ends the codes and the consent pages that were not finished (GHSA-xpvh-gcjh-g6f2) (#1556).
- The audit record of a token exchange leaves the exchanged token out (GHSA-hpxf-rm73-mpwm) (#1556).

## [0.27.1] - 2026-12-30

This is a small release with one security repair, named under Security, and a
quickstart that starts once Keycloak answers.

**The upgrade**

From 0.27.0 or 0.26.1, replace the replicas one at a time: the database and your
configuration stay as they are, and nobody signs in again. With the quickstart,
take the new files and run `setup` once more before `up`. From an older release,
follow the steps under "To 0.26.1" on the book's
[upgrade page](https://github.com/FerroHEALTH/FerroSMART/blob/ferrosmart-v0.27.1/website/book/src/operate/upgrades.md#to-0261),
with 0.27.1 in the place of 0.26.1.

### Fixed

- The quickstart with `compose.keycloak.yaml` starts FerroSMART once Keycloak
  answers. FerroSMART ended and started again until then, and when the
  console's renderer started at such a moment, `docker compose up` failed (#1534).

### Security

Shipped with functional changes because: `main` already held the repair of the quickstart (#1534), and no maintenance branch of 0.27.0 exists.

- A failed lookup is logged without its address (GHSA-4qxr-48q4-qcpr) (#1539).

## [0.27.0] - 2026-12-29

This release holds one security repair, in the token exchange. It concerns you
when a client of yours, such as FerroBRIDGE, holds the token exchange grant:
the advisory under Security says what you can do until you upgrade.

**The upgrade**

From 0.26.1, replace the replicas one at a time; no stop is needed. The
database stays as it is, nobody signs in again, and your configuration needs no
change. With the quickstart, take the new files and run `setup` once more before
`up`. The repair holds at each replica as it starts, so finish the round. An
exchanged token given out before it lives five minutes at most.

From an older release the upgrade needs a stop and ends every running access.
The steps are under "To 0.26.1" on the book's
[upgrade page](https://github.com/FerroHEALTH/FerroSMART/blob/ferrosmart-v0.27.0/website/book/src/operate/upgrades.md#to-0261),
with 0.27.0 in the place of 0.26.1.

**Consent through FerroBRIDGE**

FerroSMART can now issue the write a person's consent needs in the CDR, to a
server you list in `[ferrosmart.token_exchange] consent_writers`. Nobody is
listed by default. FerroBRIDGE has to ask for that write, which is
FerroHEALTH/FerroBRIDGE#3777; until a release of it does, a person gives no
consent through the two together.

### Added

- `[ferrosmart.token_exchange] consent_writers` lists the clients that may exchange a person's token for one with `composition-*.cru`, the scope a FHIR server needs to write a person's consent into the CDR as them. It is empty by default, and the client's own `scope` has to list the write too. The request has to name the scope, and the person's token has to hold a write on `Consent`; anything else is `invalid_scope`. The scope lets its holder write any composition the person may write, so list a server and never an app in a browser (#1511)

### Changed

- The quickstart registers its own clients: after `setup`, one `up` starts
  FerroSMART, its console and, with the Keycloak file, a sign-in for an operator.
  For a quickstart you already run, take the new files and run `setup` once more
  before `up`; it keeps the secrets that are there. The console of a server with
  no sign-in for operators says so on its first page and names the page of the
  book (#1478).
- The console image holds no npm, node-gyp and busybox any more, and so no
  shell: `docker exec` runs `ferrosmart-console` and `node` in it (#1523).

### Security

Shipped with functional changes because: `main` already held the changes to the quickstart and the console image when the fault was found, no maintenance branch of 0.26.1 exists, and the write for consent changes the same rule of the token exchange.

- Only a scope that reads admits an exchange for reads (GHSA-85x8-pfpr-jf27): a
  scope whose permissions hold `r`, or v1 `read` or `*`. A token whose scopes
  only write is refused with `invalid_scope`, and a trusted issuer's assertion of
  a professional whose grant only writes with `invalid_grant` (#1526).

## [0.26.1] - 2026-12-29

This release holds seven security repairs. Upgrade as soon as you can: the
seven advisories named under Security say which deployments each one concerns
and what you can do until then. It is an upgrade with a stop. It keeps
your database: the clients, the consents people remembered and the access log
stay. Every running access ends, so everybody signs in once more.

0.26.0 was tagged and never published; this release takes its place.

**Before the upgrade**

1. Take the new release's `ferrosmart` and run
   `ferrosmart --config ferrosmart.toml config check` on your configuration. It
   names what is missing:
   - With more than one `[[ferrosmart.upstream]]`, each `[[ferrosmart.role]]`
     names the providers it counts from in `upstreams`, and each
     `fhir_user_lookup` its provider in `upstream`. With one provider you
     change nothing here.
   - With an EUDI Wallet login and a `fhir_user_lookup`, `identifier_systems`
     names each country you accept, each with a system of its own.
2. Ask who runs your OpenID Connect provider whether it gives FerroSMART a
   refresh token, and whether the ID Token it issues at a refresh, or its
   UserInfo Response, carries the roles. A refreshed ID Token with no role claim
   says that the person has no role, and their access ends at the app's first
   refresh.
3. With SAML 2.0, or a provider that gives no refresh token, set
   `role_access_lifetime` to your longest shift with its handover. It is 12
   hours by default. People with a role start their apps again when it is over,
   also in the middle of a shift.
4. Give parents, guardians and others who act for a patient a role that holds
   the `patient/` scopes, if the EHR launches apps for them on that patient's
   record. A patient's account of their own gives them no access to somebody
   else's record.
5. Run no `client` command of the new release yet: `client apply` and
   `client secret` upgrade the database too.

**The upgrade**

Rolling the replicas one at a time does not work for this release: the
repairs do not reach a replica of the old one. The steps are under
"To 0.26.1" on the book's
[upgrade page](https://github.com/FerroHEALTH/FerroSMART/blob/ferrosmart-v0.26.1/website/book/src/operate/upgrades.md#to-0261):

1. Stop every replica.
2. Back up the database, the key files and the configuration. The backup is the
   only way back.
3. Start one replica of 0.26.1. It upgrades a database of 0.16.0 or later at its
   start. When that fails, the database is as it was.
4. When it is ready, start the others, and `ferrosmart-console` 0.26.1 with them.

The key files stay as they are. FerroSMART does not start on a database of
0.15.0 or older; the same page says how to create that one fresh.

**What is different afterwards**

People sign in once more. They are not asked again about an app whose consent
they remembered. Clients keep their secrets and keys, and you register none
again. A grant of an older release does not say whether one of the repaired
faults kept it alive, so the upgrade ends them all, with every login, launch and
code under way. The access log holds one `grant-revoked` record of it, with how
many ended and the reason `upgrade to 0.26.0`, the version the step was written
for. An access token issued before the stop stays valid until it expires
at a resource server that checks the signature alone: 5 minutes by default, and
one hour at most.

Somebody whose role was taken away loses the access at the app's next refresh,
while the provider answers. When the provider is silent or cannot be asked,
the access ends `role_access_lifetime` after the provider last confirmed the
role. Refreshes in between do not lengthen it. To shorten it, lower the
setting.

A scope you take off a client leaves its running access at the next refresh.

A UI of your own on the interaction API reads `servers` where an app's
`scopes` stood in the `manage` document.

To go back, stop every replica, restore the backup and run the previous release
on it. It does not start on an upgraded database, and the faults this release
repairs are back with it.

Known: a token that FerroBRIDGE exchanges for a person only reads, so
`[facade.consent]` of FerroBRIDGE needs another onward issuer (#1511).

### Added

- A release alone leads to a first sign-in. `compose.keycloak.yaml` is a file
  of the release and holds its realm and its example app, and
  `docker compose run --rm setup` makes every secret and the console's client
  document in a container, so the quickstart is the same on Linux, macOS and
  Windows and needs neither `openssl` nor the release binary. CI starts the
  quickstart from an empty folder with the files the release attaches (#1476).
- `ferrosmart client assertion` signs one client assertion with a private key
  file and prints it, so you can try a system client from a shell with no JOSE
  library. It reads no configuration and asks no server. The quickstart's
  `setup` makes the key and the document of the tutorial's first system
  (`FERROSMART_SETUP=first-system`) (#1477).
- `ferrosmart audit export --out <file>` writes the whole access log to a file,
  one FHIR `AuditEvent` a line. It reads the database as it is, so a site keeps
  the log of a release whose database has to be created fresh. The upgrade
  page has the steps (#1483).
- The book has a page on backup and restore: what to save, what is lost without
  it, and how to end the access an older backup brings back (#1488).

### Changed

- The console runs on laravel-rust 0.6.0 and `@ferrohealth/ui` 0.36.3 (#1496).
- The console believes `X-Forwarded-For` and `X-Forwarded-Proto` of a trusted
  proxy and no other forwarded header. A proxy that passes a client's
  `X-Forwarded-Host` along no longer lets the client choose the host of a
  redirect (#1496).
- Breaking: an upgrade keeps the database, and this one needs a stop. The first
  replica of 0.26.1 upgrades a database of 0.16.0 or later at its start.
  Clients with their secrets and keys, remembered consents, the signing keys'
  state and the access log stay. Every running access ends, and every login,
  launch and code under way, so people sign in once more. Stop every replica
  of the old release first and back up the database: 0.25.0 does not start on
  an upgraded one. A database of 0.15.0 or older is created fresh. The book's
  upgrade page has the steps ("To 0.26.1") (#1517).

### Fixed

- Connected apps shows everything an app may do (#1458): for each resource
  server the scopes of every live grant and every remembered consent, each with
  whether the app may read, change or delete. It showed one of them, without
  what the app may do with it. The `manage` document of the interaction API
  carries `servers` in place of an app's `scopes`; a UI of your own reads the
  new member.
- The last step of a launch lists the access it grants when the person is not
  asked about it, and says why: their organisation registered the app, or they
  allowed it before (#1459). The `consent` document of the interaction API
  carries that reason as `basis`.
- Connected apps says when a disconnected app's access ends (#1460): it gets no
  new access from that moment, and an access token it already holds works at a
  resource server that validates tokens itself until it expires, within
  `access_token_lifetime`. The page said that the access ends at once. The
  `manage` document carries the time as `access_token_lifetime`.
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
- The site, the README and the book say that the setups for Microsoft Entra ID
  and Okta are written from their documentation and not tried with a live
  tenant. The Keycloak section names the three secret files its overlay needs (#1473).
- The patient picker says when a record is inactive, and when it was merged
  into another one. A merged record cannot be chosen any more: the list names
  the record to use in its place and offers it. The interaction API carries
  `active`, `merged` and `merged_into` with each patient, and a patient index
  or a `fhirUser` lookup no longer takes a merged record for the person (#1474).
- `[ferrosmart.upstream.oidc.private_key_jwt] audience` names another audience
  for FerroSMART's client assertion, for a provider whose documentation demands
  one. The issuer stays the default (RFC 10070 §4). The Entra ID and Okta
  sections of the book give the value each vendor's page names, and the client
  secret as the way that needs no audience (#1475).
- A patient whose account names a record that was merged into another gets the
  record in use, when the FHIR server names it with `replaced-by` and it carries
  an identifier of the old one. The app's `patient` and `fhirUser` both name
  that record. Otherwise the patient keeps the old record, and the consent page
  says that it may not be complete; the interaction API carries it as
  `own_record_merged` (#1484).
- The console's image carries npm 12.2.3-r6, in which CVE-2026-144684
  (GHSA-67xj-gfww-g738, medium) is fixed (#1521). It is the one package that
  differs in its Node base.

### Security

Shipped with functional changes because: the repairs change the database schema and stand on changes `main` already holds, and no maintenance branch of 0.25.0 exists.

- A launch is a person's own only with themselves as its patient: only then do
  `patient/` scopes stand without a role (GHSA-r9px-4xqg-95gq). Anybody else,
  a representative included, holds a role that gives them (#1512).
- A code used twice ends the grant it opened with every token under it
  (GHSA-4mxh-8vxg-7mgc) (#1512).
- Disconnect ends all access of the app, and so do the withdrawal of a client's
  first-party mark and the disabling of a client (GHSA-xmfr-25h2-627m). A
  revocation waits for a refresh under way and ends what it left (#1512).
- Breaking: with more than one `[[ferrosmart.upstream]]`, each
  `[[ferrosmart.role]]` names the providers it counts from in `upstreams`, and
  each `fhir_user_lookup` its provider in `upstream`, or FerroSMART does not
  start (GHSA-45f6-7wp5-wgf2). A role or a number from any other provider counts for
  nothing. Identifiers are escaped in a search. A deployment with one
  provider changes no configuration for this (#1512).
- Lasting access ends with the role it rests on (GHSA-r3cj-62q9-276x). A refresh asks the
  person's OpenID Connect provider again. A role they lost takes its scopes with
  it, and the last role, the end of the login there, or an answer about another
  person ends the access with `invalid_grant` and a `refresh-ended` audit
  record. An answer that cannot be read or does not check gives no access and
  ends none: the refresh answers `server_error`. Where the provider cannot be
  asked (SAML 2.0, no refresh token) or gives no answer (unreachable, no answer
  or no turn to ask in ten seconds, a server error, `408`, `429`) the access
  ends `role_access_lifetime` after the provider last confirmed the roles, first
  at the login, `12h` by default. Each refresh that stands on silence
  leaves a `refresh-unanswered` audit record and is counted as `unanswered` in
  `GET /admin/overview`. A person with no role keeps the lifetimes they had. A
  trusted issuer's assertion is exchanged on such access within the same time (#1512).
- The number in an EUDI Wallet's PID is searched only in the identifier system
  of the country that issued it, and a country with none refuses the launch
  (GHSA-cqcm-vq3w-hxxj). A `fhir_user_lookup` for a wallet names a `system` that the
  wallet's `identifier_systems` gives a country, or FerroSMART does not start.
  Each country has a system of its own there (#1512).
- A scope taken off a client's registration leaves its running grants at their
  next refresh, for good, and a client that may hold no lasting access any more
  loses it there (GHSA-c5gv-9wwr-fqf4) (#1512).

## [0.26.0] - 2026-12-29

Tagged and never published: its release stopped at the vulnerability record,
and nothing of it was released. 0.26.1 holds everything that was in it.

## [0.25.0] - 2026-12-24

This release renews OpenSSL in the console's image, `ferrosmart-console`. The
image of FerroSMART itself holds no OpenSSL, and neither do the tarballs.

OpenSSL published three faults on 22 December 2026, all of low severity. Two
let a peer use up memory or processor time: one over DTLS, one through a
certificate that a program accepts although its check failed. The third writes
past a buffer when a program encodes about two gigabytes at once. In the
console's image only the process that draws the pages is linked to OpenSSL. It
listens on the loopback address without TLS, and we found no way to reach any
of the three through it.

Upgrade the console anyway, together with FerroSMART. A scanner may report the
three for the older image once its database lists them, and with this release
that is over. Take both images at 0.25.0; nothing needs to be configured. If
you apply client documents, read the first entry under Fixed before you start.

### Changed

- The console's image is built on a Node base of 22 December 2026 (#1432). Its
  OpenSSL is a build of the 4.0 branch that holds the three fixes, ahead of
  OpenSSL 4.0.5, which is due on 26 January 2027. Node.js stays at 26.15.1.

### Fixed

- A client's public key that FerroSMART cannot read is refused when the client
  is registered, by `ferrosmart client apply`, the admin API and dynamic
  registration (#1464). A key with a coordinate cut short was taken before, and
  every token request of that client was then refused as `invalid_client`. If
  `client apply` refuses a document it took until now, that client could not
  authenticate with the key: make the key's public half again.
- FerroSMART logs why it refuses a token request, at `warn` and by a fixed text
  that holds no value of the request (#1464).

## [0.24.0] - 2026-12-23

### Changed

- Caddy runs as an ordinary user without a capability in the HTTPS overlay
  (#1454). Its certificates live in a new volume, `caddy-state`, because the
  old one belongs to root. At the first start Caddy obtains them again; on
  localhost its CA is a new one, so export and trust its certificate again.
  Nothing reads the old volumes any more. One holds the private keys of the
  old certificates, so remove both once the new start works:
  `docker volume rm ferrosmart_caddy-data ferrosmart_caddy-roots`.
- The console's pages load only the components they draw (#1456). The first visit
  to the sign-in page loads 315 kB instead of 493 kB (zstd).

### Fixed

- After a logout Keycloak sends the person back, in the Keycloak example and the
  quickstart (#1452). The example realm registered no post-logout address for
  FerroSMART, so the way back was refused there.

## [0.23.0] - 2026-12-23

### Added

- A Caddy overlay of the quickstart, `compose.caddy.yaml` with its
  `Caddyfile`, serves FerroSMART and its console over HTTPS on one host
  name. Caddy is then the only service with a published port (#1442).

### Changed

- The console is on `@ferrohealth/ui` 0.34.10: a card's title is a heading for a screen reader, the group of the sidebar that holds the page opens on every visit, and a long title of a side sheet no longer runs under its close button. On a phone no line under a row ends in a separator, and an empty select keeps its contrast under the pointer. The book's list of the admin API's refusals names the ones of the access token, of a failed change and of an unreadable key set (#1438).
- **Breaking:** the console logs through the same log as FerroSMART. A line
  names the template of a route and no longer the path, and the log goes to
  standard output, as JSON in the image. `LOG_CHANNEL` and the framework's
  other channels are no longer read, and the `OTEL_*` variables no longer
  export traces, whose spans named the path. `LOG_LEVEL`, `RUST_LOG` and
  `LOG_FORMAT` keep their meaning (#1441).
- The console runs on laravel-rust 0.5.0 (#1441).
- The operator console shows more of what FerroSMART knows (#1446). The Apps
  list has a search and filters on kind, status and who registered the app.
  An app's Scopes tab names each scope in the words people see, with the
  roles that allow it. The Overview leads to registering an app and to every
  identity provider and signing key. "What's new" in Help lists the changes
  of the release, where it said they are in the changelog. A page that takes
  longer than half a second to load is drawn as loading.

### Fixed

- A refused app form takes you to the field that needs a change. It had stayed at the save button, below the field and the reason (#1438).
- Behind a proxy that ends TLS, a refused form in the console goes back to
  its own page over `https`. Name the proxy in the console's new
  `[server] trusted_proxies`. It is empty by default, and a forwarded header
  from any other address is ignored (#1442).
- The audit record of a call the console makes for a person can name the
  person's address, where it always named the console's (#1444). The console
  passes the address on in `X-Forwarded-For`. List the console in
  FerroSMART's `[server] trusted_proxies`, with
  `forwarded_header = "x-forwarded-for"`, for FerroSMART to believe it.
- The console's error pages name the time in the reader's own format, where
  they printed it with nanoseconds (#1446).
- The console's error line in the log carries the `request_id` of the request
  that failed (#1448).

## [0.22.0] - 2026-12-23

**Tell the clinicians who use the patient picker:** a search shows at most 20
patients. From 0.14.0 to 0.21.1 the page then said "20 patients found", so a
patient who was not listed could still be there. The encounters of a patient
were cut at 20 without a word since 0.1.0, and the patients assigned to a
person since 0.4.0. This release says when there are more. If you run your own
consent UI, show the new `more` and `assigned_more` of the interaction API
([Run your own consent UI](https://ferrosmart.eu/docs/integrate/consent-ui.html)).

### Changed

- The release's vulnerability scan says which database it read. It downloads the database from `ghcr.io/aquasecurity/trivy-db:2` first, prints when it was made and refuses one of more than 24 hours old, and the vulnerability record carries the date in `vulnerability_database`. The scan that gates the image tags and the weekly scan of the published images do the same (#1433).

### Fixed

- The patient picker says when a search, the patients assigned to the person or a patient's encounters have more than it shows, and asks for a narrower search. It named the 20 it shows as everything that was found. The interaction API answers `more` with the patients and the encounters of a challenge and `assigned_more` with its assigned patients, encounters are asked latest first (`_sort=-date`), and a failed search no longer leaves the result of the one before it on the page (#1425).
- The console's app form takes every redirect and sign-out address FerroSMART takes, a native app's own scheme such as `com.example.app:/callback` (RFC 8252 §7.1) included, and shows FerroSMART's refusal of any other on its field (#1426).
- An app that registered itself can be saved in the console. `PUT /register/{client_id}` takes `resources`, `launch_uri`, `upstreams` and `first_party` when they repeat the value it holds (RFC 7592 §2.2) and refuses a changed one, and an administrator can still save such an app after open registration is closed, within the scopes it holds. The form says which fields of such an app cannot be changed (#1427).
- When no role would grant what an app asks for, the page says that this server does not give the app that access. It had told the person they need a role that does not exist (#1428).
- An emptied key set address is sent as a removal, and FerroSMART's refusal shows on the field when the app needs a key set. The form had kept the old address and said it was saved. A refused registration names the metadata member it is about as `member` (#1429).

## [0.21.1] - 2026-12-23

### Fixed

- The consent page says when an app registered itself: that its name, logo and links are its own, and that no administrator has checked them. The page had not shown this since the console replaced FerroSMART's own pages. The sign-in chooser says as well that no administrator has checked such an app (#1424).

## [0.21.0] - 2026-12-22

### Changed

- FerroSMART builds on rustls 0.23.49 (#1411). A rustls server from that
  release picks the key exchange group by its own rank, whatever order the
  client lists: a post-quantum group first, then P-384, then X25519 and
  P-256. FerroSMART's listeners agree on X25519MLKEM768 with every client
  that offers it. Its clients still offer X25519MLKEM768 first, then X25519,
  P-256 and P-384, and agree on X25519MLKEM768 with every peer that supports
  it. With a classical peer the group is the peer's choice, P-384 from a
  rustls peer that supports it. `docs/post-quantum.md` states both.

### Fixed

- A form the console refuses goes back to its own page, also with a second tab open. The console answers `Referrer-Policy: no-referrer`, so its script names the page a visit leaves in the `Console-Page` header (`withConsolePage` of `@ferrohealth/ui` 0.34.6), and `ferrohealth-server` 0.17.2 reads it. The console went back to the last page its session saw in any tab (#1417).
- The operator console is built on `@ferrohealth/ui` 0.34.5, so its tables hold real data: a long name wraps, a date, a count or a badge stays on one line, and the header row stays in view while the page scrolls. A table wider than its place scrolls with its first column in view (#1418).

## [0.20.0] - 2026-12-21

### Added

- The console shows each identity provider with its documents read now,
  its apps and the claims it carries roles in, and each signing key with
  when it was published, signs and hands over, beside the public key set
  as FerroSMART serves it (#1300).
- `GET /admin/keys` says when each key was published, began and stopped
  signing, when the active key hands over to the next and when a retiring
  key stops being published, beside the rotation period (#1300).
- The console's Settings page shows the settings FerroSMART runs on: its
  login floor, token lifetimes, registration, consent words, sign-in pages
  and audit feed, each with where its value came from. `GET
  /admin/settings` answers them, with no secret (#1302).

### Changed

- The console takes `@ferrohealth/ui` 0.29.0: its plain tables fit a
  phone, writing their secondary columns under each row's first cell (#1300).

## [0.19.0] - 2026-12-21

### Added

- The console's People and Sessions and tokens pages, under People: every
  person FerroSMART holds with their identity provider, roles, login level,
  grants, consents and last authorization; and the live grants, access
  tokens, refresh token chains and provider sessions, one view at a time
  with how many each holds. A person's sheet shows the apps with access
  and the remembered consents, and revokes a grant, withdraws a consent or
  ends the person's sessions. The person travels in a request's body, never
  in an address (#1298).
- The console shows the scopes FerroSMART grants in the words people see
  for them, each scope's roles and apps, a preview of the consent page for
  an app, a role and a language, and the roles with the claims each
  identity provider carries them in (#1299).
- The admin API reads the scopes, the roles and the consent words:
  `GET /admin/scopes` answers each scope FerroSMART can grant in plain
  words, with the roles and clients that admit it and how many live grants
  hold it; `GET /admin/roles` answers each configured role with its scopes
  and the claims each provider reads roles from; and
  `GET /admin/clients/{client_id}/consent?role=` answers the scopes the
  consent page offers a person with that role (#1400).

### Changed

- The console takes `@ferrohealth/ui` 0.28.0 (#1298).

## [0.18.0] - 2026-12-21

### Added

- The console's EHR launches page, under Apps: the launches EHRs
  registered, each use and each refusal, read from the audit trail's
  launch records with the EHR, the app and the resource server each names,
  filtered by days and outcome. The admin audit read takes a
  comma-separated list of events, and each record it lists carries the
  details FerroSMART wrote into it (#1297).
- The admin API lists what FerroSMART holds across every person, a page
  at a time: `GET /admin/people`, `/admin/grants`, `/admin/access-tokens`,
  `/admin/refresh-tokens` and `/admin/sessions`, never a token, a hash or
  the provider's own subject for a person (#1387).

### Changed

- The console takes `@ferrohealth/ui` 0.26.0: on a phone the audit trail,
  an app's Grants and Activity views and the EHR launches write their
  secondary columns under each row's first cell or leave them out, so the
  tables no longer scroll sideways (#1388).
- The console takes `@ferrohealth/ui` 0.27.0: on a phone the primary
  action bar of a page lies after its last card, and a long word in a page
  title wraps inside the screen (#1391).

### Fixed

- On a phone the Apps list writes each app's kind and status under its
  name and leaves out who registered it and its live grants, so the table
  no longer scrolls sideways (#1396).

## [0.17.0] - 2026-12-21

The operator console completes the Apps pages: an app's keys, grants and
activity, and deleting an app behind an alert dialog.

### Added

- `GET /admin/clients/{client_id}/keys` answers the `kid`, `kty`, `alg`
  and `use` of each key of an asymmetric client's JWK Set, read when the
  request is answered through the cache the token endpoint reads it
  through. A set at a `jwks_uri` that cannot be read answers `502` with
  `jwks_unavailable`, never an empty set, and a client that registers no
  set answers `404` (#1374).
- The console's app page has Keys, Grants and Activity views: the app's
  public keys as FerroSMART reads them now, its live grants a page at a
  time with the person, the access and the scopes of each, and the audit
  trail's records of the app with a link to the full trail (#1374).
- The console deletes an app from the More menu of its page, behind an
  alert dialog that names what the delete ends and asks for the app's
  client ID, over its configuration endpoint (RFC 7592 §2.3) (#1375).

### Changed

- The console takes `@ferrohealth/ui` 0.25.0, which keeps the current tab of a page in view on a phone (#1374).

## [0.16.0] - 2026-12-21

The operator console gains the audit trail and the Apps pages: the list,
an app's page, and one form that registers and edits an app.

### Added

- `GET /admin/audit` answers the audit records that match the filters of
  `GET /audit`, newest first, paged by position with how many match, each
  with its app's name; `GET /admin/audit/{id}` answers one record with its
  `AuditEvent` and whether the Audit Record Repository took or refused it.
  Every read is itself recorded as DICOM Audit Log Used. The console's
  Audit trail page lists the records, filtered by days, event, outcome and
  app, and an event's page shows what happened, where the request came from
  and where the record went (#1301).
- `GET /admin/clients` lists each client with `live_grants`, how many of
  its grants still hold a live token, and `registered_at` and `changed_at`.
  The console's Apps page lists the registered apps with their kind, who
  registered them, their live grants and their status, and an app's page
  shows its registration and scope ceiling. An operator disables or enables
  an app there, and issues an app that authenticates with a client secret
  a new one, shown once (#1372).
- The console registers an app and edits one through one form over the
  registration endpoint (RFC 7591, RFC 7592). The form shows FerroSMART's
  refusal on the field it names, keeps every member it does not show, and
  shows an issued client secret once. An app's page gains the Redirects
  and launch and the Scopes views (#1373).

### Changed

- The console takes `@ferrohealth/ui` 0.24.0, which writes English dates
  day-month-year ("30 Dec 2026", "Today 13:58"), puts the overview chart's
  period toggle under its title on a phone, and lets a table show an
  optional column from the start (#1301, #1372).
- `GET {issuer}/audit` records each read as DICOM Audit Log Used before it
  answers, naming the reading client and the filters it asked for, as the
  admin reads of the audit trail do; a read whose record cannot be kept
  answers `500` and no record (#1376).

## [0.15.0] - 2026-12-20

### Added

- The console is the operator console too: an operator signs in at
  FerroSMART with `user/admin` through `ferrohealth-session` and gets the
  overview of sign-ins, live grants, tokens and refusals, the identity
  providers that need attention, the tokens issued over 24 hours, 7 days or
  30 days, and the signing keys, with Profile, Help and Preferences (#1293).
- `GET /admin/clients/{client_id}/grants` answers one app's live grants,
  newest first, each naming the person's subject, and how many consents
  people remembered for it. The person's grant read and this one share the
  OpenAPI schema `Grant`, which now names the person's `sub` (#1296).
- The Keycloak example and the quickstart's Keycloak overlay sign an operator
  in to the console: Keycloak's role `ferrosmart-operator`, held by the user
  `operator`, maps to `user/admin`, and the console's client document
  carries the `authorization_code` grant, its redirect URIs and `user/admin`
  in its ceiling. The Keycloak lane and the quickstart lane sign the operator
  in and read the overview, and the lane checks that the clinician gets the
  forbidden page (#1363).

## [0.14.2] - 2026-12-20

This release publishes 0.14.1, whose release stopped at its vulnerability
record before anything was published, with the console image on a base
that scans clean.

### Fixed

- The console image is built on Chainguard's Node.js image (Wolfi), which
  scans clean when pinned. Its distroless Debian 13 base carried glibc and GCC
  runtime findings that Debian does not fix. The SSR server's entrypoint is
  `/usr/bin/node /app/bootstrap/ssr/app.js` (#1361).

## [0.14.1] - 2026-12-20

This release publishes what 0.14.0 holds, whose release stopped before
anything was published, with two additions: the admin API answers the
operator console's overview counts, and an operator signs in for
FerroSMART's own issuer to call the admin API. Read the 0.14.0 notes
before you upgrade from 0.13.0: `[ferrosmart.interaction]` is required.

### Added

- `GET /admin/overview` answers what the operator console's overview counts,
  from the store in one call: the registered and disabled clients, the
  people holding a live grant, the live grants and those kept after
  sign-out, the sign-ins, tokens issued and token requests refused in the
  last 24 hours beside the same 24 hours a week before, the EHR launches of
  the last 24 hours, and the tokens issued per hour, per four hours and per
  day over the last day, week and 30 days. The answer holds counts and
  times alone (#1294).
- An authorization request may name FerroSMART's own issuer as `aud` (or
  `resource`), with or without its closing slash, so an operator who signs
  in at the console gets an access token for the admin API with their own
  `user/admin` (#1356).

## [0.14.0] - 2026-12-20

This release moves every page a person decides on into the console,
`ghcr.io/ferrohealth/ferrosmart-console`, which ships beside the server as
its own image and works with scripts off. FerroSMART no longer draws pages
of its own, so `[ferrosmart.interaction]` is required: point its `url` at
the console before you upgrade. A person holding `user/admin` through a
role reaches the admin API with their own token.

### Added

- `app/ferrosmart-console`, FerroSMART's pages as a Laravel for Rust
  application with React, run as the interaction UI of 13.34. It draws the
  sign-in chooser of a `login` challenge, the logout confirmation, the
  signed-out page, the page of a lapsed request and the error pages,
  including the no-access page with the roles that would grant a scope.
  Every answer is `no-store`, refuses framing and carries a nonce CSP whose
  `form-action` admits FerroSMART (#1285).
- The console's consent page for a `consent` challenge: the app with its
  logo, the person, each resource scope in plain words with a box to untick,
  the scopes every login shares behind a disclosure, how long the access
  lasts and the remember switch. Allow posts the kept scopes, Deny rejects,
  and a refused choice redraws the page with the challenge live. The app's
  `https` logo origin joins `img-src` on the page that draws it (#1286).
- The console's step-up page: a login short of the level of assurance its
  request needs shows the level reached beside the level needed and offers
  the providers that reach it; Cancel tells the app the login was too weak.
  The consent page shows each scope's operations beside it (#1286).
- The console's launch picker for a `consent` challenge that needs context:
  the purpose of use first where the server lists several, then the patient
  by name or identifier, from the patients chosen lately or those assigned
  to the person, then the patient's encounter, and the decision with the
  patient named above it. Each patient shows name, birth date and sex; the
  identifier stays masked until the person reveals it, and the console logs
  each reveal. A patient the person may not choose redraws the picker with
  the challenge live (#1287).
- The `consent` challenge carries `search_by`, what a patients search may
  name: `name` and `identifier` at a FHIR server, `identifier` alone at an
  openEHR server without a pairing (#1287).
- The console draws the connected apps page of a management visit: each app
  with what it reaches in words and how long it stays connected, Disconnect
  behind a confirmation, Forget for the recent patients, the person's
  identifier with a copy button, and Done, which ends the visit. The
  `manage` challenge words each app's scopes in the visit's language (#1288).
- The console draws the EUDI Wallet sign-in once the person chose the
  wallet: what the wallet is asked for, the button that opens it on this
  device through FerroSMART's `/wallet` page or the wallet link, and the
  presentation's state, read again until the wallet presented. The `login`
  challenge's presentation names the `/wallet` page and the claims asked
  for (#1289).
- The console pins `@ferrohealth/ui` 0.16.0: the consent and the launch
  picker draw in the wide card with the steps in one row above it, and the
  sign-in pages in the medium card (#1289).
- The console's `/stayed` page, where a logout the person declined ends (#1291).
- A person whose `[[ferrosmart.role]]` grants `user/admin` reaches the admin API with their own access token. Every admin change is recorded naming that person by their `sub` and the client they act through, and a token issued to a client alone keeps no `user/` scope at the guard (#1292).
- A login short of the level of assurance its request needs is offered a
  stronger provider before the request is refused: with an external UI,
  FerroSMART hands it a `login` challenge whose `step_up` names the level
  reached and the level needed, listing only the providers that reach it.
  A reject of that challenge sends the app the refusal of the check
  (`access_denied` or `unmet_authentication_requirements`) (#1305).
- The `logout` challenge carries `apps`: for a person an ID Token hint names, each app with live access to their data, by `client_id` and `client_name`, with `stops`, whether the logout ends all of its access. The console's logout confirmation lists them with "Stops now" or "Keeps working while you are away", and names the app that asked (#1306).
- The release builds the console beside the server: an attested
  `ferrosmart-console` tarball per target, with its pages and SBOMs, and the
  distroless image `ghcr.io/ferrohealth/ferrosmart-console`, scanned before
  it is tagged and every week after (#1318).
- The quickstart (`compose.yaml`) runs the console image beside FerroSMART as
  its interaction UI on port 8081, with the console's `private_key_jwt` client
  applied from a client document that carries the public half of its key.
  The Keycloak and ZITADEL overlays run it in their shared network namespace (#1318).
- The consent challenge of the interaction API carries `fhir_user_unknown`,
  true when the app asked for `fhirUser` and FerroSMART knows no single FHIR
  record for the person, and the console's consent page tells the person, as
  the built-in page does (#1323).
- The consent challenge of the interaction API carries `remembered_scopes`,
  the offered scopes a remembered consent holds, and the console's consent
  page starts from them when the person is asked again, as for an app whose
  redirect URI does not prove its identity (#1326).
- The console renders its pages on the server: the console image runs on
  distroless Node.js and, as a second container, the Inertia SSR server on
  `127.0.0.1:13714`, and the quickstart runs it as `ferrosmart-console-ssr`.
  Every decision form carries its `method`, `action` and CSRF token, and the
  console answers a plain form post with a `303 See Other` (RFC 9110
  §15.4.4, RFC 9700 §4.12), so a browser that runs no script can sign in,
  allow or deny, and log out (#1341).
- A browser that runs no script posts the account a person picks on the
  sign-in and step-up pages, and the scopes a person leaves ticked and the
  remember choice on the consent page: each box and the switch is a field
  of the Allow form. Disconnect on the connected apps page asks in the
  app's row and disconnects through a plain form post (#1342).

### Changed

- `ferrosmart --help` wraps its text at the terminal's width, at most 100
  columns when the width is unknown, and the book's command-line reference
  is wrapped at 100 columns (#1280).
- With `[ferrosmart.interaction]` set, a fault with no live authorization request, a fault whose `error` challenge cannot be stored and every fault at `/interaction/return` send the browser with a `303` to the UI's error page, `error` beside the UI's `url`, with the fault's code alone as `code`, in place of FerroSMART's built-in page (#1290).
- `[ferrosmart.interaction]` is required, and FerroSMART refuses to start without it: the console, or a UI of the deployment's own, draws every screen a person decides on. A logout ends on the UI's `signed-out` page, or on its `stayed` page when the person declines, and a logout request that does not check goes to the UI's error page as `bad_request` (#1291).
- The console takes `@ferrohealth/ui` 0.21.0, whose choice controls draw their checked state on the consent page with scripts off (#1292).
- `[ferrosmart.interaction] url` takes the issuer's rule: `https`, or plain
  `http` on a loopback host, with no query and no fragment (#1318).
- The console's connected apps page is an open page: a header with
  FerroSMART, the organisation and the language, and the apps in a 720 px
  column, on `@ferrohealth/ui` 0.18.0 (#1320).
- The console builds on `@ferrohealth/ui` 0.20.0, and the patient picker sends the last characters of an identifier as `last`, which the masked identifier draws after its mask (#1345).

### Removed

- FerroSMART's own consent, patient picker, encounter picker, EHR picker, chooser, management, logout and error pages, with the form posts to `/consent`, `/picker`, `/manage`, `/login` and `/logout/confirm`, the FerroUI assets they loaded and their locales. The SAML HTTP-POST form and the EUDI Wallet page stay, as plain HTML (#1291).
- The dispatched capture of the book's screenshots of those pages (`screenshots.yml`) and the Chrome for Testing it installed (#1291).

### Fixed

- A resource base is compared as a URL (RFC 3986 §6.2.2 and §6.2.3) wherever a
  request names one: `aud` and `resource` at the authorization endpoint, the
  token endpoint's grants and the launch registration, and a client's
  `resources`. A base without a path is named with or without its closing
  slash, as a client library that parses the URL sends it, and the token's
  `aud` is the base as configured. Two tables naming one URL are refused (#1272).
- The connected apps page shows each app's note and scope words in full, in a wider column, with Disconnect beside the app on every screen size (#1312).
- The token endpoint takes FerroSMART's own issuer as a `resource` with or
  without its closing slash (RFC 3986 §6.2.3), so a client whose library writes
  the issuer as a parsed URL, as the console's does, gets its token (#1335).
- The connected apps page keeps a gap between an app's name and its status
  badge (#1349).

## [0.13.0] - 2026-12-16

This release lets a professional's token for an openEHR API be exchanged
for a token at the CDR that API reads, sets the response compression level,
and builds with Rust 1.100.1. No configuration changes are needed: both new
keys are optional.

### Added

- `[server] compression_level`, the level gzip and Brotli compress a
  response at, 1 (fastest) to 9 (smallest), 3 by default
  (`ferrohealth-server` 0.17.0). Responses were compressed at gzip 6 and
  Brotli 4 before; a level outside 1 to 9 is refused at startup (#1242).
- An openEHR `[[ferrosmart.resource]]` can name `onward_resources`, other
  openEHR bases a professional's token for it is exchanged for (RFC 8693).
  A server that serves an openEHR API, such as FerroTASK, then reads its
  CDR as the professional: the issued token keeps the subject token's
  `sub`, its scopes stay within the subject token's and the exchange
  ceiling, and it never outlives the subject token. A target the base does
  not name onward is `invalid_target` (#1266).

### Changed

- FerroSMART builds with Rust 1.100.1 and declares Rust 1.99 as its minimum
  supported version; it was 1.98. `ferrosmart config check` exits with the
  code the shared configuration check returns, and the ZITADEL example
  builds its Actions v2 target on `rust:1.100.1-trixie` (#1241).

## [0.12.2] - 2026-12-12

This release puts X25519 first again in the key exchange of every client
FerroSMART builds over the rustls defaults, accepts PostgreSQL 18 as well as
19, and moves the server to `ihe-atna` and `ehds-logging` 0.48.0. No
configuration changes.

### Changed

- FerroSMART runs on `ferrohealth-server` 0.16.4 and `ferrohealth-config`
  0.5.3, which change nothing it does, and its key exchange tests run
  against the family's test peer from `ferrohealth-server` instead of a copy
  of their own (#1200).
- FerroSMART runs on PostgreSQL 18 as well as 19 and refuses a server older
  than 18 at start instead of older than 19. PostgreSQL 19 stays the default
  of the quickstart and the test suite; CI runs the store cases on both (#1211).
- The server builds on `ihe-atna` and `ehds-logging` 0.48.0, the FerroAUDIT
  release on the `openehr-*` 0.14 line, the line the products move to with
  it (#1222).

### Fixed

- A client FerroSMART builds over the rustls defaults, reqwest's default
  client included, falls back to X25519 again with a peer that lacks
  X25519MLKEM768, where rustls 0.23.48 made it agree on P-384. FerroSMART
  takes `ferrohealth-server` 0.16.5, whose `run::Run` installs the family
  provider as the rustls process default, and `ferrohealth-telemetry` 0.6.4 (#1210).

## [0.12.1] - 2026-12-09

This release fixes RUSTSEC-2026-0649 and RUSTSEC-2026-0650 in `serde_json`,
which could let a crafted request body, upstream document or wallet
disclosure stop the server, and reads an unverified token's issuer through a
typed reader. It also adds the token exchange of a trusted assertion
issuer's assertion of a professional, off unless configured. No existing
configuration changes.

### Added

- The token exchange takes a trusted assertion issuer's signed assertion
  of a professional as its `subject_token` (`urn:ietf:params:oauth:token-type:jwt`),
  off unless a `[[ferrosmart.assertion_issuer]]` names the client, its
  openEHR `audiences`, its scope ceiling (read-only by default), its
  allowed `subjects` and its `max_assertion_lifetime` (at most five
  minutes). The assertion (`typ` `user-assertion+jwt`) must be signed
  with an algorithm a client assertion may use (RS384, ES384, PS256,
  ES256, EdDSA or ML-DSA by an `AKP` key, RFC 9964), verify with the
  client's registered keys, name the token endpoint as `aud`, carry
  a `jti` used once and a `sub` inside the issuer's subjects who holds a
  live grant of their own as a `Practitioner` or `PractitionerRole`;
  patients and proxies are never exchanged. The issued token names the
  subject, carries an RFC 8693 `act` naming the issuer, grants no scope
  beyond the issuer's and the client's ceilings, carries no refresh token
  and never outlives the assertion. Every exchange is logged without
  token content (#1190).

### Changed

- The build takes `serde` 1.0.230, off the yanked 1.0.229. No configuration or behaviour changes (#1178).

### Security

Shipped with functional changes because: `main` keeps no maintenance branch
for 0.12.0, and the two other changes are already merged on it. The `serde`
move off the yanked 1.0.229 changes no call, configuration or behaviour, and
the trusted assertion issuer exchange stays off unless a
`[[ferrosmart.assertion_issuer]]` is configured, so an operator who
configures none takes the security fixes with no change of behaviour.

- ferrosmart takes `serde_json` 1.0.157, which fixes RUSTSEC-2026-0649 and
  RUSTSEC-2026-0650 (`security/vex/serde-json.openvex.json`). Through
  1.0.156, with the `raw_value` feature compiled in, a `RawValue` read from a
  `Map` was not validated as one JSON value, and an input that nests the
  `$serde_json::private::RawValue` key bypassed the nesting limit of 128, so
  reading it into a `Value` could overflow the stack and abort the server.
  Request bodies, upstream documents and wallet disclosures reach that read,
  so 0.12.0 and the earlier releases are judged affected (#1164).
- The token endpoint reads a `client_assertion`'s `iss`, and the launch
  route a launch JWT's `iss`, through `ferrohealth-smart`'s typed reader,
  before the signature is checked, never the whole payload into a
  `serde_json::Value`, and takes `jku` from the typed header; a `jku` that is
  no string is refused (`security/vex/serde-json.openvex.json`) (#1166).

## [0.12.0] - 2026-12-06

This release breaks configurations that 0.11.1 accepted. FerroSMART now
connects to PostgreSQL on another host only over verified TLS, and refuses
to start with a database URL that does not ask for it. Before you upgrade,
check `[ferrosmart.database] url` (or the file `url_file` names). A URL to a
host other than loopback or a Unix socket needs `sslmode=verify-full` and an
`sslrootcert` naming the CA that signed the database's certificate, and the
database must serve TLS. If you run the quickstart, write
`secrets/database_url` again with the URL its comments give. The
quickstart and the ZITADEL example run their databases on TLS 1.3.

### Changed

- Breaking: FerroSMART refuses at start a database URL to a host on the network whose
  `sslmode` is short of `verify-full`, `require` included, naming the key
  and the mode (PostgreSQL 19 documentation, section 32.19.1); a loopback
  host and a Unix socket take any mode. The new
  `[ferrosmart.database] unverified_transport` accepts a weaker mode and
  logs a warning at every start. The quickstart and the ZITADEL example
  run PostgreSQL with TLS 1.3 alone under a development CA a one-shot
  service makes, and connect with `sslmode=verify-full`; an existing
  quickstart writes its `secrets/database_url` again with the URL the
  file's comments now give (#1127).

## [0.11.1] - 2026-12-06

Every screen of an authorization, a logout and the management page can now
run in an integrator's own UI: the consent, the choice of identity provider
(the EUDI Wallet login included), the launch context, the fault pages, the
logout confirmation and the management visit, each through a challenge the
UI's back end reads and answers. An upstream OpenID Provider, the EUDI
Wallet's SD-JWT VC and the list of PID providers may sign with ML-DSA
(RFC 9964), and the wallet verifier holds a certificate path to RFC 5280's
keyUsage and path length rules. FerroSMART moves to ferrohealth-server
0.16.3 and `fhir-types` 0.8.2.

### Added

- An upstream OpenID Provider may sign its ID Tokens with ML-DSA-44,
  ML-DSA-65 or ML-DSA-87 (RFC 9964): FerroSMART verifies them by the
  provider's `AKP` key beside RS256 to PS512, ES256, ES384 and EdDSA, and
  the post-quantum inventory counts the ML-DSA upstream ID Token as safe (#1109).
- The EUDI Wallet verifier accepts an SD-JWT VC, its Key Binding JWT and
  its Token Status List signed with ML-DSA-44, ML-DSA-65 or ML-DSA-87
  (RFC 9964). It verifies the issuer's ML-DSA certificate path to the
  anchor with the same checks as an ECDSA path (RFC 9881), and it lists
  the ML-DSA parameter sets beside ES256 in `vp_formats_supported`. An mdoc
  stays ES256 or ESP256 (#1111).
- A list of PID providers signed by an ML-DSA certificate verifies when its
  JAdES `alg` names the certificate's parameter set (RFC 9964, ETSI TS 119
  312 V2.1.1 Table A.3) (#1112).
- The consent step can run in an integrator's own UI. With
  `[ferrosmart.interaction]` (`url`, `client_id`) FerroSMART sends the
  browser to the UI with a challenge instead of drawing its consent page.
  The UI's back end, an administrator's `private_key_jwt` client holding
  `system/interaction`, reads `GET {issuer}/interaction/challenges/{c}` (the
  app, the person's name, the `aud`, the offered scopes in the request's
  `ui_locales`, `remembered`, `remember_allowed`, `prompt` and
  `consent_text`), then posts `.../accept` with the kept `scope` and
  `remember`, or `.../reject`, and sends the browser to the `redirect_to`
  it gets back. `GET {issuer}/interaction/return` checks the one-use
  verifier and the request cookie before the code is issued. A scope
  outside the offer is `invalid_scope`, a `remember` for an app that
  registered itself is `invalid_request`, and an unknown, expired or used
  challenge is one `404`. The audit records `interaction-accepted`,
  `interaction-rejected` and `interaction-refused` name the person and the
  UI's client, and the code's `authorization-code` record names it as
  `interaction_client`. The OpenAPI document and the book's new page "Run
  your own consent UI" describe the API (#825).
- An external UI now also chooses the identity provider a person logs in
  at. Where FerroSMART would draw its chooser, it sends the browser to the
  UI with a `login` challenge listing the providers the app may use, the
  request's `login_hint` and `ui_locales`; `POST
  {issuer}/interaction/challenges/{c}/login` with `upstream` answers
  `redirect_to`, and the return checks the request cookie before that
  provider's login begins. A provider the app may not use is
  `400 invalid_request`, recorded as `interaction-refused` (#826).
- FerroSMART reads an authorization request's `login_hint` and passes it to
  an OpenID Connect upstream login (OpenID Connect Core 1.0 §3.1.2.1). A
  SAML 2.0 or EUDI Wallet login does not receive it, and it never names the
  person or skips a login (#826).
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
  recorded as `interaction-refused` (#827).
- With an external UI, a fault that ends an authorization request in the
  browser goes to the UI as an `error` challenge in place of FerroSMART's
  fault page: the fault's code and the app, and when no role grants a
  scope, the roles that would and a `redirect_to` that returns
  `access_denied` to the app. A fault with no live request in the browser
  keeps the built-in page (#828).
- With an external UI, the confirmation of a logout at `{issuer}/logout`
  goes to the UI as a `logout` challenge after FerroSMART's checks: accept
  ends the person's `online_access` grants and goes on to the upstream
  logout, reject keeps them. Each decision is recorded, and the return
  checks the logout cookie before the verifier is used (#828).
- With an external UI, `{issuer}/manage` logs the person in and hands the
  UI a `manage` challenge bound to them: their apps and recent patients,
  `POST .../disconnect` and `POST .../forget` with the records of the
  built-in page, and `POST .../done` to end the visit. An app that holds
  nothing of the person's is `403 access_denied`. With this, every screen
  of an authorization, logout and the management page can run in the
  integrator's own UI (#828).
- With an external UI, the management visit's choice of an identity
  provider is a `login` challenge too: its `client` is `null`, and it
  offers every provider `/manage` offers. The return checks the request
  cookie before the chosen provider's login begins (#1100).
- An external UI can offer the EUDI Wallet login. Choosing the wallet in
  the `login` challenge answers the link that invokes the wallet on the
  same device (and FerroSMART's Digital Credentials API page where the
  entry offers it) in place of `redirect_to`; the challenge reports the
  presentation as `waiting` or `presented`, and the wallet's way back is
  checked against the request cookie. The presentation checks are
  unchanged. No QR code or cross-device flow is offered for a remote login
  (HAIP 1.0 §5.1; OpenID4VP 1.0 §14.2) (#833).

### Changed

- FerroSMART's tests build on `fhir-types` 0.7 and `ferrobridge-validator`
  0.30; nothing FerroSMART answers changes (#1076).
- FerroSMART moves to ferrohealth-server 0.16: a request the server stack
  refuses (a body over `body_limit` or one that did not arrive in time, a
  handler past `request_timeout`, a caller over `caller_rate`) is answered
  with RFC 9457 problem details (`application/problem+json`, an
  `about:blank` problem with the refusal's reason as its `detail` and the
  request id as a `urn:uuid:` `instance`), where the body was the reason as
  plain text. The audit feed builds on ihe-atna and ehds-logging 0.40.0, on
  `fhir-types` 0.8, and the tests on `ferrobridge-validator` 0.31, which
  pins `fhir-types` 0.7; nothing the feed sends changes (#1082).
- FerroSMART moves to ferrohealth-server 0.16.1, and its tests to
  `fhir-types` 0.8.2 and `ferrobridge-validator` 0.33, so the build holds
  one `fhir-types`; nothing FerroSMART answers changes (#1107).
- FerroSMART moves to ferrohealth-server 0.16.2: the revocation check asks
  CRL and OCSP sources over TLS 1.3 alone unless `min_version` is lowered,
  with X25519MLKEM768 first, and `healthcheck` speaks the versions its
  listener speaks. The post-quantum inventory lists the revocation sources (#1120).
- FerroSMART moves to ferrohealth-server 0.16.3, which drops the extra
  allocation per request that 0.16.2 added and keeps its TLS 1.3 revocation
  and healthcheck fixes (#1122).

### Fixed

- The EUDI Wallet verifier refuses an issuer's or a status list signer's
  certificate path in which a certificate authority's keyUsage leaves out
  `keyCertSign`, or which is longer than a `pathLenConstraint` admits
  (RFC 5280 §4.2.1.3, §4.2.1.9). ECDSA and ML-DSA paths are held alike (#1115).

## [0.11.0] - 2026-12-02

Mutual-TLS client authentication compares the certificate's subject DN and
subject alternative names by the rules of RFC 5280 §7, the revocation
endpoint refuses another client's token with `invalid_grant`, and a client
JWK Set holding any private member is refused. On ferrohealth-server 0.15, a
handler past `request_timeout` is answered `503` and a panic with RFC 9457
problem details.

### Changed

- FerroSMART builds on jiff 1.0 and on `ehds-logging` and `ihe-atna`
  0.34.0. Each access record now carries the regulatory metadata (empty, as
  FerroSMART states no legal basis, controller or processor), the audit
  lane reads the repository's answer body beside its status, and a
  token's `jti` is recorded as the access token the user presented (#1030).
- FerroSMART moves to ferrohealth-server 0.15: a request whose handler is
  still running at `request_timeout` is answered `503 Service Unavailable`,
  where it was answered `408`, which RFC 9110 §15.5.9 keeps for a request
  whose body did not arrive in time; a client that repeated a timed-out
  write on `408` sees `503` now. A handler panic is answered with RFC 9457
  problem details (`application/problem+json`). The audit feed forwarder
  honours a repository's `Retry-After` (ihe-atna 0.38.1, ehds-logging
  0.38.1) (#1069).

### Fixed

- A client whose JWK Set, registered by value, holds any member of a
  private key (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k` or `priv`) is
  refused when it is loaded or registered, with an error that names the
  client, the key and the member, never its value. Only `d` and `priv` were
  refused before, so an RSA key that kept its other private members was
  stored and failed only when FerroSMART read it to verify an assertion (#1046).
- The revocation endpoint refuses a token issued to another client with
  `invalid_grant`, the code RFC 6749 §5.2 names for a grant "issued to
  another client" and RFC 7009 §2.2.1 answers by; it answered
  `unauthorized_client` (#1054).
- A `tls_client_auth` client's subject alternative name is compared as
  RFC 5280 §7 says, with RFC 9549's updates: an `rfc822Name` matches with
  its host-part in any case and its local-part exact (§7.5.1), and a
  `uniformResourceIdentifier` matches once its scheme and host are in lower
  case and its percent-encodings, dot-segments, default port and empty
  path are normalized (§7.4, RFC 3987 §5.3). Both were compared byte for
  byte. RFC 5280, RFC 9549, RFC 3987, RFC 4516 and RFC 959 are vendored
  under `docs/specs/rfc/` (#1055).
- A `tls_client_auth` client's registered subject DN is compared with the
  certificate's subject by `distinguishedNameMatch` (RFC 8705 §2.1, RFC
  4517 §4.2.15), each value prepared by the LDAP StringPrep of RFC 4518 and
  matched by `caseIgnoreMatch`, as RFC 5280 §7.1 requires: a difference in
  case or in insignificant spaces no longer refuses the client, and the
  AVAs of a multi-valued RDN match in any order. The values were compared
  byte for byte. RFC 4512, RFC 4514, RFC 4517 and RFC 4518 are vendored
  under `docs/specs/rfc/` (#1063).

## [0.10.0] - 2026-11-28

The UserInfo Endpoint, ML-DSA where FerroSMART chooses the algorithm, the
FAPI 2.0 Security Profile's client rules with mutual-TLS client
authentication and the DPoP-bound code, and a kept refresh token for a
confidential client with sender-constrained tokens. A secret that verified
is cached for a minute, so introspection by HTTP Basic skips the key
derivation. `trust_roots_file` endpoints are cleared for revocation
(`ferrohealth-server` 0.14).

### Added

- The UserInfo Endpoint, `GET` and `POST {issuer}/userinfo`, listed as
  `userinfo_endpoint` in both discovery documents (OpenID Connect Core 1.0
  §5.3, Discovery 1.0 §3): an access token issued under a person's grant
  with `openid`, as `Bearer` or, when bound, under `DPoP` with its proof
  and over its certificate, answers `sub`, `fhirUser` and the standard
  claims its scope passes on, the claims of the ID Token issued with it. A
  refusal is the RFC 6750 §3 challenge (#933).
- After an upstream login, FerroSMART asks the provider's UserInfo
  Endpoint when its metadata names one, refuses the login when the answer's
  `sub` is not the ID Token's (§5.3.2), and lets its claims complete the ID
  Token's (#933).
- `[[ferrosmart.resource]] access_token_signing_alg`: the access tokens for
  a resource server are signed with the algorithm it verifies, `RS256` by
  default and `ML-DSA-65` for one on `ferrohealth-smart` (RFC 9964); a
  value no key of `[ferrosmart.keys]` signs is refused at start (#935).
- `DPoP` proofs signed with ML-DSA-44, ML-DSA-65 or ML-DSA-87 by their
  `AKP` key are accepted and listed in `dpop_signing_alg_values_supported`
  (RFC 9449 §5.1) (#935).
- `[ferrosmart.backend] algorithm` takes `ML-DSA-44`, `ML-DSA-65` and
  `ML-DSA-87`, which FerroSMART's own token endpoint lists (#935).
- `ferrosmart key generate --out <file>` writes a fresh ML-DSA private key
  (`--algorithm` `ML-DSA-44`, `ML-DSA-65` by default, or `ML-DSA-87`) as
  PKCS#8 PEM (RFC 9881 §6) to a new file readable by its owner alone, so no
  OpenSSL with ML-DSA key generation is needed (#961).
- `private_key_jwt` client assertions and signed launches signed PS256,
  ES256 or `EdDSA` (FAPI 2.0 Security Profile §5.4.1; RFC 7518, RFC 8037),
  beside RS384, ES384 and ML-DSA, listed in
  `token_endpoint_auth_signing_alg_values_supported`. A client's JWK Set
  may hold an Ed25519 `OKP` key (#966).
- `[ferrosmart.keys]` signs `ES256` with a P-256 key, `EdDSA` with an
  Ed25519 key and `PS256` with the RSA keys `ps256_private_key_files`
  names; a client's `id_token_signed_response_alg` may name each, and a
  resource server's `access_token_signing_alg` too (#966).
- The discovery documents of a server with a login name
  `authorization_response_iss_parameter_supported: true` (RFC 9207 §3), as
  every authorization response already carries `iss` (#966).
- Mutual-TLS client authentication (RFC 8705 §2): a client registers
  `tls_client_auth` with one certificate subject
  (`tls_client_auth_subject_dn`, `tls_client_auth_san_dns`,
  `tls_client_auth_san_uri`, `tls_client_auth_san_ip` or
  `tls_client_auth_san_email`), or `self_signed_tls_client_auth` with its
  certificate in its JWK Set, and the token, PAR, introspection and
  revocation endpoints authenticate it by the connection's certificate. The
  metadata lists both methods when `[server.tls]` asks for a client
  certificate (#967).
- The authorization code is bound to a DPoP key (RFC 9449 §10): by the
  `dpop_jkt` authorization request parameter, or by a DPoP header on the
  pushed authorization request, whose `dpop_jkt` must then name the same
  key. A bound code is redeemed only with a DPoP proof of that key (#972).

### Changed

- A confidential client whose tokens are sender-constrained, by a DPoP proof
  or by its certificate, keeps its refresh token: a refresh starts its idle
  time again and answers no new `refresh_token`, and the audit records
  `refresh-kept` (FAPI 2.0 Security Profile §5.3.2.1 and its Note 1). A
  public client, and a confidential client that binds nothing, still rotate,
  with the repeat window and reuse detection as before. The OpenID Foundation
  suite's FAPI refresh module now passes in both FAPI plans (#1014).
- A confidential symmetric client's secret that verified admits it for 60
  seconds with no Argon2id derivation, so a resource server that introspects
  by HTTP Basic no longer pays the derivation on every request. Only an HMAC
  of what verified is kept, never the secret and never a secret that failed,
  in `ferrohealth-smart`'s bounded verified-credential cache, one per client;
  a client whose stored secret changes starts with an empty cache (#1017).
- The grant keeps the standard claims its scope passes on, which the
  UserInfo Endpoint answers; `authorization_grant` gains `person_claims`
  in its baseline (#933).
- The PID mapping holds every data identifier of the PID Rulebook 1.7,
  the version `docs/VERSIONS.md` pins (#932): `email_address` reaches the
  ID Token's `email` from either format, `birth_date` reaches `birthdate`
  only as a full date `YYYY-MM-DD`, `issuing_country` names the
  identifier's system, and every other identifier, the mandatory
  `issuing_authority` among them, is not asked for, with its reason in
  `conformance/pid-attributes.tsv`. The README badge counts the data
  identifiers handled over all 27 of the Rulebook (#934).
- A client's `id_token_signed_response_alg` chooses the algorithm of its
  ID Tokens alone; its access tokens follow the resource server's
  `access_token_signing_alg`. A client registered for `ML-DSA-65` gets
  `RS256` access tokens for a resource server that names none (#935).
- An upstream `private_key_jwt` entry whose algorithm the provider's
  `token_endpoint_auth_signing_alg_values_supported` leaves out is refused
  at start (RFC 8414 §2) (#935).
- `[ferrosmart.backend] algorithm` defaults to `ML-DSA-65` (RFC 9964), which
  FerroSMART's own token endpoint takes; a deployment that keeps a P-384 or
  RSA backend key sets `algorithm = "ES384"` or `"RS384"` (#961).
- The `client` and `signing_key` baselines admit the new algorithms in their
  checks (#966).
- A client assertion whose `iat` or `nbf` is more than 30 seconds ahead is
  refused, within FAPI 2.0 Security Profile §5.3.2.1, which refuses one more
  than 60 seconds ahead (#966).
- A client assertion at the pushed authorization request endpoint names the
  issuer identifier as its sole audience, as RFC 10070 §5 has RFC 9126 §2
  read; the token URL and the PAR endpoint URL no longer authenticate there.
  The token endpoint keeps the token URL SMART App Launch 2.2.0 names (#966).
- A `private_key_jwt` client assertion with no `typ` authenticates, since RFC
  10070 §3.2 does not recommend refusing an untyped client authentication
  JWT; a `typ` other than `JWT` or `client-authentication+jwt` is still
  refused (#966).
- FerroSMART builds on `ferrohealth-server` 0.13: its TLS 1.3 listener and
  clients present and verify ML-DSA certificates, and the revocation check
  verifies CRLs and OCSP answers an ML-DSA key signs (RFC 9881) (#981).
- FerroSMART builds on `ferrohealth-server` 0.14, `ferrohealth-config` 0.5
  and `ferrohealth-telemetry` 0.6. Every outbound TLS table verifies by root:
  a chain to a root of `trust_roots_file` connects only once a revocation
  check cleared its endpoint, which FerroSMART keeps cleared from its start,
  and fails closed when no CRL or OCSP source answers; the new
  `trust_roots_without_revocation_file` names a private PKI's roots, trusted
  with no check and logged (#988).

### Fixed

- The SAML service provider holds the TLS of its client to the identity
  providers, so under `ferrosmart.saml.tls.trust_roots_file` their metadata
  endpoints stay cleared for revocation while FerroSMART runs (#1000).

## [0.9.0] - 2026-11-27

Documentation: the book is rewritten against the code and organised by task.
The server's behaviour does not change.

### Changed

- The book is rewritten against the code and organised by task, following the
  Diátaxis framework: a landing page for integrators, operators and compliance
  readers; a tutorial whose requests CI runs; how-to guides for integrating
  and for deploying, upgrading and running FerroSMART; reference pages, three
  of them generated from the code with a drift test (the command line, the
  admin API operations and the default configuration); and explanation pages
  on how FerroSMART decides a token, the EUDI Wallet login and the PID,
  signing keys and algorithms, and the crates every product uses. Every page
  states its audience, and pages that contradicted the code are corrected:
  the token and assertion algorithms include ML-DSA, several upstream
  providers are allowed, and the admin, audit, key and endpoint pages name
  what the server serves (#901).

## [0.8.0] - 2026-11-25

Post-quantum: ML-DSA tokens, client assertions and signed launches (RFC 9964),
and the X25519MLKEM768 key exchange on every TLS connection (RFC 10024).

### Added

- ML-DSA-65 token signing keys (RFC 9964) beside the RSA ones:
  `[ferrosmart.keys]` reads ML-DSA-65 private keys (RFC 9881) beside RSA
  keys, each algorithm rotating on its own, the JWK Set publishes each as
  an `AKP` key, and discovery lists `ML-DSA-65` in
  `id_token_signing_alg_values_supported`. A client's
  `id_token_signed_response_alg`, `RS256` or `ML-DSA-65`, picks the
  algorithm of its ID Tokens and access tokens; any other value, or one no
  key signs, is refused at registration (#887).
- The token endpoint accepts `private_key_jwt` client assertions, and the
  launch registration accepts signed launches, signed with ML-DSA-44,
  ML-DSA-65 or ML-DSA-87 (RFC 9964) by an `AKP` key of the client's
  registered JWK Set, beside RS384 and ES384; a key verifies only its own
  algorithm, so an assertion whose `alg` disagrees with the key is refused.
  `token_endpoint_auth_signing_alg_values_supported` and the introspection
  and revocation lists name the three ML-DSA algorithms (#888).
- The TLS 1.3 key exchange of the listener and of every client FerroSMART
  builds, the PostgreSQL connection among them, offers the post-quantum
  hybrid X25519MLKEM768 (RFC 10024) first, through `ferrohealth-server`
  0.12.4, and still reaches a classical-only peer over X25519.
  `docs/post-quantum.md` lists every cryptographic use and whether it is
  post-quantum safe, with `conformance/post-quantum.tsv` as its
  machine-readable copy and a README badge counted from it (#890).

### Changed

- Breaking: the `signing_key` and `client` tables of the baseline schema
  gain the `algorithm` and `id_token_signed_response_alg` columns, and a
  token key that is neither RSA nor ML-DSA-65 is refused at start, as is a
  pool without an RSA key. Requires `ferrohealth-smart` 0.35 (#887).

## [0.7.0] - 2026-11-25

FerroSMART 0.7.0 reads a launch patient for whom no grant exists yet as a
SMART Backend Services client of its own token endpoint, so a resource
server that exchanges user tokens onward, such as FerroBRIDGE, serves a
standalone patient launch. Every other read the picker makes runs under a
grant of the signed-in person. `[ferrosmart.backend]` is new and required
when people log in at a FHIR base. The EUDI Wallet login no longer asks
for, keeps or forwards the PID portrait.

### Changed

- FerroSMART reads a patient's own record during a standalone launch as a SMART Backend Services client (SMART App Launch 2.2.0, Backend Services): its own confidential client, registered under its issuer identifier from the new `[ferrosmart.backend]` table, obtains a `system/Patient.rs` client credentials token with a `private_key_jwt` assertion through its own token endpoint, so the token's `sub` is its `client_id` (IHE IUA §3.71.4.2.2.1) and the acquisition is the endpoint's `IHE.IUA.71` record. The same client reads the Patient of the paired-EHR lookup and of the token exchange, a wallet login's identifier search and the PIXm or PDQm patient index. A resource server that exchanges every user token onward reads these with its own credential. Each read is narrowed to the one matched `Patient`, one token per read, revoked once answered, and its access record is filed under the patient on whose behalf FerroSMART read; both are our own design (GDPR Art 5(1)(c), Art 25; Regulation (EU) 2025/327 Annex II 3.2(b) is silent on system access) (#873).
- `[ferrosmart.backend]` (`algorithm` `ES384` or `RS384`, and the `[ferrosmart.backend.keys]` ring, which shares no key with `[ferrosmart.keys]`) is required when people log in at a FHIR base. A configuration without it is refused at start (#873).
- The picker's searches and reads, a professional's EHR lookups and the `fhirUser` lookup run under a grant of the signed-in person to FerroSMART's own client, revoked with its token once the request is answered, so a resource server that exchanges the token onward finds the person's own grant (#873).
- The token exchange takes a professional's own token too (`user/` scopes alone, a `fhirUser` that names no `Patient`) and issues a token for the paired openEHR base with `user/composition-*.r` and `user/aql-*.s` at most, naming the professional and no patient (#873).
- The EUDI Wallet login never asks for, keeps or forwards the PID portrait,
  since FerroSMART identifies the person without it (Implementing Regulation
  (EU) 2024/2977 Art 3a(3); Regulation (EU) 2016/679 Art 5(1)(c)). A
  `[ferrosmart.upstream.openid4vp]` `claims` or `mdoc_claims` naming
  `picture` or `portrait` is refused at start, an mdoc carrying the portrait
  is `unrequested_credential`, and an SD-JWT VC that discloses it unasked has
  it dropped before the login reads its claims (#879).

### Removed

- The token FerroSMART issued itself for the signed-in person outside any grant (`user/Patient.rs` or `user/composition-*.r`), and the self-signed "system" token the patient index was asked with, are gone with no replacement setting (#873).

## [0.6.0] - 2026-11-25

FerroSMART 0.6.0 resolves the patient of an EUDI Wallet login at a patient
index such as FerroPIX, by PIXm or PDQm on the PID's administrative number,
and never from the wallet's values alone. It also passes the PID's names,
birth date, place of birth and nationalities into the ID Token under
`profile`.

### Added

- A wallet login's patient comes from a patient index such as FerroPIX:
  `[ferrosmart.upstream.openid4vp] identifier_systems` names each issuing
  country's identifier system, and a FHIR base's
  `[ferrosmart.resource.patient_index]` names the index, asked by PIXm
  ITI-83 or PDQm ITI-78 as FerroSMART with `system/Patient.rs`, and the
  system of the base's own patients. One patient becomes the `fhirUser`
  and the launch's `patient`. No patient, several, or a failed index
  refuses the launch. The ID Token carries the PID's `given_name`,
  `family_name`, `birthdate`, `place_of_birth` and `nationalities` under
  `profile`, and an upstream ID Token's `given_name`, `family_name` and
  `birthdate` the same way (#857).

## [0.5.0] - 2026-11-24

FerroSMART 0.5.0 lets a person log in with the PID in their EUDI Wallet as
an ISO mdoc as well as an SD-JWT VC. The wallet login asks for both formats
by default, and `credential_formats` narrows the request to one.

### Added

- The EUDI Wallet verifier accepts the PID as an ISO mdoc (`mso_mdoc`)
  beside the SD-JWT VC, over the redirect and the Digital Credentials API.
  The request offers both formats as one choice, and the wallet presents
  one. FerroSMART checks the issuer's signature under the same anchors and
  list of PID providers, each element's digest, the validity, the device
  signature over the OpenID4VP session transcript and, when the MSO names
  one, the Token Status List or identifier list in CWT format, with the
  same refusal reasons as the SD-JWT VC. The new keys of
  `[ferrosmart.upstream.openid4vp]` are `credential_formats` (both by
  default), `doctype` and `mdoc_claims`. The same person gets the same
  `sub` whichever format the wallet presents (#793).

## [0.4.0] - 2026-11-24

FerroSMART 0.4.0 registers clients by RFC 7591 and RFC 7592, with the client
document as RFC 7591 metadata, and adds pushed authorization requests,
sender-constrained tokens, the eIDAS level of assurance as `acr`, the EUDI
Wallet login by OpenID4VP and the Digital Credentials API, and the token
exchange of a patient's own token for an openEHR server. It runs on PostgreSQL
19 only, and its schema ships as one baseline per area, so a database of an
earlier release is created fresh. Several entries are breaking for a
deployment, and each says what its configuration changes.

### Added

- The patient picker offers, before a search, the patients the person
  chose at that server within `[ferrosmart.picker] recent_retention` (30
  days by default, `0s` keeps none), each read again as the person first,
  and at a FHIR server whose `[[ferrosmart.resource]]` names `assigned`
  (`care_team` or `encounter`) the patients of the professional's active
  care teams or encounters in progress, searched by `participant` as the
  person. The person forgets their recent patients on the management
  page, recorded as `recent-patients-forgotten` (#685).
- A person can log in with the person identification data (PID) in their
  EUDI Wallet: an `[[ferrosmart.upstream]]` entry with an
  `[ferrosmart.upstream.openid4vp]` table makes FerroSMART an OpenID4VP 1.0
  verifier under HAIP 1.0 and the EU wallet profile (Implementing
  Regulation (EU) 2024/2979 Annex II as amended by 2026/1731). It sends a
  request signed under its access certificate, takes the encrypted
  answer at `{issuer}/wallet/response` and completes the login in the
  browser that began it. The PID is checked against the configured
  anchors, its key binding, the request's nonce, its expiry and, when it
  carries one, its Token Status List. Its administrative number names the
  person and feeds the `fhirUser` lookup. Each refusal is a `400` and a
  login record that names its reason (#689).
- A client the app registered itself (RFC 7591), answered with
  `registered_by` `self`, is held to its own guards: it is never first
  party, the person always sees the consent page for it with a notice that
  it registered itself and no remember box, the page shows only its links on
  the redirect URI's scheme and host (RFC 7591 §5), and an error before the
  person's login was accepted is a page, never a redirect to it (RFC 9700
  §4.11.2) (#736).
- Breaking: every token issued on a person's login carries its eIDAS level
  of assurance as `acr` (`http://eidas.europa.eu/LoA/low`, `/substantial`
  or `/high`) beside `auth_time`, in the ID Token, the access token, every
  refresh and the introspection answer (RFC 9068 §2.2.1, RFC 9470 §6). Each
  `[[ferrosmart.upstream]]` entry maps its provider's values, an OpenID
  Connect `acr` or a SAML `AuthnContextClassRef`, to levels in
  `[ferrosmart.upstream.assurance] levels`, with an optional `minimum`.
  `[ferrosmart] assurance_minimum` is the deployment's floor, `substantial`
  by default after Implementing Regulation (EU) 2026/2099 Articles 4(2) and
  6(3), configurable to `high`, or `none` outside the eIDAS area; a
  provider whose values reach no floor is refused at load, so every
  deployment with an upstream maps its provider's values or sets
  `assurance_minimum`. A login below the floor or the provider's minimum is
  refused with `access_denied` and recorded. A client's
  `default_acr_values` and an app's `acr_values` naming an eIDAS URI are
  asked of the provider and refuse a lower login with
  `unmet_authentication_requirements` (RFC 9470 §5). Both discovery
  documents name `acr_values_supported` (#784).
- The token endpoint grants RFC 8693 token exchange
  (`urn:ietf:params:oauth:grant-type:token-exchange`) for one case: a
  confidential client whose `grant_types` lists the token exchange grant and
  whose `resources` lists a FHIR base and its paired openEHR base exchanges
  a patient's own access token at that FHIR base for a token at the openEHR
  base. The issued token keeps the patient's `sub`, `fhirUser`, `patient`,
  `acr` and `auth_time`, adds the `ehrId` looked up as the patient, names
  the exchanging client as `client_id` with no `act`, carries at most
  `patient/composition-*.r` and `patient/aql-*.s`, lives at most five
  minutes and never past the subject token, and is revoked with the
  subject's grant. A professional's, a machine's, an expired or a revoked
  subject token, an actor token, a wider scope and another target are
  refused (#785).
- The EUDI Wallet verifier reads the list of PID providers the Commission
  publishes under Implementing Regulation (EU) 2024/2980 Art 5, as ETSI TS
  119 602 V1.1.1 Annex D describes it: the JSON form under a compact JAdES
  signature. `[ferrosmart.upstream.openid4vp.pid_providers_list]` names the
  list's https `url` (or a `file`), the `signing_certificate_files` that
  verify it, and how often it is read again (`refresh`, `1h` by default).
  The providers it lists are trusted beside `issuer_anchor_files`. A list
  whose signature fails, or whose next update has passed, refuses every
  wallet login as `trusted_list_unavailable`. A read that fails keeps the
  last list that verified until that list's next update. `GET
  /admin/upstreams` shows each replica's last read (#794).
- Clients are registered and managed through RFC 7591 and RFC 7592:
  `POST {issuer}/register`, named `registration_endpoint` in the metadata,
  with an administrator's token as the initial access token, and `GET`,
  `PUT` and `DELETE {issuer}/register/{client_id}`. With
  `[ferrosmart.registration] open = true` an app registers itself, held to
  that section's `scope`, and manages itself with the registration access
  token its registration answered. Breaking: `POST /admin/clients`, `GET`
  and `PUT /admin/clients/{client_id}` are gone; `/admin/clients` keeps the
  list, disable and enable. A registration that omits
  `token_endpoint_auth_method` is `client_secret_basic`, and one that omits
  `grant_types` is `authorization_code` (RFC 7591 §2) (#802).
- Pushed authorization requests (RFC 9126): `POST {issuer}/par` takes an
  authenticated client's authorization request and answers a one-time
  `request_uri` that `/authorize` takes in its place. The metadata names
  `pushed_authorization_request_endpoint` and
  `require_pushed_authorization_requests`, which `[ferrosmart]
  require_pushed_authorization_requests` sets, and a client's own
  `require_pushed_authorization_requests` holds it to PAR (#806).
- Sender-constrained tokens at issuance: a token request with a `DPoP` proof
  gets a `DPoP` token whose `cnf.jkt` names the proof's key (RFC 9449), and a
  client registered with `tls_client_certificate_bound_access_tokens` gets a
  token whose `cnf` carries its client certificate's `x5t#S256` (RFC 8705).
  A public client's refresh token is bound to its `DPoP` key, a client
  registered with `dpop_bound_access_tokens` must send a proof, introspection
  answers the token's `cnf`, and the metadata names
  `dpop_signing_alg_values_supported` and
  `tls_client_certificate_bound_access_tokens` (#807).
- `GET {issuer}/admin/openapi.json` answers the OpenAPI 3.1 document of the
  registration endpoint, the admin API and the audit records, without a
  token and with the deployment's issuer as its server. A test holds the
  document to the router's operations and each answer to its schema (#824).
- `GET {issuer}/admin/upstreams` answers the state of each upstream
  provider behind the `system/admin` guard: the clients that name it, its
  OpenID Connect discovery document and key set read at once, or its SAML
  metadata as the replica last read it, each with its outcome, its error
  and its signing certificates' expiry (#830).
- The admin API finds a person and ends their access, as the person can on
  the management page: `GET {issuer}/admin/subjects?upstream=&sub=`
  answers their subject, `GET .../subjects/{sub}/grants` their live grants
  and remembered consents, and `DELETE .../grants/{grant_id}`,
  `.../consents/{client_id}` and `.../sessions` revoke one grant, withdraw
  one app's consent with its grants, or end their upstream sessions with
  the `online_access` grants in them, each with its audit record naming the
  admin client (#831).
- `GET {issuer}/audit` takes `client`, `event` and `outcome` beside
  `subject`, `since` and `until`, and pages: the searchset Bundle carries a
  `self` link and, while more records match, a `next` link to the next
  page. `POST {issuer}/admin/clients/{client_id}/secret` issues a
  confidential symmetric client a new secret, answered once with its audit
  record, through the same code as `ferrosmart client secret` (#832).
- The EUDI Wallet login offers the W3C Digital Credentials API beside the
  redirect, as Implementing Regulation (EU) 2024/2979 Annex II, amended by
  2026/1731, requires of a relying party. The browser first shows a page
  at `{issuer}/wallet`. Its "Open your wallet" link invokes the wallet by
  redirect. Where the browser has the API, the page's module asks for the
  PID with a request signed for the page's origin (`openid4vp-v1-signed`,
  `dc_api.jwt`) and posts the answer to `{issuer}/wallet/dc`. The answer
  is checked as in the redirect lane, bound to the page's origin.
  `[ferrosmart.upstream.openid4vp] digital_credentials_api = false` sends
  the browser straight to the wallet (#840).

### Changed

- Breaking: the token signing keys rotate on a schedule the replicas share
  through the database. `[ferrosmart.keys]` takes `private_key_files`, the
  key files in the order they take over, and `rotation_period` (`90d` by
  default) in place of `private_key_file`, `kid`,
  `next_private_key_file`, `previous_private_key_file` and
  `previous_key_overlap`. The next key is published for at least the JWK
  Set's cache lifetime before it signs, the previous key stays published
  until every token it signed has expired, and every key is published
  under its RFC 7638 thumbprint. `GET /admin/keys` no longer carries
  `published`, since every key it lists is published (#684).
- FerroSMART moves to `ferrohealth-server` 0.12: `[server] request_decompression`, off by default, decodes a request body sent in gzip or Brotli under the body limit (FerroHEALTH/FerroSYS#408, #760).
- FerroSMART runs on PostgreSQL 19 and refuses to start against an older
  server, naming the `server_version_num` it found and the 190000 it needs.
  The quickstart and the CI store run `postgres:19.0`. PostgreSQL 18 is no
  longer supported and there is no upgrade path: a quickstart volume holding
  an 18 cluster is removed and created again (#762).
- Breaking: the database schema ships as one baseline migration per area,
  which later releases change in place. The schema it creates is the same
  as before, but sqlx refuses a database migrated by an earlier release,
  because the files' checksums changed, so such a database is created fresh (#795).
- A client lives only in FerroSMART's database. `[[ferrosmart.client]]` is
  gone, and a configuration that holds it is refused as an unknown key; the
  start no longer seeds or removes clients. `ferrosmart client apply
  <file>...` writes each file's JSON client document, the admin API's, as
  the API does, creating the client or replacing the one with its
  `client_id`, each change with an `AuditEvent` that names the command as
  the requester. The admin API answers `registered_by` (`admin` or `self`)
  in place of `source`, and the document carries `jwks` by value. The
  quickstart, the examples and the test lanes apply their clients this way
  (#799).
- Breaking: the client document is RFC 7591 client metadata, which the admin
  API, `ferrosmart client apply` and the store share. `kind` becomes
  `token_endpoint_auth_method` (`none`, `client_secret_basic`,
  `client_secret_post`, `private_key_jwt`), and a client authenticates only
  by the method it registered; `name` becomes `client_name`; `scopes`
  becomes the space-separated `scope`; the `token_exchange` grant is
  `urn:ietf:params:oauth:grant-type:token-exchange`; a client's
  `assurance_minimum` becomes `default_acr_values`, which a request without
  `acr_values` asks for. FerroSMART issues a symmetric client's secret,
  answers it once as `client_secret` with `client_secret_expires_at` 0 and
  keeps only its Argon2id hash: `secret_hash` and `ferrosmart client
  hash-secret` are gone, and `ferrosmart client secret <client_id>` issues
  a new secret. The `client` columns follow in the clients baseline (#800).
- Breaking: whether a person sees the consent page follows from the type of
  their `fhirUser` and how the client was registered. A `Practitioner` or
  `PractitionerRole` sees no page for an app an administrator registered,
  the registration being the organisation's consent (OpenID Connect Core
  1.0 §3.1.2.4); a `Patient`, `RelatedPerson` or `Person` sees none only
  for an app marked `first_party`; a person of no stated type, and every
  app that registered itself, see the page. `organisation_approval` is gone
  with its columns, `DELETE /admin/clients/{client_id}/organisation_approval`
  and the `organisation-approval-withdrawn` record; `first_party` is a
  member of the client document only an administrator sets, and clearing it
  revokes the grants issued on it. Each code and grant records its basis,
  `page`, `remembered`, `administrative` or `first-party`, and the records
  of a skipped page are `consent-administrative` and `consent-first-party` (#801).
- The patient picker lists assigned patients for a professional alone, a
  `fhirUser` that names a `Practitioner` or `PractitionerRole`, as the
  consent page reads it (#801).
- Breaking: the deployment's name is one key, `[ferrosmart] name`, which
  every page carries and which the User Access Brand takes as its
  `Organization.name` when `[ferrosmart.brand]` names none.
  `[ferrosmart.branding] name` is gone; a configuration that sets it is
  refused as an unknown key (#803).
- The token exchange of a patient's own token may also issue
  `patient/aql-*.s`, running a query on the person's EHR (SMART on openEHR,
  Resource Scopes), beside `patient/composition-*.r`; a request naming no
  scope gets those of the two the client's ceiling admits (#809).

### Security

Shipped with functional changes because: the `url` fix is a lockfile move on `main`, where the server's releases are cut and the unreleased changes above already sit, so a security-only patch has no tree of its own to come from.

- The server takes `url` 2.5.9 in place of 2.5.8 (RUSTSEC-2026-0592,
  GHSA-hrj5-67jp-wqp9): every earlier `url` lets `Url::origin()` recurse
  without a bound on a nested `blob:` URL, so a crafted URL overflows the
  stack (#770).

## [0.3.0] - 2026-11-21

### Added

- Breaking: `[[ferrosmart.client]]` takes `resources`, the
  `[[ferrosmart.resource]]` bases the client's tokens may name in `aud`.
  An authorization request, a client credentials request, a refresh, a code
  redemption or a launch registration naming any other base is refused
  `invalid_target` (RFC 8707 §2), and a client credentials request without
  `resource` takes the one base the client lists alone. A client that lists
  none reaches no resource server, only FerroSMART's own endpoints, so every
  client table adds the bases it is for; a base no
  `[[ferrosmart.resource]]` table configures is refused at load. The admin
  API's client document carries `resources` too, and a base taken off a
  client's list is refused from its next request (#682).
- The admin API: `GET` and `POST /admin/clients`, `GET` and
  `PUT /admin/clients/{client_id}`, `POST .../disable`, `POST .../enable`
  and `DELETE .../organisation_approval` change the client registry while
  FerroSMART runs, and `GET /admin/keys` lists the signing keys with their
  states. Each request needs an access token FerroSMART issued for its own
  issuer with the new `system/admin` scope, confirmed against the store on
  every request, and each change commits with its audit record
  (`client-created`, `client-updated`, `client-disabled`,
  `client-enabled`). Withdrawing an organisation approval or disabling a
  client revokes its grants, refresh tokens and access tokens at once, at
  every replica, with no restart (#683).
- An OpenID Connect `[[ferrosmart.upstream]]` entry may name
  `preset = "keycloak"`, `"entra"`, `"okta"` or `"zitadel"`: the scopes,
  the `fhirUser` and role claims and the assertion algorithm of
  FerroSMART's tested setup with that provider, read from a data file
  under `app/ferrosmart/presets/` with the vendor's documentation cited
  beside each value. A key the entry's `[ferrosmart.upstream.oidc]` table
  sets wins over the preset, and the examples for the four providers use
  them (#733).
- `ferrosmart subject --upstream <name> --sub <sub>` prints the
  FerroSMART `sub` of a person from their subject at that provider, the
  pairwise identifier a resource server binds them by
  (`docs/architecture.md` §13.6 item 9), and the management page shows the
  signed-in person their own (#733).
- `ferrosmart upstream registration <name>` prints what the provider must
  be configured with: the redirect and logout URIs, the client
  authentication with its JWK Set URL or certificate, PKCE `S256`, the
  scopes, the claims and the roles, or for SAML 2.0 the entity IDs, the
  assertion consumer service and the attributes. Both commands read the
  configuration alone, with no key, secret or database (#733).

### Changed

- The `[[ferrosmart.client]]` tables seed the registry: a client the admin
  API created or changed keeps the store as its source, its table is no
  longer written at start, and start logs a warning naming it. A disabled
  client is found by no request, and its people's remembered consents are
  forgotten (#683).
- The management page lists every app holding live access to the person's
  data, organisation-approved and first-party apps included, each with a
  Disconnect button. Disconnect forgets the person's remembered consent and
  revokes the app's grants, refresh tokens and access tokens about them at
  once, and leaves the organisation approval standing; the
  `consent-withdrawn` record names the grants revoked (SMART App Launch
  2.2.0, `offline_access` and `management_endpoint`) (#725).
- A public client gets an authorization code with no consent page, on an
  organisation approval or a remembered consent, only when the request's
  redirect URI is a claimed `https` URI. A custom-scheme or loopback
  redirect shows the page, with a remembered choice ticked, and
  `ferrosmart config check` warns of a first-party public client with no
  claimed `https` redirect (RFC 8252 §8.6, §7.2; RFC 6749 §10.2).
  Confidential clients are unchanged (#726).
- A remembered consent is bound to the resource server it was given for:
  it answers only for the same client, the same `aud` and scopes it fully
  covers. The store migration drops the consents kept under the old key,
  so each person is asked once again (#727).
- Every `authorization-code` audit record names the basis of the code as
  its `basis` detail: `page`, `remembered`, `organisation` or
  `first-party` (#727).
- An organisation approval may list `patient/` scopes for staff, and it
  covers them in a professional's EHR launch with no consent page
  (OpenID Connect Core 1.0 §3.1.2.4). A standalone request for `patient/`
  scopes and every patient keep the page, unless the app is first party (#727).
- A client's ceiling and a role's scopes admit a requested `patient/`,
  `user/` or `system/` scope whose permission letters are a subset of a
  listed scope's, in the same context, on the same resource or under the
  wildcard `*`, and with the same query parameters, or any when the listed
  scope names none (SMART App Launch 2.2.0, SMART v2 scopes). A ceiling of
  `patient/Composition.crs` admits `patient/Composition.rs` and `.r`, so a
  deployment lists each resource once. A query-restricted ceiling still
  never admits the unrestricted scope (#731).
- Breaking: the `protocol` key of `[[ferrosmart.upstream]]` is removed, and
  the table present names the protocol: `[ferrosmart.upstream.oidc]` for
  OpenID Connect or `[ferrosmart.upstream.saml]` for SAML 2.0, exactly one
  per entry. A configuration that still sets `protocol` is refused as an
  unknown key; delete the line (and `FERROSMART__…__PROTOCOL` from the
  environment). `private_key_jwt` is taken when an entry names no client
  authentication table, so the empty
  `[ferrosmart.upstream.oidc.private_key_jwt]` header goes too and
  `[ferrosmart.upstream.oidc.private_key_jwt.keys]` alone is enough; an
  entry without the assertion key is refused for that missing key (#733).

### Fixed

- The RFC 8414 and OpenID Connect metadata list `refresh_token` in
  `grant_types_supported`, since the token endpoint serves that grant (RFC
  8414 §2). The token endpoint refuses every grant its metadata leaves out
  as `unsupported_grant_type`, so without a login the authorization code
  grant is refused (#735).

## [0.2.0] - 2026-11-20

### Added

- An openEHR `[[ferrosmart.resource]]` can name the platform's FHIR server
  as its `fhir_base`, with the `subject_system` of the `Patient.identifier`
  that names the EHR's subject. At such a base the patient picker searches
  the FHIR server and looks the chosen patient's EHR up at the openEHR
  server, each as the signed-in person, so a standalone launch with
  `launch/patient` gets both `patient` and `ehrId` (SMART on openEHR draft,
  Context Selection and Service Discovery). A patient without an EHR the
  person may see is told so and enters no context (#574).
- The introspection endpoint takes a confidential symmetric client's
  secret, by HTTP Basic or in the form, as the token endpoint does (RFC
  7662 §2.1, RFC 6749 §2.3.1), so a gateway that introspects with
  `client_secret_basic`, such as Apache APISIX, can sit in front of a
  resource server. The client's ceiling lists `system/introspect`; a wrong
  secret answers `401` `invalid_client` and a client without the scope
  `401` `unauthorized_client`, each challenged `Basic`. The metadata's
  `introspection_endpoint_auth_methods_supported` lists
  `client_secret_basic` and `client_secret_post` beside `private_key_jwt`
  (#639).
- An administrator can approve one of the organisation's own apps for its
  staff with `[ferrosmart.client.organisation_approval]` (scopes, who,
  when), so a professional who opens it sees no consent page (SMART App
  Launch 2.2.0, Obtain authorization code, Response). Only `user/` scopes
  with their launch, OpenID, refresh and extension scopes can be approved;
  a request with a `patient/` scope, a patient's own login and a request
  beyond the approval show the page. The granted scope never exceeds the
  person's roles. Each skipped page is audited with the approval as its
  basis, the management page lists the app as approved by the
  organisation, and clearing the approval revokes every token issued on it
  at the next start (#643).
- A `[[ferrosmart.role]]` may grant extension scopes, those that start with
  two underscores (SMART App Launch 2.2.0, Scopes and Launch Context,
  Extensibility), such as FerroEHR's `__ferroehr.platform`. A person is
  granted one when the request asks for it, the client's ceiling lists it
  and one of their roles grants it; the consent page names it in plain
  words, and `scopes_supported` lists every extension scope a role grants.
  Any other scope outside the SMART set is still never granted to a person
  (#647).
- The access token of a user flow carries the person's roles in a `roles`
  claim (RFC 9068 §2.2.3.1): the roles the identity provider's
  `role_claims` carry that a `[[ferrosmart.role]]` names, fixed at login
  and kept through every refresh. The introspection response carries them
  too. A Backend Services token carries none (#649).
- `.well-known/smart-configuration` and the RFC 8414 metadata name the EHR
  launch API as `launch_registration_endpoint` (`{issuer}/launch`) whenever
  the app launch is configured, so an EHR reads it from the documents
  instead of building the path (#657).
- A `[[ferrosmart.client]]` may register its app's `launch_uri`, and the
  EHR launch API takes `app_launch_uri` in place of `app_client_id`, so an
  EHR acting on a SMART `task-ehr-launch` Task, which names the app only by
  its launch URL, can register the launch. The URLs are compared after RFC
  3986 §6.2.2 normalization, and two clients may not register one (#659).
- The EHR launch API takes a Task's `appContext` (at most 8192 bytes), and
  the token response of that launch carries it unchanged as `appContext`
  (SMART App Launch 2.2.0, Task profile for requesting a SMART launch)
  (#660).
- The authorization endpoint meets what OpenID Connect Core 1.0 §15.1
  has every OpenID Provider implement, beside SMART App Launch 2.2.0's
  PKCE and `aud`, which stay required. `prompt=none` answers
  `login_required` with no page, and `none` beside another value is
  `invalid_request`. `prompt=login` and `select_account` reach the upstream
  login, and `prompt=consent` shows the consent page where a remembered
  consent or an organisation approval would answer. `max_age` reaches the
  upstream login: a login older than it, or one that names no
  `auth_time`, is begun again once with `prompt=login`, and one still
  older answers `login_required`. The ID Token's `auth_time` is the
  upstream login's. `ui_locales` reaches the upstream login and chooses
  the pages' language before `Accept-Language`. `display`,
  `claims_locales` and `acr_values` are taken. The OpenID Connect
  discovery document names `display_values_supported` and
  `ui_locales_supported` (#662).
- A refresh request may name a `resource` (RFC 8707 §2.2): the grant's
  own resource server or the FHIR base paired with its openEHR base, so an
  app signed in at the openEHR base gets a token for the platform's FHIR
  server on the same grant. The token's `aud` is that resource alone and
  its scope is the grant's, less the clinical scopes of the other kind;
  the scope never widens, and any other resource is `invalid_target`
  (#663).
- An administrator can mark an approved app as the organisation's own with
  `first_party = true` on its `[ferrosmart.client.organisation_approval]`.
  Its approval may then list `patient/` scopes, and a patient, related
  person or person who logs in to it sees no consent page while the
  approval covers every scope offered. An app without the mark keeps the
  page for every patient. Each skipped page is audited as
  `consent-first-party-approved`, the management page lists the app as the
  organisation's own, and setting or clearing the mark withdraws the old
  approval with every token issued on it (#666).
- The consent page draws identity, launch and refresh scopes (`openid`,
  `fhirUser`, `profile`, `email`, `launch`, `launch/*`, `offline_access`,
  `online_access`) as fixed lines with no box, granted with the app whatever
  the form posts, so a person can no longer untick a scope the app cannot
  work without; resource and extension scopes keep their boxes. A
  `[[ferrosmart.client]]` may register `client_uri`, `logo_uri`,
  `policy_uri` and `tos_uri` (RFC 7591 §2, absolute `https` URLs), which the
  consent page links and draws, with the logo's origin admitted by the
  page's `img-src` alone. The store gains a migration (#668).
- A standalone authorization request that asks a `patient/` scope without
  `launch/patient` is read as asking `launch/patient`, so the patient picker
  supplies the patient instead of the `patient/` scopes being dropped, and
  the granted `scope` names the inferred `launch/patient` (SMART App Launch
  2.2.0, Scopes and Launch Context, Standalone apps) (#669).
- An authorization request without `aud` (or `resource`) defaults to the
  resource server when the deployment configures exactly one, as the token
  endpoint already defaults `resource`; with two or more it is still refused,
  and a wrong `aud` is refused either way. Apps should still send `aud`, as
  SMART App Launch 2.2.0 requires (#670).
- When no requested scope can be granted to the person, FerroSMART shows a
  page that names the configured roles that would grant one (or says the
  app asks for access the server does not give it), and its button returns
  to the app with `access_denied`, the `state` and the `iss`, in place of
  sending `invalid_scope` back at once. The refusal is written as an
  `authorization.refused` audit line (#672).
- A patient whose `fhirUser` names their own `Patient` at the requested
  FHIR server, absolute or relative to its base, or at the FHIR server
  paired with the requested openEHR server, sees no patient picker: their
  record, read again as them, is the launch context, with their EHR at a
  paired base, and a record that cannot be read is a page that says so.
  They are offered the client's `patient/` scopes without a role. A
  professional still picks. `consent::offer` takes a `FhirUser` in place of
  the `has_fhir_user` flag (#673).
- When the identity provider sends no `fhirUser` claim, FerroSMART can
  find the person by an identifier: each
  `[[ferrosmart.resource.fhir_user_lookup]]` of a FHIR base names a
  `resource_type`, the upstream `claim` holding the identifier's value and
  the identifier's `system`, and FerroSMART searches
  `[base]/[type]?identifier=[system]|[value]` as the person. One match is
  the `fhirUser`; none, several or a refused search leave it out, the
  consent page says so, and a `fhir_user.lookup` audit line records the
  outcome without a value. A lookup on the FHIR base paired with an openEHR
  base serves that base too (#674).
- The `profile` and `email` scopes are offered within a client's ceiling,
  listed in `scopes_supported`, and, when granted, pass the upstream ID
  Token's `name` and `preferred_username` (`profile`) and `email` and
  `email_verified` (`email`) into FerroSMART's ID Token, never into an
  access token (OpenID Connect Core 1.0 §5.4). `claims_supported` lists the
  four. The store gains a migration (#676).
- FerroSMART takes OpenID Connect Front-Channel Logout 1.0 at
  `{issuer}/frontchannel-logout`: a provider that offers only front-channel
  logout, such as Microsoft Entra ID, renders it in an iframe with its
  `iss` and the login's `sid`, and the sessions of that `sid` end with their
  `online_access` grants. The page is never cached and only the provider's
  origins may frame it (#677).
- FerroSMART has an end-session endpoint (OpenID Connect RP-Initiated
  Logout 1.0), named as `end_session_endpoint` in discovery: it checks the
  `id_token_hint` it issued, the `client_id` and a `post_logout_redirect_uri`
  the client registers under the new `post_logout_redirect_uris` key, asks
  the person to confirm, ends their `online_access` grants, forwards to the
  provider's own end-session endpoint and returns the browser to the app
  with its `state`. Register `{issuer}/logout/return` at the provider as a
  post-logout redirect URI. Each logout is audited as `logged-out`, and the
  store gains a migration (#677).
- An upstream provider entry may authenticate with a client secret as HTTP
  Basic: `[ferrosmart.upstream.oidc.client_secret_basic]` with `secret_file`
  (or `secret`), in place of the default
  `[ferrosmart.upstream.oidc.private_key_jwt]`. Each entry names exactly one
  of the two, the secret never shows in a log or a debug rendering, and
  FerroSMART refuses to start when the provider's
  `token_endpoint_auth_methods_supported` does not list the method chosen (#679).
- A person can log in at a SAML 2.0 identity provider: a `protocol =
  "saml"` entry in `[[ferrosmart.upstream]]` with its
  `[ferrosmart.upstream.saml]` table, and FerroSMART as one service
  provider in `[ferrosmart.saml]`, its metadata at
  `{issuer}/saml/metadata`. The assertion consumer service
  `{issuer}/saml/acs` takes a response by HTTP-POST or an artifact,
  resolved over mutual TLS; the provider's metadata is read again on a
  timer; each assertion is admitted once, on every replica; the classes
  at or above the provider's minimum assurance are asked for and any
  other is refused; the `claims` table maps attributes to the claims of
  `fhirUser`, the roles and the `fhirUser` lookup; and every outcome is a
  `110122` Login record naming the check that failed. The chooser lists a
  SAML provider beside an OpenID Connect one. An entry without
  `[ferrosmart.saml]` or with an incomplete table is refused at load (#688).
- The patient picker's token carries the person's `roles`, and an openEHR
  `[[ferrosmart.resource]]` may list the purposes of use its server accepts
  (`[[ferrosmart.resource.purpose]]`, with `purpose_header`, default
  `x-purpose-of-use`). A professional chooses one on the picker page, the
  EHR lookup and the look-up-again of the choice declare it in that header,
  the request keeps it so the two cannot differ, and each lookup's access
  record names it (`purposeOfEvent`). A patient's own lookup declares none (#716).

### Changed

- A client presenting a rotated refresh token again within 10 seconds of
  its rotation, while the new refresh token is neither used nor revoked,
  gets that same new refresh token and a fresh access token instead of
  having the grant revoked, so a retry after a lost response or two
  requests racing (two tabs, two backend instances, two replicas) keep the
  grant. A repeat after the window, by another client, or once the new
  token was used still revokes the grant (RFC 9700 §2.2.2, §4.14.2; the
  window is FerroSMART's own design). Each repeat is recorded as
  `refresh-repeated`. The store gains a migration (#667).
- FerroSMART logs people in at several identity providers. `[ferrosmart.upstream]`
  becomes `[[ferrosmart.upstream]]`, one entry per provider with a `name`,
  an optional `label` and `protocol = "oidc"`, whose OpenID Connect keys
  (`issuer`, `client_id`, `scopes`, `fhir_user_claim`, `role_claims`,
  `trusted_audiences` and the `private_key_jwt` table) move into
  `[ferrosmart.upstream.oidc]`; an environment override is now
  `FERROSMART__FERROSMART__UPSTREAM__0__OIDC__ISSUER` and a `--set` is
  `ferrosmart.upstream.0.oidc.issuer`. A `[[ferrosmart.client]]` names its
  providers in `upstreams` (every provider when it names none): one sends
  the browser straight there, several show a chooser at `{issuer}/login`.
  Several Microsoft Entra ID tenants are several entries. Back-channel and
  front-channel logouts are matched to their provider by `iss`, and
  `{issuer}/upstream-jwks` publishes every provider's assertion keys. The
  store gains a migration (#678).

### Fixed

- The upstream login refuses an ID Token without `iat` (OpenID Connect
  Core 1.0 §2), and takes one without `kid` when a single key of the
  provider's set fits its algorithm. The OpenID Foundation conformance
  suite's relying party modules `oidcc-client-test-missing-iat` and
  `oidcc-client-test-kid-absent-single-jwks` found both (#646, #648).

## [0.1.0] - 2026-11-19

### Added

- The book shows every page a person meets during a launch, in the light
  and the dark theme: the consent page of a clinician app and of a patient
  app, the patient picker, the management page and the three error pages.
  The README and the landing page show the consent page (#623).
- `[ferrosmart.brand]` publishes the deployment's User Access Brands Bundle
  at `GET {issuer}/brands` (SMART App Launch 2.2.0, User Access Brands and
  Endpoints): a primary brand that references every FHIR endpoint, its
  portals and its affiliated brands, as `application/fhir+json` with CORS
  for any origin and a weak `ETag` an `If-None-Match` answers with `304`.
  `Bundle.timestamp` is the last change to the contents and each resource's
  `meta.lastUpdated` its own, which the store keeps across restarts and
  replicas. The Bundle is held to the guide's
  profiles with `ferrobridge-validator` over the package set
  `scripts/vendor/fhir-packages.sh` fetches (#602).
- The management page lists every app that holds a live `offline_access`
  or `online_access` grant of the person, remembered or not, says how long
  it stays connected, and withdraws it, as SMART App Launch 2.2.0, Best
  Practices asks a server to remind people which apps have offline access
  (#608).
- The consent and management pages put plain words before a FHIR resource
  type, "Measurements and test results (Observation)", for the common
  types (SMART App Launch 2.2.0, Best Practices, Considerations for Scope
  Consent) (#608).
- `ferrosmart client hash-secret` reads a confidential symmetric client's
  secret on standard input and prints its Argon2id hash at the OWASP floor
  (m=19456, t=2, p=1) with a fresh salt, the string `secret_hash_file`
  holds. The Inferno lane runs its EHR launch with a symmetric client made
  this way (#601).
- A standalone launch that asks for `launch/patient` and `launch/encounter`
  at a FHIR resource server gets an encounter step in the picker: the
  chosen patient's encounters, searched as the signed-in person with the
  scope `user/Encounter.rs`, latest first. The person picks one or goes on
  without, which drops `launch/encounter` from the offer. The chosen
  encounter is read again and enters the context only when its `subject` is
  that patient, and the token response and the access token carry it. The
  discovery document lists `context-standalone-encounter` when a resource
  server is a FHIR one (SMART App Launch 2.2.0, Scopes and Launch Context,
  Standalone apps) (#604).
- SMART v1 scopes (`patient/Observation.read`, `.write`, `.*`) are
  admitted by their v2 form against a client's ceiling and a person's roles
  and granted as asked, as SMART App Launch 2.2.0, Scopes and Launch
  Context has a server process them, and the discovery document lists
  `permission-v1` (#604).
- Confidential symmetric clients (SMART App Launch 2.2.0, Client
  Authentication: Symmetric): `kind = "confidential_symmetric"` with
  `secret_hash_file`, the Argon2id PHC hash of the client's secret at the
  OWASP floor, never the secret. The client authenticates at the token and
  revocation endpoints by `client_secret_basic` or `client_secret_post`
  (RFC 6749 §2.3.1); a failed Basic credential answers `401` with
  `WWW-Authenticate: Basic`, two methods in one request are refused, and
  the client credentials grant and a JWK Set are refused at load. The
  discovery documents list both methods and `client-confidential-symmetric`.
  Migration `0008` adds the hash to the client table (#601).
- The patient picker at an openEHR resource server: for a standalone launch
  with `launch/patient` at an openEHR base whose `[[ferrosmart.resource]]`
  table names a `subject_namespace`, the signed-in person enters the
  patient's identifier and FerroSMART looks the EHR up through ITS-REST
  (`GET [base]/ehr?subject_id=…&subject_namespace=…`) with a token of the
  person's own, living 30 seconds and revoked after use. The chosen EHR is
  looked up again before its `ehrId` enters the launch context, the token
  response and the access token, and every lookup writes the EHDS access
  record (#571).
- `[ferrosmart.upstream.private_key_jwt]`: FerroSMART authenticates at its
  upstream provider with a JWT (OpenID Connect Core 1.0 §9) signed by the
  current key of its own assertion ring,
  `[ferrosmart.upstream.private_key_jwt.keys]`, read as `[ferrosmart.keys]`
  is and published apart at `{issuer}/upstream-jwks`, so an assertion key
  never signs a token (RFC 8725 §3.12). It signs at the `algorithm` the
  provider's registration names (RS256 by default) and names the key's
  certificate by `x5t#S256` when `certificate_file` is set. A client secret
  beside it, an algorithm the key cannot sign, a certificate of another key
  and an assertion ring sharing a key with the token ring are refused at
  load. The Entra ID example uses it with a certificate
  credential and `PS256`, and its contract test verifies the assertion the
  stub receives (#569).
- Microsoft Entra ID and Okta as the upstream login, each with an example
  configuration under `examples/` and no provider code. Entra ID: a
  single-tenant app registration's v2.0 authority, the app roles in `roles`
  and the directory extension attribute `fhirUser` as the optional claim
  `extn.fhirUser`; the multitenant `/common` and `/organizations`
  authorities fail discovery, since their metadata names another issuer.
  Okta: the `default` custom authorization server, a `groups` claim and a
  custom `fhir_user` claim. Contract tests run each example through a
  standalone launch against a stub serving the provider's published
  discovery document, key set and token answer (#524, #525).
- ZITADEL as the upstream login (`compose.zitadel.yaml`, an override of the
  quickstart): `app/ferrosmart/examples/zitadel/bootstrap.sh` makes the
  project, its role, the application, the user and an Actions v2 target
  through ZITADEL's v2 APIs and writes FerroSMART's configuration, and the
  target, `tools/zitadel-fhir-user`, writes the user's `fhirUser` claim. CI
  drives a SMART standalone launch through it to a token with the mapped
  `fhirUser` and a role-granted scope (#523).
- `[ferrosmart.upstream] trusted_audiences`: the audiences an upstream ID
  Token may name beside FerroSMART's client id (OpenID Connect Core 1.0
  §3.1.3.7 item 3) (#523).
- The Inferno lane runs group 1, Standalone Launch: the person picks the
  lane's patient at the patient picker, which searches FerroBRIDGE's
  facade, so the launch carries `launch/patient`. All four groups of the
  kit's STU 2.2 suite run, and every test passes against FerroBRIDGE
  0.0.27, whose facade answers CORS for the kit's origin (#520).
- The Inferno lane runs its FHIR server on the family's own stack: FerroBRIDGE's
  facade, with FerroEHR as its CDR, serves the person's `fhirUser` as a
  Practitioner, and Keycloak is the upstream login. Group 4, Token
  Introspection, and group 2, EHR Launch, with the lane as the EHR, run beside
  group 3, and the discovery exception that waited on the authorization
  endpoint is gone (#520).
- `compose.keycloak.yaml`, an override of the quickstart that runs Keycloak
  with the example realm as the login of `compose.yaml`'s FerroSMART, in the
  same compose project (#522).
- A Keycloak example as the upstream login: a realm with fixed ids whose
  confidential client `ferrosmart` takes the authorization code flow with
  PKCE S256, and whose mappers write the user's `fhir_user` attribute and
  realm roles into the ID Token, and the `[ferrosmart.upstream]` and
  `[[ferrosmart.role]]` configuration that reads them, with no Keycloak code.
  CI drives a SMART standalone launch through it to a token with the mapped
  `fhirUser` (#522).
- The `ferrosmart` server: `serve`, `config check` and `healthcheck` on the
  family's stack, the `[ferrosmart]` configuration with its issuer and
  `RS256` signing key ring (current, previous and next key), the RFC 8414
  metadata, the SMART configuration and the JWK Set (#514).
- The PostgreSQL store with its embedded migrations, run under the
  advisory lock of `sqlx` at start, and its readiness indicator; the client
  registry of `[[ferrosmart.client]]` tables, each checked against SMART's
  registration rules (a JWK Set by URL or by value, with `kty`, `kid` and
  bare public members) and written to the store at every start (#514).
- The token endpoint with SMART Backend Services' client credentials grant.
  The `private_key_jwt` assertion is checked as SMART App Launch 2.2.0,
  Client Authentication: Asymmetric, has it: RS384 or ES384, `typ` `JWT` or
  `client-authentication+jwt`, one key by `kid` from the registered set or
  URL, a `jku` only as registered, an `aud` of one string naming the token
  endpoint or the issuer, an `exp` at most five minutes ahead, and a `jti`
  used once across replicas. The scope is narrowed to the client's ceiling,
  the audience is chosen by `resource` (RFC 8707) among
  `[[ferrosmart.resource]]`, and the RFC 9068 access token is signed under
  `RS256`, recorded in the store and answered with `no-store`. Each refusal
  is its RFC 6749 §5.2 error, and every issue and refusal writes an audit
  line (#514).
- The EHR launch API, FerroSMART's own design since SMART defines none
  (#517). An EHR client whose ceiling lists `system/launch.c` posts the
  launch context to `POST /launch`, authenticated with its
  `private_key_jwt` assertion as at the token endpoint, and receives a
  single-use `launch` value that lives five minutes, stored as its SHA-256
  and bound to the EHR, the app (`app_client_id`) and the resource server
  (`resource`). An EHR can instead sign a `launch+jwt` with a key of its
  registered JWK Set and hand it to the app as the `launch` value; its
  `iss`, sole `aud`, `exp` and `jti` are checked and a replay is refused.
  The context (`patient`, `encounter`, `fhirContext`, `intent`,
  `need_patient_banner`, `tenant`, and `ehrId` for an openEHR server) is
  checked against SMART's rules, and an unknown parameter or claim is
  refused. At `/authorize` a `launch` with the `launch` scope is redeemed
  for that app and `aud`, the consent page offers `launch`, its
  `launch/patient` and `launch/encounter` hints and the `patient/` scopes
  its patient allows, and the token response carries the context when the
  person keeps `launch`, with `patient`, `encounter` and `ehrId` in the
  access token too. The SMART configuration lists `launch-ehr`,
  `context-ehr-patient`, `context-ehr-encounter`, `context-banner` and
  `permission-patient`.
- The authorization code flow of SMART App Launch 2.2.0, standalone
  launch: the authorization endpoint by `GET` and `POST` (code with PKCE
  `S256` only, `aud` among the configured resource servers, the redirect URI
  matched exactly, an untrusted client or redirect shown and never
  redirected to), the login at any OpenID Connect provider through
  `[ferrosmart.upstream]`, the person's pairwise `sub`, `fhirUser` and roles
  from configured claims, the scopes narrowed by the client's ceiling and
  `[[ferrosmart.role]]` before the consent page, which FerroUI draws in the
  FerroSMART brand with no script and lets the person untick any scope,
  decline or remember the choice, the single-use code with `state` and
  `iss` (RFC 9207), and the code exchange for public and asymmetric clients
  with an RFC 9068 access token, an RS256 ID Token carrying `fhirUser` and
  the `smart_style_url` of `[ferrosmart.branding]`;
  a second use of a code revokes what the first issued. `GET /manage` lists
  the remembered choices and withdraws one, and the OpenID Connect
  discovery document and the App Launch SMART configuration describe the
  login once it is configured (#515).
- The introspection endpoint, `POST /introspect` (RFC 7662 with SMART App
  Launch 2.2.0, Token Introspection): a client whose ceiling lists
  `system/introspect` authenticates by its assertion or presents a bearer
  token FerroSMART issued for its own issuer with that scope, and may
  introspect any client's token. An active token answers `scope`,
  `client_id`, `exp`, `iat`, `sub`, `aud`, `iss`, the grant's launch
  context and `fhirUser`; an expired, revoked, forged or unknown token
  answers `{"active": false}` alone (#518).
- The revocation endpoint, `POST /revoke` (RFC 7009): a confidential client
  by its assertion, a public client by `client_id`, each only for its own
  tokens. Revoking a refresh token revokes its grant with every token under
  it; an unknown token answers `200` (#518).
- The refresh token grant at the token endpoint (SMART App Launch 2.2.0,
  Refresh access token): a public client by `client_id`, a confidential
  one by its assertion, each only with its own token. Every refresh
  rotates the token; a rotated token presented again revokes its grant
  with every token under it (RFC 9700 §4.14.2). A `scope` may narrow the
  grant and never widen it, the rotated token keeps the grant's scope, and
  the answer carries the launch context. `[ferrosmart] refresh_idle`
  (thirty days) and `online_idle` (eight hours) set how long an
  `offline_access` and an `online_access` refresh token last unused, and
  an `online_access` one ends with its upstream session. A client
  registers `refresh_token` only beside `authorization_code`. The code
  exchange opens the grant and answers its first refresh token when the
  person granted `offline_access` or `online_access`, which the consent page
  offers only to a client whose ceiling lists it and that registers
  `refresh_token`; each login at the upstream provider is recorded as the
  session an `online_access` grant ends with, and withdrawing a remembered
  consent revokes its grants (#518).
- `POST /backchannel-logout`, the back-channel logout URI to register at
  the upstream provider (OpenID Connect Back-Channel Logout 1.0): a Logout
  Token that checks ends the upstream sessions it names and revokes their
  `online_access` grants with every token under them, leaving
  `offline_access` grants; a token that does not check answers `400` with an
  OAuth 2.0 error body, every answer `no-store` (#518).
- Migration 0005: the grants, the refresh tokens stored as their SHA-256,
  the upstream sessions an `online_access` grant ends with, and the grant
  of each access token, so revocation reaches every replica at once. The
  RFC 8414 metadata names both endpoints and their client authentication
  methods (#518).
- The release lane: a `ferrosmart-vX.Y.Z` tag builds `x86_64` and `aarch64`
  tarballs for GNU and musl libc, each with its checksum, a CycloneDX and an
  SPDX SBOM and SLSA Build Level 3 provenance signed through Sigstore, and
  the image `ghcr.io/ferrohealth/ferrosmart` for `linux/amd64` and
  `linux/arm64` on distroless static, pushed by digest with its provenance
  and SBOMs as OCI referrers. Every finding of a full scan of the image and
  the tarballs needs an OpenVEX judgement before the release publishes, and
  the image is tagged only once it carries no fixable HIGH or CRITICAL
  finding, and a weekly scan of the published image files an issue for a
  new fixable one. `compose.yaml` is the quickstart beside PostgreSQL,
  attached to every release (#519).
- The audit records, kept in FerroSMART's own store (migration 0007): every
  token request, issued or refused, is the ITI-71 audit event in the form
  of BALP 1.1.4's `IHE.IUA.71`, and every login at the upstream provider a
  DICOM User Authentication event of type Login, each a FHIR R4
  `AuditEvent` written through `ihe-atna`. An issued token and its record
  commit in one transaction; a token request whose record cannot be
  committed is answered `503` with no token, and a login whose record
  cannot be committed goes no further. A record names the client, the
  person's pairwise subject and the token's `jti`, never a token, an
  assertion, a verifier or a secret. The optional `[ferrosmart.audit.feed]`
  forwards the records to an Audit Record Repository over the ITI-20 ATX:
  FHIR Feed, and `GET /audit` reads them by subject and time with a token
  carrying `system/AuditEvent.rs` (#534).
- The Inferno SMART App Launch test kit lane: the kit's STU 2.2 suite runs
  in CI against FerroSMART with FerroEHR as the resource server, every
  exchange over TLS, and fails on any result that differs from the expected
  results, which hold each test to `pass` outside a listed exception. Group
  3, Backend Services, runs; the groups whose steps have not landed are
  listed as pending in every run (#520).
- Every other write FerroSMART makes for a person or a client commits with
  its audit record in one transaction: a code issued, a consent remembered
  or withdrawn, a token or a grant revoked, a refresh token rotated or
  reused, a code reused, and an upstream session ended (DICOM Logout). Their
  codes are in `urn:ferrosmart:audit-event`, our own design where no IHE or
  BALP pattern exists, and a write whose record cannot be committed does
  not happen (#554).
- The EHR launch API writes audit records (#558): a registration commits
  with its launch row and a redemption with its use in one audited
  transaction (`launch-registered`, `launch-redeemed`), and a refused
  registration or redemption is a `launch-refused` record. A launch whose
  record cannot be kept is not kept. No record holds the launch value or a
  context value.
- The patient picker of a standalone launch: a client that may ask for
  `launch/patient` at a FHIR resource server is shown, after the login and
  before the consent, a page that searches `Patient` by name or identifier
  as the signed-in person, with a token of FerroSMART's own carrying their
  pairwise `sub` and `fhirUser`, scope `user/Patient.rs`, living 30 seconds
  and revoked after the request. The chosen patient is read again as them,
  enters the launch context, and reaches the token response and the access
  token as an EHR launch's does. Every search and read writes the access
  record of Regulation (EU) 2025/327 Annex II 3.2 through `ehds-logging`,
  and a failed search is an error page (#516).

### Changed

- The consent, picker, management and error pages draw FerroSMART's own
  mark, the shield with the keyhole, through FerroUI 0.6.11
  (`view::shell::ferrosmart_mark`), in the brand's yellow fill roles, where
  they drew a key glyph; the error pages now lead with the same lockup
  (#612).
- `access_token_lifetime` above one hour is refused at load, as SMART App
  Launch 2.2.0, App Launch has access tokens live no longer (#604).
- FerroSMART authenticates to every upstream identity provider with
  `private_key_jwt` alone (OpenID Connect Core 1.0 §9).
  `[ferrosmart.upstream.private_key_jwt]` is required, and the keys
  `client_secret` and `client_secret_file` are gone from
  `[ferrosmart.upstream]`, so a configuration that names one is refused at
  load, as is a public upstream client. Each assertion names the provider's
  issuer as its sole `aud` and is typed `client-authentication+jwt`
  (RFC 10070 §4). The Okta example moves to a public key on the
  integration, the ZITADEL bootstrap to Private Key JWT with the
  application key ZITADEL generates, held under its key id, and the README,
  the architecture and the book describe all four providers in one shape:
  login, client authentication, `fhirUser`, roles and how each is tested
  (#619).
- The Keycloak example authenticates FerroSMART with `private_key_jwt`: the
  realm's client takes the `client-jwt` authenticator and reads
  FerroSMART's `{issuer}/upstream-jwks`, so `compose.keycloak.yaml` and the
  CI lanes make an `upstream_assertion_key` in place of a
  `keycloak_client_secret` (#569).
- The audit lane takes `ihe-atna` and `ehds-logging` 0.23. Their FHIR Feed
  sends through FerroSMART's own outbound client as a `FeedClient`
  (`audit_feed`), so FerroSMART links one copy of `ferrohealth-smart` with no
  `[patch.crates-io]` in the workspace (#549).

### Fixed

- A Backend Services access token lives at most five minutes, whatever
  `access_token_lifetime` says, as SMART App Launch 2.2.0, Backend
  Services, Issue Access Token has `expires_in` not exceed 300 (#603).
- A client assertion sent with a `client_id` other than its `iss` is
  refused with `invalid_client`, as SMART App Launch 2.2.0, Client
  Authentication: Asymmetric, Signature Verification requires (#601).
- An expired client assertion whose signature holds is refused as
  `invalid_client` with the description "the client_assertion has
  expired", told apart from one that does not verify (RFC 7523 §3). The
  examples of SMART App Launch 2.2.0 §9 run as test vectors (#609).
- The SMART configuration lists every capability FerroSMART supports and
  nothing else (SMART App Launch 2.2.0, Conformance, Capabilities): it adds
  `authorize-post`, `permission-offline`, `permission-online`,
  `context-standalone-patient` when the patient picker can search a
  resource server, and `context-style` when `[ferrosmart.branding]
  smart_style_url` is set. It names
  `token_endpoint_auth_signing_alg_values_supported` beside
  `private_key_jwt`, and `scopes_supported` lists the identity, launch
  context and refresh scopes FerroSMART honours (#600).
- The token endpoint answers a request from one of the client's registered
  origins, the origins of its redirect URIs, with
  `Access-Control-Allow-Origin` and `Vary: Origin`, so a browser app can
  read its token response (SMART App Launch 2.2.0, Considerations for CORS
  support). Every other origin gets no CORS header (#560).

[Unreleased]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.28.2...HEAD
[0.28.2]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.28.1...ferrosmart-v0.28.2
[0.28.1]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.28.0...ferrosmart-v0.28.1
[0.28.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.27.1...ferrosmart-v0.28.0
[0.27.1]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.27.0...ferrosmart-v0.27.1
[0.27.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.26.1...ferrosmart-v0.27.0
[0.26.1]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.26.0...ferrosmart-v0.26.1
[0.26.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.25.0...ferrosmart-v0.26.0
[0.25.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.24.0...ferrosmart-v0.25.0
[0.24.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.23.0...ferrosmart-v0.24.0
[0.23.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.22.0...ferrosmart-v0.23.0
[0.22.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.21.1...ferrosmart-v0.22.0
[0.21.1]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.21.0...ferrosmart-v0.21.1
[0.21.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.20.0...ferrosmart-v0.21.0
[0.20.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.19.0...ferrosmart-v0.20.0
[0.19.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.18.0...ferrosmart-v0.19.0
[0.18.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.17.0...ferrosmart-v0.18.0
[0.17.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.16.0...ferrosmart-v0.17.0
[0.16.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.15.0...ferrosmart-v0.16.0
[0.15.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.14.2...ferrosmart-v0.15.0
[0.14.2]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.14.1...ferrosmart-v0.14.2
[0.14.1]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.14.0...ferrosmart-v0.14.1
[0.14.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.13.0...ferrosmart-v0.14.0
[0.13.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.12.2...ferrosmart-v0.13.0
[0.12.2]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.12.1...ferrosmart-v0.12.2
[0.12.1]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.12.0...ferrosmart-v0.12.1
[0.12.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.11.1...ferrosmart-v0.12.0
[0.11.1]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.11.0...ferrosmart-v0.11.1
[0.11.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.10.0...ferrosmart-v0.11.0
[0.10.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.9.0...ferrosmart-v0.10.0
[0.9.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.8.0...ferrosmart-v0.9.0
[0.8.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.7.0...ferrosmart-v0.8.0
[0.7.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.6.0...ferrosmart-v0.7.0
[0.6.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.5.0...ferrosmart-v0.6.0
[0.5.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.4.0...ferrosmart-v0.5.0
[0.4.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.3.0...ferrosmart-v0.4.0
[0.3.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.2.0...ferrosmart-v0.3.0
[0.2.0]: https://github.com/FerroHEALTH/FerroSMART/compare/ferrosmart-v0.1.0...ferrosmart-v0.2.0
[0.1.0]: https://github.com/FerroHEALTH/FerroSMART/releases/tag/ferrosmart-v0.1.0
