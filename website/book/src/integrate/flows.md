<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# Launch an app

**For:** integrators who write a SMART app.

An app finds FerroSMART through the FHIR or openEHR server it wants to
reach: the server's own `.well-known/smart-configuration` names FerroSMART's
`authorization_endpoint` and `token_endpoint`. Everything below follows
[SMART App Launch 2.2.0](https://hl7.org/fhir/smart-app-launch/STU2.2/).
[How FerroSMART decides a token](../explanation/token-decision.md) explains
what FerroSMART weighs at each step.

## The standalone launch

1. **Authorize.** The app sends the person to `{issuer}/authorize` with a
   `GET` or a form `POST`: `response_type=code`, its `client_id`, a
   registered `redirect_uri`, `scope`, `state`, a PKCE `code_challenge`
   with `code_challenge_method=S256`, and `aud`, the base URL of the server
   the token is for (`resource` is taken as a synonym). SMART requires the
   app to send `aud`, so send it. A deployment that configures one resource
   server takes a missing `aud` as that server, as its token endpoint does
   for `resource`; with two or more, a request without `aud` is refused. An
   `aud` FerroSMART does not serve is refused. An unknown client or redirect URI is shown to
   the person and never redirected to.
2. **Log in.** FerroSMART sends the person to the identity provider and
   back to `{issuer}/callback`. When the app's client may use more than one
   provider (its `upstreams`, or every provider when it names none), the
   person first chooses one at `{issuer}/login`.
3. **Pick the patient.** When the app asks for `launch/patient` and the
   server can be searched, FerroSMART shows its patient picker. A
   standalone app that asks a `patient/` scope without `launch/patient` is
   treated as asking it, and the granted `scope` says so. A patient
   whose `fhirUser` names their own `Patient` at that server (or at the
   FHIR server paired with the openEHR server asked) sees no picker: their
   own record, read for them by FerroSMART's own SMART Backend Services
   client (`system/Patient.rs`), is the context, and they get the app's
   `patient/` scopes without a role at the identity provider. At a FHIR
   server the person searches by name or identifier
   (`GET [base]/Patient`); at an openEHR server whose
   `[[ferrosmart.resource]]` names a `subject_namespace`, the person enters
   the patient's identifier and FerroSMART looks the EHR up
   (`GET [base]/ehr?subject_id=…&subject_namespace=…`). At an openEHR
   server paired with its platform's FHIR server (`fhir_base`), the person
   searches the FHIR server instead, and FerroSMART looks the chosen
   patient's EHR up by the identifier `subject_system` names, so the
   context carries both `patient` and `ehrId`. At an openEHR server that
   lists purposes of use (`[[ferrosmart.resource.purpose]]`), a
   professional chooses one on the picker page, and the lookups send it
   in the server's purpose header. The search runs as
   the person, under a grant of theirs to FerroSMART for that one server
   whose token lives 30 seconds and is revoked after the request, so the
   server's rules decide which patients they see, and a server that
   exchanges the token onward finds the person's own grant. The chosen patient is read again as them before
   it enters the context. When the app also asks for `launch/encounter` at
   a FHIR server, the picker then lists that patient's encounters
   (`GET [base]/Encounter?patient=…&_sort=-date`, the latest 20 as the person, with the scope
   `user/Encounter.rs`); the person chooses one or goes on without, and
   the chosen encounter is read again and must belong to the patient.
   Before a search, the picker offers the patients the person chose at
   that server within `[ferrosmart.picker] recent_retention` (30 days by
   default), each read again as them first, so a patient they may no
   longer see is left out. At a FHIR server whose `[[ferrosmart.resource]]`
   names `assigned`, it also lists the patients of the professional's
   active care teams (`GET [base]/CareTeam?participant=…&status=active&_include=CareTeam:patient`)
   or encounters in progress
   (`GET [base]/Encounter?participant=…&status=in-progress&_include=Encounter:patient`),
   as the person. The person forgets their recent patients on the
   management page.
4. **Consent.** The person approves the scopes on the consent page
   ([the consent rules](../configure/consent.md)).
5. **The code.** FerroSMART redirects to the app with `code`, the `state` as
   sent, and `iss` (RFC 9207). The code lives 60 seconds and is single use;
   a second use revokes everything the first one issued.
6. **The token.** The app posts to `{issuer}/token` with
   `grant_type=authorization_code`, the `code`, the same `redirect_uri` and
   the `code_verifier`, a public client with its `client_id`, a confidential
   one with its client assertion.

The console draws each step's screen ([Run your own consent UI](consent-ui.md)).

![The patient picker, step 1 of 3: the purpose of use Treatment, a search by name, and four synthetic patients it found, each with their birth date and sex and an identifier masked behind Reveal: one is chosen, one is marked Inactive, and one is marked Merged and offers the record to use in its place](img/picker.png)

The patient picker, with a search and its results.
[Dark theme](img/picker-dark.png).

![A search with more matches than the picker shows: the line above the list says that more patients match than the 20 shown and asks for more of the name or an identifier](img/picker-more.png)

A search with more patients than the picker shows. It shows 20.
[Dark theme](img/picker-more-dark.png).

![The patient picker's Chosen lately tab: the three patients the person chose at this server lately, each with their birth date and sex and a masked identifier, one of them marked Inactive](img/picker-recent.png)

The patients the person chose lately.
[Dark theme](img/picker-recent-dark.png).

![The patient picker's Assigned to you tab: the three patients on the person's care team, each with their birth date and sex and a masked identifier, one marked Inactive and one Merged, under a line that says more are assigned](img/picker-assigned.png)

The patients assigned to the person.
[Dark theme](img/picker-assigned-dark.png).

![Step 2 of 3, Choose an encounter: the chosen patient with a Change link, two encounters with their start time and status, a line that says only the latest are shown, Continue without an encounter and Continue](img/picker-encounter.png)

The encounters of the chosen patient.
[Dark theme](img/picker-encounter-dark.png).

![Step 3 of 3, Allow Ward Board to use your data: who is signed in, the chosen patient and purpose with a Change link, the access the app gets and why the person is not asked for each part, and Allow and Deny](img/picker-consent.png)

The consent step that ends the picker.
[Dark theme](img/picker-consent-dark.png).

![Step 3 of 3 for an app that registered itself: above the chosen patient a warning says that its name, logo and links are its own and that no administrator has checked them](img/picker-consent-self-registered.png)

The same step for an app that registered itself.
[Dark theme](img/picker-consent-self-registered-dark.png).

![The consent page, Allow Ward Board to use your data: who is signed in, each scope the app asks for in words with a tick box and its actions, how long the access lasts, the choice to remember it, and Allow and Deny](img/consent.png)

The consent page of an app that reads the person's record.
[Dark theme](img/consent-dark.png).

![The consent page of an app that registered itself: above the scopes a warning says that its name, logo and links are its own and that no administrator has checked them; there is no choice to remember it](img/consent-self-registered.png)

The consent page of an app that registered itself (RFC 7591 §5).
[Dark theme](img/consent-self-registered-dark.png).

When a request cannot go on, the console tells the person and never sends
them to an address FerroSMART has not checked.

![The page titled "This app is not registered here": the app asked to be sent back to an address the server does not know, with the details for the app's supplier behind a disclosure](img/error.png)

A request from an app with a return address nobody registered.
[Dark theme](img/error-dark.png).

![The page titled "This sign-in has ended": it took longer than 10 minutes or was already finished, nothing was shared, and a reference and time to give the service desk](img/expired.png)

A sign-in that lapsed.
[Dark theme](img/expired-dark.png).

![The page titled "Ward Board needs a role you do not have": the person holds no role that grants what the app asks for, the roles that would, and Return to Ward Board](img/no-access.png)

A person no role grants a scope the app asked for.
[Dark theme](img/no-access-dark.png).

![The page titled "Ward Board asks for access this server does not give it": no role would change that, ask the supplier or the administrator, and Return to Ward Board](img/no-access-app.png)

An app whose registration does not allow what it asks, whatever the role.
[Dark theme](img/no-access-app-dark.png).

![The page titled "This page does not exist", with a reference and time to give the service desk](img/not-found.png)

An address the console does not know.
[Dark theme](img/not-found-dark.png).

The token response carries `access_token`, `token_type: Bearer` (a value
compared without regard to case, RFC 6749 §5.1),
`expires_in`, the granted `scope`, an `id_token` when `openid` was granted,
a `refresh_token` when a refresh scope was, and the launch context:
`patient` (or `ehrId` at an openEHR server), `encounter`, `fhirContext`,
`need_patient_banner`, `intent` and `tenant` as the launch set them, and
`smart_style_url` when the deployment configures one. Every token response
carries `Cache-Control: no-store` and `Pragma: no-cache`. A browser app's
token request from one of its registered origins, the origins of its
redirect URIs, gets a CORS answer for that origin; any other origin gets
none.

### A pushed request

An app can push its authorization request first (RFC 9126): it posts the
same parameters to `POST {issuer}/par`, authenticating as it does at the
token endpoint, and gets `201` with a `request_uri` that lives 60 seconds.
It then sends the browser to `/authorize` with its `client_id` and that
`request_uri` alone. FerroSMART takes the pushed request once; a second use,
a lapsed one or another client's answers the page that says the request
lapsed. A deployment that sets `require_pushed_authorization_requests`, or
a client registered with it, refuses a request that was not pushed with
`invalid_request`.

### Sender-constrained tokens

A token request that carries a `DPoP` proof of `POST {issuer}/token` gets a
token of type `DPoP` whose `cnf.jkt` is the thumbprint of the proof's key
(RFC 9449 §5, §6.1); a proof that does not hold, or one used before, is
refused with `invalid_dpop_proof`. A public client's refresh token is bound
to that key too, and refreshing it takes a proof of the same key. A client
registered with `tls_client_certificate_bound_access_tokens` gets a token
whose `cnf` carries the `x5t#S256` of the certificate its mutual-TLS
connection presented (RFC 8705 §3.1), and is refused without one.
Introspection answers the token's `cnf`. The metadata names
`dpop_signing_alg_values_supported`, and
`tls_client_certificate_bound_access_tokens` is `true` when `[server.tls]`
asks clients for a certificate.

## The EHR launch

The EHR first gives FerroSMART the context and gets a `launch` value back,
then opens the app with `iss` and `launch`
([the EHR launch API](ehr-launch.md)). The app asks for the `launch` scope
and passes the value to `/authorize`; the rest is the standalone flow
without the picker, and the token response carries the context the EHR
registered.

## What an app should expect

Three behaviours are fixed. Each one protects the person or the deployment,
and an app works with it in the way described here.

**A remembered choice covers the scopes asked, or fewer.** Ask for the
same scopes on each launch, so a choice the person remembered applies; a
request for more shows the consent page again
([the consent rules](../configure/consent.md)).

**Access tokens live five minutes.** `access_token_lifetime` defaults to
five minutes, the same default Keycloak uses. An app that works longer than
that asks for `online_access`, a refresh token that lives while the person's
login at the identity provider does, or `offline_access`, one that outlives
it, and refreshes before the token expires (SMART App Launch 2.2.0, Refresh
access token). The authorization server metadata lists `refresh_token` in
`grant_types_supported` (RFC 8414 §2), so a client that reads it knows the
grant is served.

**FerroSMART's pages refuse to be framed.** Every page answers with
`frame-ancestors 'none'` and its cookie is `SameSite=Lax`, which keeps
another site from overlaying the consent page (clickjacking, RFC 9700
§4.16). Microsoft Entra ID's sign-in refuses framing as well. An app that
runs inside an EHR's iframe opens the authorization request in a new window
or tab, and that window returns to the app's redirect URI as usual.

## The tokens

An access token is an RFC 9068 JWT, `typ` `at+jwt`, signed with a key
published at `{issuer}/jwks`: `RS256`, or `ML-DSA-65` (RFC 9964) for a
client whose `id_token_signed_response_alg` names it. It carries `iss`, `sub`, `aud`,
`client_id`, `iat`, `exp`, `jti` and `scope`, and the context the response
carried: `patient`, `encounter`, `fhirUser`, and `ehrId` at an openEHR
server. Its `aud` is the one base the request named. It lives
`access_token_lifetime`, five minutes by default.

A person's `sub` is pairwise: derived from the identity provider's issuer
and `sub`, so two providers never collide and the provider's identifier
never reaches a resource server. The ID Token, signed with the same algorithm, carries
`iss`, `sub`, `aud`, `exp`, `iat`, `nonce` when the app sent one,
`auth_time`, and `fhirUser` when `fhirUser` was granted. When the client's
ceiling lists `profile` or `email` and the app asks for them, the ID Token
also carries `name`, `preferred_username`, `given_name`, `family_name`
and `birthdate` (`profile`) and `email` and `email_verified` (`email`) as
the identity provider sent them; a wallet login adds the PID's
`place_of_birth` and `nationalities` under `profile`. A standard
OpenID Connect library can then show who is signed in. The `sub`
stays pairwise.

## Backend Services

A system with no person uses the client credentials grant with a client
assertion (SMART App Launch 2.2.0, Backend Services):

```http
POST /token HTTP/1.1
Host: smart.example.org
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials
&scope=system%2FObservation.rs
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer
&client_assertion=eyJ...
&resource=https%3A%2F%2Fehr.example.org%2Ffhir
```

`resource` names the server (RFC 8707); it may be left out when FerroSMART
serves one server alone, and FerroSMART's own issuer is a resource too, for
the introspection and audit endpoints. The granted scope is the request
within the client's ceiling, and the response has no refresh token. The
token's `sub` is the client id, and it lives at most five minutes, whatever
`access_token_lifetime` says (SMART App Launch 2.2.0, Backend Services).

## Refresh, introspection and revocation

**Refresh.** A refresh token comes with `offline_access` or
`online_access` granted. `grant_type=refresh_token` with the token, and a
`scope` equal to the grant's or narrower, returns a new access token. A
public client, or a confidential client whose tokens are not
sender-constrained, also gets a new refresh token: FerroSMART rotates its
refresh token on each use. A confidential client whose tokens are bound by
DPoP or its certificate gets none and keeps its refresh token, whose idle
time starts again (FAPI 2.0 Security Profile §5.3.2.1). A rotated token presented again revokes the grant with every token
under it, except within 10 seconds of its rotation: the same client
presenting it again then gets the same new refresh token and a fresh access
token, so a retry after a lost response, or two tabs or two backend
instances refreshing at once, keeps the grant. A repeat after the window,
by another client, or once the new refresh token was used, is a replay. An `offline_access` token lapses after
`refresh_idle` unused; an `online_access` token after `online_idle`, or when
the person's login at the identity provider ends through back-channel or
front-channel logout, or at FerroSMART's end-session endpoint. For a person
with a role both also end with the role. Where the identity provider cannot be
asked or gives no answer, they end `role_access_lifetime` after it last
confirmed the role, at the login or at a later refresh. The refresh then
answers `invalid_grant`, or fewer scopes when some of the roles are left. Read
the `scope` of every answer. A `server_error` ends nothing: keep the refresh
token and try again later.

**Logout.** An app sends the person to `end_session_endpoint`
(`{issuer}/logout`, OpenID Connect RP-Initiated Logout 1.0) with the ID
Token FerroSMART gave it as `id_token_hint`, and optionally a
`post_logout_redirect_uri` the client registered under
`post_logout_redirect_uris` and a `state`. FerroSMART asks the person to
confirm, ends their `online_access` grants (an `offline_access` grant
lives on), and sends the browser to the identity provider's own logout
when it has one. The browser then comes back to the app's
`post_logout_redirect_uri` with the `state`, or, when the app sent no
`id_token_hint`, to the console's signed-out page. A hint FerroSMART did
not issue, a `client_id` that is not the hint's audience, or a redirect URI
the client did not register is a page and no redirect.

![The page titled "Log out of Example Hospital?": the apps signed in with this login, two that stop now and one that keeps working while the person is away, the app that asked, and Log out and Stay signed in](img/logout-confirm.png)

The end-session endpoint's confirmation.
[Dark theme](img/logout-confirm-dark.png).

![The page titled "You are logged out": the person's apps stopped working on this device, with the advice to close the browser on a shared computer](img/signed-out.png)

The page after a logout the app sent no `id_token_hint` with.
[Dark theme](img/signed-out-dark.png).

![The page titled "You are still logged in": nothing changed, and the person's apps keep working on this device](img/stayed.png)

The page after Stay signed in.
[Dark theme](img/stayed-dark.png).

![The page titled "Sign in to Ward Board": the accounts the app's people may use, here a hospital account, the EUDI Wallet and a partner region login, and Continue](img/sign-in.png)

The chooser of an app whose people log in at more than one provider.
[Dark theme](img/sign-in-dark.png).

![The sign-in page of an app that registered itself: the line under the accounts says that it registered itself and that no administrator has checked it](img/sign-in-self-registered.png)

The chooser of an app that registered itself.
[Dark theme](img/sign-in-self-registered-dark.png).

![The page titled "Your login is not strong enough here": the login's level Low beside the Substantial the app needs, the ways to sign in again, Continue and Cancel](img/step-up.png)

The page of a login below the level of assurance the app asks for.
[Dark theme](img/step-up-dark.png).

![The page titled "Sign in with your EUDI Wallet": the three steps, the person identification data the wallet is asked for, Open wallet on this device, and how long the page waits for the wallet](img/wallet.png)

The page of an app whose people log in with their EUDI Wallet. Its link
opens the wallet on the same device.
[Dark theme](img/wallet-dark.png).

![The page titled "Your wallet shared your data": the sign-in goes on in the window the wallet opened, and this one can be closed](img/wallet-presented.png)

The page left behind once the wallet presented.
[Dark theme](img/wallet-presented-dark.png).

**Introspection.** `POST {issuer}/introspect` (RFC 7662) answers for any
token FerroSMART issued. The caller is a confidential client that
authenticates as at the token endpoint, by its `private_key_jwt` assertion
or its client secret (HTTP Basic or the form), or presents a bearer token
FerroSMART issued for its own issuer; either way it holds
`system/introspect` in its ceiling. A gateway that introspects with
`client_secret_basic`, such as Apache APISIX, registers as a confidential
symmetric client. A public client cannot introspect. An
active token's answer carries `active: true`, `scope`, `client_id`, `exp`,
the launch context of the original response, and `iss` and `sub` of an ID
Token that was issued; anything else answers `{"active": false}` alone.

**Revocation.** `POST {issuer}/revoke` (RFC 7009) takes a token the calling
client holds: a confidential client authenticates, a public client sends
its `client_id`. Revoking a refresh token revokes its grant with every token
under it; revoking an access token revokes that token. An unknown token
answers `200`; another client's token is refused with `invalid_grant`
(RFC 6749 §5.2, which RFC 7009 §2.2.1 answers by).
