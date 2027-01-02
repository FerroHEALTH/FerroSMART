<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# Run your own consent UI

**For:** integrators who show the consent step in their own product.

FerroSMART draws no screen of its own: `[ferrosmart.interaction]` names
the UI it sends the browser to, the FerroSMART console unless you run your
own, and that UI's back end reads what to show and sends the person's decision
through the interaction API. FerroSMART keeps every decision that matters:
who the person is, what may be offered, whether a page is needed at all,
the code and the tokens. Your UI never sees the person's credentials or a
code, and never says who the person is. RFC 6749 §4.1.1 leaves to the
server how it asks the person; the API is FerroSMART's own design.

The patient, encounter and purpose choices of a standalone launch go
through the same challenge ([below](#the-patient-encounter-and-purpose)),
and the choice of the identity provider a person logs in at has its own
`login` challenge ([below](#the-login-provider)), as an error that ends a
request has its `error` challenge ([below](#errors-that-end-a-request)).
A logout's confirmation has its `logout` challenge
([below](#logout)), and the management page its `manage` challenge
([below](#the-management-page)). The management visit's choice of an
identity provider is a `login` challenge with `client` set to `null`,
offering every identity provider the management page offers.

## Register the UI's client

Your UI's back end is a confidential client with its JWK Set, the client
credentials grant and `system/interaction` in its ceiling. Apply its
document with `ferrosmart client apply`:

```json
{
  "client_id": "consent-ui",
  "client_name": "Example consent UI",
  "token_endpoint_auth_method": "private_key_jwt",
  "jwks_uri": "https://consent.example.org/jwks.json",
  "scope": "system/interaction",
  "grant_types": ["client_credentials"]
}
```

Then name the UI and its client:

```toml
[ferrosmart.interaction]
url = "https://consent.example.org/"
client_id = "consent-ui"
```

`url` is an `https` URL with no query and no fragment, or plain `http` on
a loopback host, as the issuer may be. FerroSMART refuses the client's
calls when the client is not an administrator's `private_key_jwt` client.

## Get a token

Ask FerroSMART's token endpoint for a token for FerroSMART itself:

```text
POST {issuer}/token
grant_type=client_credentials
&scope=system/interaction
&resource={issuer}
&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
&client_assertion=<your signed assertion>
```

Send it as `Authorization: Bearer <token>` on every call below. A token of
another client, or without `system/interaction`, is refused with `403`
and `insufficient_scope`.

## The consent step

1. Where FerroSMART would draw its consent page, it sends the browser to
   `https://consent.example.org/?challenge=<c>`. The challenge lives as
   long as the authorization request, at most 10 minutes.
2. Your back end reads `GET {issuer}/interaction/challenges/<c>`:

   ```json
   {
     "kind": "consent",
     "consent": true,
     "basis": null,
     "client": {
       "client_id": "app",
       "client_name": "Example App",
       "client_uri": "https://app.example.org/",
       "logo_uri": "https://app.example.org/logo.png",
       "policy_uri": "https://app.example.org/privacy",
       "tos_uri": null,
       "registered_by": "admin"
     },
     "person": { "name": "Example Clinician" },
     "aud": "https://ehr.example.org/fhir",
     "locale": "en",
     "scopes": [
       { "scope": "openid", "fixed": true, "words": "Who you are, by OpenID Connect", "operations": [] },
       { "scope": "user/Observation.rs", "fixed": false, "words": "User · Measurements and test results (Observation)", "operations": ["Read", "Search"] }
     ],
     "remembered": false,
     "remembered_scopes": [],
     "remember_allowed": true,
     "fhir_user_unknown": false,
     "own_record_merged": false,
     "representative": false,
     "prompt": [],
     "consent_text": null,
     "expires_at": 1764763200
   }
   ```

   Show each scope whose `fixed` is `false` with a box the person can
   clear; the fixed ones are granted with the decision. `words` are in the
   first of the request's `ui_locales` FerroSMART has words in, named by
   `locale`. Offer a remember box only when `remember_allowed` is `true`:
   an app that registered itself (`registered_by` `self`) is asked every
   time. Say on the page, above the scopes, that such an app registered
   itself, that its name, logo and links are its own, and that no
   administrator has checked them (RFC 7591 §5). When `remembered` is `true`, the person remembered a consent the
   request still asks about, such as for an app whose redirect URI does not
   prove its identity: start from that decision, with the remember box
   ticked and only the scopes in `remembered_scopes` ticked. Show
   `consent_text`, the deployment's own words, when it is set.
   When `fhir_user_unknown` is `true`, the app asked who the person is as a
   FHIR resource and their account is linked to no single record here, so
   the app is not told: say so, and ask the person to have the account
   linked by its administrator.
   When `own_record_merged` is `true`, the app gets the person's own record,
   which was merged into another one that FerroSMART could not open for them:
   say that it may not be complete, and ask the person to have the account
   corrected by its administrator. `null` says that the record could not be
   read again, so FerroSMART does not know.
   When `representative` is `true`, the record server decides which records the
   person opens, their own or that of somebody they act for. Ask for a number,
   and say one thing when a search finds nothing: a number with no record and a
   record that is not for them are answered alike. `429` with
   `too_many_lookups` means that ten lookups in an hour opened nothing. Say on
   the page that the access log shows their name.
3. Your back end sends the decision:

   ```text
   POST {issuer}/interaction/challenges/<c>/accept
   Content-Type: application/json

   { "scope": "user/Observation.rs", "remember": true }
   ```

   or `POST {issuer}/interaction/challenges/<c>/reject` with no body.
   `scope` lists the scopes the person kept, space-separated, each one the
   challenge offered. Either call answers:

   ```json
   { "redirect_to": "https://smart.example.org/interaction/return?verifier=…" }
   ```

4. Send the browser to `redirect_to` within 60 seconds. FerroSMART checks
   that it is the browser that began the request, then sends it to the app
   with a code, or with `access_denied` after a reject.

## The patient, encounter and purpose

A standalone launch that asks for `launch/patient` (and `launch/encounter`
at a FHIR server) still needs its context, so FerroSMART sends the browser
to your UI from its picker step with a challenge that adds:

```json
{
  "consent": false,
  "basis": "administrative",
  "needs": ["patient", "encounter"],
  "patient": null,
  "patient_details": null,
  "purpose": null,
  "purposes": [],
  "patients": { "recent": [], "assigned": [], "assigned_more": false }
}
```

- `needs` lists what the accept must choose. `patient` holds the patient
  already in context, the one an EHR launch names or a patient's own record,
  and `patient_details` who that is, read as the person. Show the name on
  every step. `patient_details` is `null` when the read did not return the
  patient; say that you could not name them.
- `consent` is `false` when the consent is already answered, and `basis`
  says by what: `administrative`, an administrator's registration for a
  professional; `first-party`, the organisation's own app; or `remembered`,
  a consent the person gave before. Show the choices then, and before the
  person accepts, the scopes as text with their `operations` and why you do
  not ask about them: the accept grants every one. Send no `scope` and no
  `remember`.
- Search with `GET {issuer}/interaction/challenges/<c>/patients?name=&identifier=`.
  At an openEHR server without a FHIR pairing, send `identifier` alone,
  the patient's subject id; it finds at most one EHR.
- A search answers at most 20 `patients`, with `more` set when the server
  holds others. Say so and ask for a narrower search; never show 20 as the
  number found. `assigned_more` says the same of the assigned patients.
- Say what each patient's record is. `active` is `false` for a record that is
  not in active use (FHIR R4 `Patient.active`): show it as inactive; it can
  be chosen. `merged` is `true` for a record that was merged into another and
  must no longer be used (`Patient.link` of type `replaced-by`): show it, and
  offer `merged_into`, the record to use in its place, instead. An accept that
  names a merged record is refused with `access_denied`. `merged_into` is
  `null` when the person may not see that record; say so. All three are `null`
  at an openEHR server without a FHIR pairing, which does not say.
- Where `purposes` lists more than one purpose of use, send `purpose` with
  the first search. FerroSMART keeps it for the request, and an accept
  naming another is refused.
- An openEHR server may want to know why the person opens the record. The
  search or the accept is then `403` with the error `reason_required`. Ask
  the person, in at most 1000 characters, and say that the answer is kept in
  the patient's access record. Send the same search again with the header
  `x-access-reason`, the text as percent-encoded UTF-8 (`encodeURIComponent`
  in JavaScript), and the accept with the text itself as `reason`. Keep the
  reason for this patient alone, and never in a URL, a store or a log.
- List a patient's encounters with
  `GET {issuer}/interaction/challenges/<c>/patients/<id>/encounters`:
  the 20 latest `encounters`, with `more` set when there are older ones.
- Accept with the choices:

  ```json
  { "patient": "p-1", "encounter": "e-2" }
  ```

  FerroSMART reads the patient and the encounter again as the person
  before they enter the launch context. Without `encounter`, the app is
  not granted `launch/encounter`.

## The login provider

When the app may log in at more than one identity provider, FerroSMART
sends the browser to your UI before the login, with a challenge of kind
`login`:

```json
{
  "kind": "login",
  "client": { "client_id": "app", "client_name": "Example App", "registered_by": "admin" },
  "upstreams": [
    { "name": "staff", "label": "Hospital staff", "protocol": "oidc" },
    { "name": "patients", "label": "Patients", "protocol": "oidc" }
  ],
  "login_hint": "someone@example.org",
  "ui_locales": "nl en",
  "expires_at": 1764763200
}
```

Show one button per provider, never a field for a password: the person's
credentials go only to the provider. Send the choice:

```text
POST {issuer}/interaction/challenges/<c>/login
Content-Type: application/json

{ "upstream": "staff" }
```

and send the browser to the `redirect_to` it answers. FerroSMART checks
that it is the browser that began the request, then starts that provider's
login with the app's `prompt`, `max_age`, `login_hint` and `ui_locales`.
When the person chooses the EUDI Wallet, the answer is no `redirect_to`
but the wallet's link, and FerroSMART's own `/wallet` page where the entry
also offers the browser's Digital Credentials API:

```json
{ "wallet": { "link": "eu-eaap://?client_id=…&request_uri=…", "page": "https://smart.example.org/wallet" } }
```

Show the link as a button on the same device. The challenge's
`presentation.state` turns from `waiting` to `presented` once the wallet
answered; the wallet then sends the browser back to FerroSMART itself, which
checks that it is the browser that began the request. FerroSMART offers no
QR code for a wallet on another device: on a remote login the response code
that ties the wallet's answer to the browser does not hold across devices
(OpenID4VP 1.0 §14.2), and HAIP 1.0 §5.1 recommends the same-device flow
alone.

`login_hint` reaches an OpenID Connect provider only; a SAML 2.0 provider
and the EUDI Wallet have no such hint and do not receive it. It is a hint:
FerroSMART never takes it as who the person is.

## Errors that end a request

When a request fails in the browser, such as a form that does not hold or
a person no role grants a scope to, FerroSMART sends the browser to your
UI with a challenge of kind `error`:

```json
{
  "kind": "error",
  "error": "no_scope",
  "client": { "client_id": "app", "client_name": "Example App", "registered_by": "admin" },
  "roles": ["clinician"],
  "redirect_to": "https://app.example.org/callback?error=access_denied&state=…&iss=…",
  "expires_at": 1764763200
}
```

`error` names the fault. On `no_scope`, `roles` names the roles that would
grant a scope the app asked for, and `redirect_to` sends the browser back
to the app with `access_denied`.

A failure with no live request in the browser, and every failure when the
browser comes back to `/interaction/return`, goes to your UI's error page:
`error` beside your `url`, with the fault's code alone as `code`. With
`url = "https://ui.example.org/interaction"`, a lapsed request lands on
`https://ui.example.org/error?code=lapsed`. The codes are `unknown_client`,
`unknown_redirect`, `lapsed`, `other_browser`, `bad_request`,
`no_own_record`, `record_refused`, `assurance`, `refused`, `server_error` and `no_scope`.

## Logout

When an app sends the person to `{issuer}/logout`, FerroSMART checks the
request (OpenID Connect RP-Initiated Logout 1.0) and sends the browser to
your UI to confirm, with a challenge of kind `logout`:

```json
{
  "kind": "logout",
  "client_id": "app",
  "deployment": "Example Hospital",
  "person_known": true,
  "returns_to_app": true,
  "apps": [
    { "client_id": "app", "client_name": "Example App", "stops": true },
    { "client_id": "reports", "client_name": "Monthly Reports", "stops": false }
  ],
  "expires_at": 1764763200
}
```

`apps` lists each app with live access to the person's data when an ID
Token hint names them, and is empty otherwise. `stops` is `true` when the
logout ends all of the app's access, and `false` for an app holding
`offline_access`, which keeps working while the person is away.

Accept with `POST {issuer}/interaction/challenges/<c>/accept` and an empty
JSON object to log the person out: their `online_access` grants end and
the browser goes on to the identity provider's logout, then back to the
app when `returns_to_app` is `true`. Reject to keep them. Either answers
`redirect_to`, which the browser follows within 60 seconds.

## The management page

`{issuer}/manage` stays the address apps link to for managing access. With
your UI configured, FerroSMART logs the person in and sends the browser to
your UI with a challenge of kind `manage`:

```json
{
  "kind": "manage",
  "person": { "name": "Example Clinician", "sub": "…" },
  "apps": [
    {
      "client_id": "app",
      "client_name": "Example App",
      "remembered": true,
      "servers": [
        {
          "aud": "https://ehr.example.org/fhir",
          "scopes": [
            { "scope": "user/Observation.rs", "fixed": false, "words": "User · Measurements and test results (Observation)", "operations": ["Read", "Search"] }
          ]
        }
      ],
      "access": "offline",
      "organisation": false,
      "first_party": false
    }
  ],
  "recent_patients": 3,
  "access_token_lifetime": 300,
  "expires_at": 1764763200
}
```

`servers` lists what the app may do at each resource server: the union of
every live grant and every remembered consent, without a scope another one
covers. Show each scope with its `operations`, so the person sees whether
the app may only read or also change and delete. `remembered` is `true` when
the person's consent is remembered; an app with neither `remembered` nor an
`access` holds an access token alone, which ends by itself.

A disconnected app gets no new access. A resource server that validates
tokens itself accepts one already issued until it expires, so tell the person
that this access ends within `access_token_lifetime` seconds.

The challenge stays usable for the visit's 10 minutes. Disconnect an app
with `POST {issuer}/interaction/challenges/<c>/disconnect` and
`{ "client_id": "app" }`, forget the recent patients with `POST .../forget`,
and end the visit with `POST .../done`. Each change answers the challenge as
it then stands and is recorded as `consent-withdrawn` or
`recent-patients-forgotten`. An app the
person never allowed is refused with `403` and `access_denied`.

## Errors

| Status | `error` | When |
|---|---|---|
| `400` | `invalid_request` | A provider the app may not use, or an operation on a challenge of the other kind |
| `400` | `invalid_scope` | `scope` names a scope the challenge did not offer; the challenge stays live |
| `400` | `invalid_request` | `remember` for an app that registered itself, or a body with another member; the challenge stays live |
| `401` | `invalid_token` | No token, or one FerroSMART did not issue for itself |
| `400` | `invalid_request` | An accept without a patient the request needs, a choice it does not ask for, a purpose the server does not list, a reason that is none or that nobody asks for, or a `scope` or `remember` where `consent` is `false`; the challenge stays live |
| `403` | `insufficient_scope` | A token without `system/interaction`, or of another client |
| `403` | `access_denied` | A patient the record server refuses the person, in a search or a choice, a patient the person cannot read, an encounter of another patient, or a patient with no EHR the person may see; the challenge stays live |
| `403` | `reason_required` | The record server asks why the person opens this patient's record, in a search or a choice; the challenge stays live |
| `502` | `server_error` | The resource server failed the search or the read |
| `404` | `not_found` | The challenge is unknown, expired or used |

At the return, a browser without the request's cookie goes to your error
page with `other_browser`, and a used or expired verifier with `lapsed`.

## What your UI cannot change

- `prompt=none` never reaches your UI: FerroSMART answers it with
  `login_required`. `prompt=consent` always does.
- A consent the person remembered, an administrator's registration for a
  professional and a first-party app still skip the consent step, by
  [the consent rules](../configure/consent.md). None of them does when
  `representative` is `true` and a record opens.
- A decision never widens the offer, and the person is always the one who
  logged in upstream.

The audit trail records each accept as `interaction-accepted`, each reject
as `interaction-rejected` and each refused decision as
`interaction-refused`, naming the person, your client and the app; the
code's `authorization-code` record names your client as
`interaction_client` ([Audit records](../operate/audit.md)). The
operations are in the [admin API reference](../reference/admin-operations.md).
