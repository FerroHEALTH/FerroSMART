<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# The consent rules

**For:** compliance readers, operators and integrators who need to know when a person sees the consent page and why.

This page is the whole rule set for FerroSMART's consent page: who sees
it, when, and which text each rule rests on. How to register the clients
and configure the roles the rules read is on
[Clients, roles and consent](clients.md).

SMART App Launch 2.2.0 leaves the decision to the server: it "will enforce
access rules based on local policies and optionally direct end-user input"
(Obtain authorization code, Response). Its Best Practices tie the consent
step to apps of another party: "in 3rd-party authorization scenarios
(where the client and the resource server are not from the same
organization), it is a common requirement for authorization servers to
obtain the user's consent prior to granting the scopes requested by the
client". OpenID Connect Core 1.0 §3.1.2.4 lets the server obtain consent
through a dialogue "or by establishing consent via conditions for
processing the request or other means (for example, via previous
administrative consent)". FerroSMART uses that room so that a person sees
the page when it protects them, and never when it protects nothing.

## Policy comes first

Before any rule below, policy narrows the request. The granted scope is
never wider than the request, the client's ceiling, the roles the person
holds or the patient in context. No page, no registration and no
remembered consent widens it.

## Who sees the page

The first rule that matches decides.

| # | When | The page | Ground |
|---|---|---|---|
| 1 | The app sends `prompt=consent` | Always shown | OpenID Connect Core 1.0 §3.1.2.1: the server "SHOULD prompt the End-User for consent" |
| 2 | A public client whose redirect URI in this request is not a claimed `https` URI (a custom scheme, or a loopback address) | Always shown, with a remembered choice ticked | RFC 8252 §8.6: no automatic processing "except when the identity of the client can be assured"; §7.2; RFC 6749 §10.2 |
| 3 | An app that registered itself | Always shown, with its notice | RFC 7591 §5: its metadata is self-asserted |
| 4 | A professional (`fhirUser` of type `Practitioner` or `PractitionerRole`), using an app an administrator registered, every scope offered within its ceiling | Not shown | The registration is the organisation's consent for its professionals: "previous administrative consent" (OpenID Connect Core 1.0 §3.1.2.4); RFC 6749 §4.1.1 |
| 5 | A `RelatedPerson` or `Person` with no mapped role, opening a record at a server that decides [who may act for whom](../integrate/resource-server.md#let-a-person-act-for-another) | Always shown, and never remembered | FerroSMART's own design: the record may be another person's, and a consent for one record says nothing of another |
| 6 | A patient, related person or person, using an app marked `first_party`, every scope offered within its ceiling | Not shown | §3.1.2.4; SMART Best Practices tie consent to apps of another organization; the app is the controller's own or acts for it |
| 7 | A patient, related person or person, using an app of another party | Shown, unless rule 8 answers | Regulation (EU) 2025/327 Art 3, 4(2) and 7(1): the person, or who represents them, decides which other party's app reads their data |
| 8 | The page would be shown, and the person ticked "Remember this choice" before, for the same client and the same resource server, and that choice covers every scope offered | Not shown | Remembering is FerroSMART's own design; a request for more scopes, or for another resource server, shows the page again |
| 9 | Anything else | Shown | SMART App Launch 2.2.0, Obtain authorization code, Response |

A person whose `fhirUser` names no type, or another one, sees the page
under every rule from 4 on (SMART App Launch 2.2.0, Scopes and Launch
Context, `fhirUser`).

Backend Services has no person, so it has no page: "the client is
pre-authorized by the server" (SMART App Launch 2.2.0, Backend Services,
Scopes). `prompt=none` never shows a page; FerroSMART keeps no login
session of its own, so it answers `login_required` (OpenID Connect Core
1.0 §3.1.2.1).

## Lasting access for a patient of the organisation's own app

OpenID Connect Core 1.0 §11 says "the OP MUST always obtain consent to
returning a Refresh Token that enables offline access". The same text
names "previous administrative consent" as one way to obtain consent
(§3.1.2.4), with no limit on whose consent that is. So a first-party app
whose ceiling lists `offline_access` gets it for the organisation's
patients as well as its staff, and the patient sees no page about it. A page about lasting access in the organisation's own app would
confuse many patients, an elderly person among them, and it would protect
nothing: the organisation already holds the data, and no other party
receives it.

What protects the patient is control afterwards. SMART lets lasting access
run "as long as the authorization server and end-user will allow"
(Scopes and Launch Context, `offline_access`), and FerroSMART's management
page, the SMART `management_endpoint`, lists every app that holds live
access, the organisation's own included. Disconnect revokes that
app's tokens at once, so it gets no new access; [After the
decision](#after-the-decision) says when access it already holds ends. The registration stays, so the
next sign-in follows it again.

## What the page shows

The page lists the resource scopes (`patient/`, `user/` and extension
scopes) with a box each, ticked, which the person may untick. The sign-in,
launch and refresh scopes (`openid`, `fhirUser`, `profile`, `email`,
`launch`, `launch/patient`, `launch/encounter`, `offline_access`,
`online_access`) are fixed lines with no box. They give the app no data
the boxes do not, and SMART issues a refresh token only "if granted"
(App Launch, Refresh access token), so an app copes without one; the person
ends lasting access on the management page, where it is listed with how
long it lasts. "Remember this choice" is off unless the person remembered a
choice for the app before.

FerroSMART draws the page itself, with the deployment's `[ferrosmart] name`
and the `consent_text` of `[ferrosmart.branding]`. It shows the app's logo
and links to its home page, privacy policy and terms when the client
registers them, and reads each scope in words, with plain words before the
common FHIR resource types, such as "Measurements and test results
(Observation)".

When the consent is already answered and the person only chooses a patient
or an encounter, the last step lists the resource scopes as text, with why
they are not asked: the organisation registered the app, or they allowed it
before.

## After the decision

- Every code's audit record names its basis: `page`, `remembered`,
  `administrative` or `first-party` ([Audit records](../operate/audit.md)).
- A remembered choice holds for that client, that resource server (the
  request's `aud`) and that scope set. A later request whose offered scopes
  it covers goes back to the app with a code at once.
- The management page at `{issuer}/manage`, the SMART
  `management_endpoint`, lists every remembered consent and every app that
  holds live access to the person's data (a refresh token, or an access
  token not yet expired), with everything the app may do at each resource
  server and how long it stays connected. Disconnect
  forgets the remembered consent and revokes every grant the app holds for
  the person, with every token under them; its record is
  `consent-withdrawn`. For a first-party app the registration stands.
  Introspection answers the tokens inactive from that moment. A resource
  server that validates access tokens itself accepts one already issued
  until it expires, within `[ferrosmart] access_token_lifetime`: 5 minutes
  unless you set another, at most an hour. The page names that time.
- An administrator who clears a client's `first_party`, through the
  [admin API](admin-api.md) or `ferrosmart client apply`, revokes at once
  every token issued on it with no page.

![The Connected apps page: four apps, each with what it may do at which server and how long it stays connected, three connected now and one remembered, each with Disconnect, the patients chosen lately with Forget them, the person's identifier at this server, and Done](../integrate/img/connected-apps.png)

The management page, as the console draws it.
[Dark theme](../integrate/img/connected-apps-dark.png).

![The dialog "Disconnect Medication Review?": the app gets no new access, the remembered choice is withdrawn, and access it already holds ends within the minutes named, with Cancel and a red Disconnect](../integrate/img/connected-apps-disconnect.png)

Disconnect asks first.
[Dark theme](../integrate/img/connected-apps-disconnect-dark.png).

![The page titled "Your choices are saved", which says the window can be closed](../integrate/img/manage-done.png)

The page after Done.
[Dark theme](../integrate/img/manage-done-dark.png).
