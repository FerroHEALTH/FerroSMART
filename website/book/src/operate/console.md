<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# Use the operator console

**For:** security administrators who run FerroSMART day to day.

The console that draws a person's sign-in and consent pages is also
FerroSMART's operator console. You sign in at FerroSMART itself, through
the identity provider you use for everything else, and the console reads
FerroSMART's admin API with your own access token. The token stays in the
console's process; your browser holds only a session cookie
([Run a console's sessions](console-sessions.md)).

## Turn on the sign-in

On a trial machine the Keycloak file of the release does all of this
([sign in for the first time](../install/quickstart.md#sign-in-for-the-first-time)).
Without a sign-in the console still draws people's consent pages, and its first
page tells an operator that none is set up.

Give the console an `[oidc]` section that names FerroSMART's issuer three
times: as `issuer`, as `[oidc.launch] audience`, and through `scopes`,
which must include `user/admin`. `ferrosmart-console config check` refuses
any other issuer and a scope list without `user/admin`.

```toml
[oidc]
issuer = "https://smart.example.org"
client_id = "ferrosmart-console"
private_key_file = "/run/secrets/console_key"
kid = "console"
redirect_uri = "https://console.example.org/auth/callback"
post_logout_redirect_uri = "https://console.example.org/signed-out"
scopes = ["openid", "user/admin"]

[oidc.launch]
audience = "https://smart.example.org"
```

The console's client in FerroSMART then needs the redirect URI, the
`authorization_code` grant and `user/admin` in its ceiling, and a
`[[ferrosmart.role]]` grants `user/admin` to the people who operate
FerroSMART ([Register clients and roles](../configure/clients.md)). A
person without that role still signs in and reaches Profile, Help and
Preferences; the overview answers that their role does not allow it.

## The overview

![The operator console's overview: four figures for sign-ins, live grants, tokens and refusals over the last 24 hours, a partner region login whose certificate expires soon under Needs attention, the tokens issued per hour, the identity providers with their state, and the signing keys with theirs](../integrate/img/overview.png)

The overview after sign-in.
[Dark theme](../integrate/img/overview-dark.png).

The four figures count the last 24 hours against the same 24 hours a week
before. Needs attention names an identity provider whose documents fail to
read, whose certificate ends within 30 days, or whose trust list is out of
date. The chart counts the access tokens issued per hour, per four hours or
per day. Each signing key shows where it stands in its rotation: active,
next or retiring ([Rotate keys](keys.md)).

![The operator console's user menu open over the overview: the operator's name and role, Profile, Preferences, the language and Log out](../integrate/img/operator-menu.png)

The user menu.
[Dark theme](../integrate/img/operator-menu-dark.png).

![The operator console's command menu: the pages to go to and the actions, filtered as you type](../integrate/img/command-menu.png)

The command menu, opened with Ctrl K or ⌘ K.
[Dark theme](../integrate/img/command-menu-dark.png).

## Apps

![The Apps list: each registered app with its name and client ID, its kind, who registered it, its live grants and whether it is enabled, with a search and filters on kind, status and who registered it](../integrate/img/apps.png)

Apps lists every registered app by name: apps, EHR launchers and backend
services, disabled ones included. The View menu hides or shows the
Registered by and Live grants columns.
[Dark theme](../integrate/img/apps-dark.png).

![One app's page: its kind, live grants and remembered consents, and its registration with client ID, client authentication, grant types, key set, addresses, resource servers, identity providers and bound tokens, beside its scope ceiling](../integrate/img/app.png)

An app's page shows its registration. Its More menu opens the app's
audit trail, disables or enables the app, issues an app that
authenticates with a client secret a new one, and deletes the app.
Disabling revokes every grant and token the app holds. A new secret is
shown once.
[Dark theme](../integrate/img/app-dark.png).

![The alert dialog before an app is deleted: what the delete ends, and the client ID to type before Delete app acts](../integrate/img/app-delete.png)

Delete app asks first: its live grants end, its remembered consents are
forgotten and people using it are signed out of it, while the audit
trail keeps every event. Delete app acts once you type the app's client
ID. The console deletes the app at its configuration endpoint (RFC 7592).
[Dark theme](../integrate/img/app-delete-dark.png).

![The Redirects and launch view of an app: its redirect addresses, its launch address and its post-logout addresses](../integrate/img/app-redirects.png)

Redirects and launch lists where the app receives its authorization
code, where an EHR launches it and where a sign-out may send the browser
back to.
[Dark theme](../integrate/img/app-redirects-dark.png).

![The Scopes view of an app: its scope ceiling, one scope to a row, with the words people see for it and the roles that allow it](../integrate/img/app-scopes.png)

Scopes lists the app's scope ceiling: the most it can get. A person's
roles and the consent page narrow it.
[Dark theme](../integrate/img/app-scopes-dark.png).

![The Keys view of an app: each key of its key set with its key ID, type, algorithm and use, and a link that opens the key set](../integrate/img/app-keys.png)

Keys lists the public keys the app signs its client assertions with, as
FerroSMART reads its key set now, through the cache the token endpoint
uses. An app whose key set cannot be read shows that, never an empty
list. The view shows only for an app that registers a key set.
[Dark theme](../integrate/img/app-keys-dark.png).

![The Grants view of an app: its live grants a page at a time, each with its ID, the person's subject, its access, how many scopes it holds and since when](../integrate/img/app-grants.png)

Grants lists the app's live grants, newest first, a page at a time.
[Dark theme](../integrate/img/app-grants-dark.png).

![The Activity view of an app: the audit trail's records of the app, newest first, with a link that opens the full audit trail filtered to the app](../integrate/img/app-activity.png)

Activity lists the audit trail's records of the app, newest first. Open
in audit trail shows them with the trail's filters.
[Dark theme](../integrate/img/app-activity-dark.png).

![The form that registers an app: its kind, name, client ID and links, its addresses, its scope ceiling, resource servers and identity providers, and its security switches](../integrate/img/app-register.png)

Register app, on the Apps list, opens one form for a new app. It sends
the app's client document to FerroSMART's registration endpoint (RFC
7591), and a refusal shows on the field it names. Leave the client ID
empty and FerroSMART names the app. When FerroSMART issues a client
secret, the form shows it once.
[Dark theme](../integrate/img/app-register-dark.png).

![The Register app form after a refusal: a line at the top says how many fields need a change, and the launch address carries FerroSMART's reason](../integrate/img/app-register-refused.png)

A refused form keeps what you filled in. Here another app registers the
same launch address already.
[Dark theme](../integrate/img/app-register-refused-dark.png).

![The Edit registration sheet over an app's page, with the same form filled in](../integrate/img/app-edit.png)

Edit registration, on an app's page, opens the same form in a sheet.
Saving replaces the app's registration (RFC 7592) and keeps every member
the form does not show. A change applies to the next authorization
request; a scope you take off also leaves live grants at their
next refresh.
[Dark theme](../integrate/img/app-edit-dark.png).

![The Edit registration sheet of an app that registered itself: a note names the fields that cannot be changed, above its name, its links and its redirect addresses, one of them in the scheme of a native app](../integrate/img/app-edit-self-registered.png)

An app that registered itself keeps its launch address, resource servers,
identity providers and first-party mark, and its scopes stay within what
such an app may hold. You can still save it after open registration is
closed.
[Dark theme](../integrate/img/app-edit-self-registered-dark.png).

## EHR launches

![The EHR launches: the launch records newest first with their time, EHR, app and outcome, a refusal with the rule it broke, filtered by days and outcome](../integrate/img/launches.png)

EHR launches, under Apps, lists what the audit trail recorded of each
EHR launch: the EHR registering it, the app using it, and each refusal
with the rule it broke. FerroSMART keeps a launch only while it can be
used, 5 minutes at most, so the page reads the audit trail; it names no
patient and no launch value. Filter it by a range of days or the outcome,
and show the resource server from the View menu. A row opens its event in
the audit trail.
[Dark theme](../integrate/img/launches-dark.png).

## People

![People: each person by their pairwise subject with their identity provider, roles, grants and when an app was last authorized for them](../integrate/img/people.png)

People lists everyone an app was authorized for, the one authorized last
first. FerroSMART keeps no name, so a person shows as their pairwise
subject, with the identity provider, roles and login level of their
newest grant. Show the login level and the consents from the View menu.
[Dark theme](../integrate/img/people-dark.png).

![A person's sheet: the apps with live access and the consents the person remembered, each with its menu, their pairwise ID and End all sessions](../integrate/img/person-sheet.png)

A person opens their sheet: the apps that hold live access for them and
the consents they remembered. Revoke a grant or withdraw a consent from
its menu, as the person can on their connected apps page; End all
sessions ends their sessions at each identity provider with every grant
made for online access. FerroSMART records each change in the audit
trail. The person travels in the request's body, never in an address.
[Dark theme](../integrate/img/person-sheet-dark.png).

## Sessions and tokens

![Sessions and tokens: the live grants with their person, app, access, scopes, time and DPoP binding, and a tab per view with how many each holds](../integrate/img/sessions.png)

Sessions and tokens, under People, shows the grants that hold live
access, with a tab for the access tokens, the refresh tokens and the
sessions at the identity providers, each with how many it holds. A
grant's menu opens its person or revokes it, which ends its access and
refresh tokens at once.
[Dark theme](../integrate/img/sessions-dark.png).

![The access tokens: each live token by its ID with its person, app, grant, and when it was issued and expires](../integrate/img/sessions-access.png)

An access token shows by its `jti`, never its value.
[Dark theme](../integrate/img/sessions-access-dark.png).

![The refresh tokens: each grant's chain with its person, app, kind, last use, end and how many times it was used](../integrate/img/sessions-refresh.png)

A refresh token shows as its grant's chain: each use returns a new token,
and a reused one ends the grant.
[Dark theme](../integrate/img/sessions-refresh-dark.png).

![The provider sessions: each session at an identity provider with its person, provider, login level, last seen time, grants and state](../integrate/img/sessions-provider.png)

A provider session holds the grants made in it, and its end stops the online ones; a session no
login has made known names no person yet.
[Dark theme](../integrate/img/sessions-provider-dark.png).

## Scopes

![The scopes: each scope with the words people see for it, what it lets an app do, the roles that allow it, how many apps may ask for it and its live grants](../integrate/img/scopes.png)

Scopes, under Policy, lists each scope FerroSMART can grant: the app
launch scopes, every scope a role lists and every scope an app's ceiling
lists. Each shows the words the consent page uses for it, in your
language, what it lets an app do, the roles that allow it and how many
live grants hold it. Search by scope or words, and narrow to context,
patient or system scopes.
[Dark theme](../integrate/img/scopes-dark.png).

![A scope: the words people see, the roles that may get it, its live grants and the apps that may ask for it](../integrate/img/scope.png)

A scope opens its detail: what people see, who may get it and the apps
whose ceiling lets them ask for it.
[Dark theme](../integrate/img/scope-dark.png).

![The consent wording: an app, a role and a language chosen, and the consent page's request in those words with where each line comes from](../integrate/img/scope-preview.png)

Preview consent wording shows the consent page as a person with a role
reads it when an app asks for everything its ceiling lists. FerroSMART
draws the scopes by the rule its authorization endpoint uses, so the
preview offers what the page offers. The words live in the server's
locale files and change with a release.
[Dark theme](../integrate/img/scope-preview-dark.png).

## Roles

![The roles: each role with how many people hold it and the scopes it grants, and the claim each identity provider carries roles and fhirUser in](../integrate/img/roles.png)

Roles lists each `[[ferrosmart.role]]` of the configuration with the
scopes it grants and how many people's newest grant carries it. A person
gets the scopes of all their roles together. Below, each identity
provider shows the claim its roles and its `fhirUser` are read from.
[Dark theme](../integrate/img/roles-dark.png).

## Identity providers

![Identity providers: each provider people log in at with its issuer, its documents read now, the end of its certificate or list, and the apps that use it](../integrate/img/upstreams.png)

Identity providers lists each `[[ferrosmart.upstream]]` with its
documents read now: the OpenID configuration and keys, the SAML metadata,
or the wallet's lists. A notice names a provider whose document cannot be
read, is out of date, or whose certificate ends within 30 days. Check all
reads them again. [Dark theme](../integrate/img/upstreams-dark.png).

![An identity provider: its registration, each document with when it was read and how long it holds, the claims it carries roles and fhirUser in, and the apps that use it](../integrate/img/upstream.png)

A provider's page shows its registration, each document with its read
time and validity, and the claims FerroSMART reads its roles and
`fhirUser` from. [Dark theme](../integrate/img/upstream-dark.png).

## Signing keys

![Signing keys: a timeline of each key's published, signing and retiring stretches, and each key with its state, algorithm and dates](../integrate/img/keys.png)

Signing keys shows the keys that sign every token, per algorithm, on a
timeline: a next key is published before it signs, so resource servers
hold it before the hand-over, and a retiring key stays published until
the last token it signed has expired
([Rotate keys](keys.md)).
[Dark theme](../integrate/img/keys-dark.png).

![A signing key: its key ID, which is its RFC 7638 thumbprint, its algorithm and size, when it was published, began to sign and hands over, and the next key](../integrate/img/key.png)

A key's page shows its key ID, which is its RFC 7638 thumbprint, its
dates and the next key that takes over.
[Dark theme](../integrate/img/key-dark.png).

![The public key set: the JWK Set at /jwks as resource servers read it, with how long they may cache it and the JSON as served](../integrate/img/key-set.png)

The public key set is `{issuer}/jwks` as a resource server reads it, with
the time its `Cache-Control` lets a resource server keep it. No private
key is shown. [Dark theme](../integrate/img/key-set-dark.png).

## The audit trail

![The audit trail: the events newest first with their time, event, person, app and outcome, filtered by days, event, outcome and app, with the number of events that match](../integrate/img/audit.png)

The audit trail lists what FerroSMART recorded: logins, consents, tokens
and changes. Filter it by a range of days in your time zone, the event,
the outcome or the app. Each read of the trail is itself recorded.
[Dark theme](../integrate/img/audit-dark.png).

![One audit event: what happened with its outcome, person, app and details, the address the request came from, and whether the audit record repository took the record](../integrate/img/audit-event.png)

An event shows the details FerroSMART wrote, never the request itself.
[Dark theme](../integrate/img/audit-event-dark.png).

## Settings

![Settings: the consent wording, the deployment's name, issuer and login floor, the token lifetimes and the app settings, each with where its value came from](../integrate/img/settings.png)

Settings, at the foot of the sidebar, shows the settings FerroSMART runs
on, each with a badge that says where its value came from: the
configuration file, the environment, a `--set` argument or the default
([Configuration](../configure/configuration.md)). The page answers no
secret. To change a setting, change the file or the environment and
restart FerroSMART. [Dark theme](../integrate/img/settings-dark.png).

## Your account, preferences and help

![The Profile page: the operator's name and role, when they signed in and when the session ends, the scopes the sign-in holds, and the link to their connected apps](../integrate/img/profile.png)

Profile shows who you are signed in as and what the sign-in holds.
[Dark theme](../integrate/img/profile-dark.png).

![The Preferences page: theme, density, language, date format, time zone and single-key shortcuts](../integrate/img/preferences.png)

Preferences are kept in your browser.
[Dark theme](../integrate/img/preferences-dark.png).

![The Help page: the book's guides, the keyboard shortcuts, what is new and About with the version and the issuer](../integrate/img/help.png)

Help links this book and shows the version to give the service desk.
[Dark theme](../integrate/img/help-dark.png).

## When a page cannot be shown

![The console's not-found page inside the console frame, with a link back to the overview](../integrate/img/operator-not-found.png)

An address no page answers, drawn in the console frame.
[Dark theme](../integrate/img/operator-not-found-dark.png).

![The session-expired page: the session ended after inactivity, and Sign in again](../integrate/img/session-expired.png)

A session that ended sends you here.
[Dark theme](../integrate/img/session-expired-dark.png).
