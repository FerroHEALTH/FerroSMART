<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# Conformance

Each README conformance badge shows one count; this page breaks each count
down. `scripts/checks/conformance.sh` writes the badges and this page from
the same files, and CI fails when either disagrees with them. The counts
are self-tested; none is a certification.

## EUDI PID Rulebook 1.7

27 of the 27 data identifiers in `conformance/pid-attributes.tsv` are
handled (mapped, not retained as the law requires, or not asked for a
stated reason) by a named test under `app/`.

## OpenID4VP 1.0

From `app/ferrosmart/oidf/expected.tsv`, the verifier plans of the OpenID
Foundation suite.

| Modules | Count |
|---|---|
| Negative (the login refused), passed | 12 of 12 |
| Positive (a valid presentation), accepted | 9 of 9 |
| Accepted, awaiting the suite's image review (REVIEW) | 9 |

## OpenID Connect Core 1.0: OpenID Provider plans

The basic and config certification plans in
`app/ferrosmart/oidf/expected.tsv`. Each badge counts PASSED alone: a
WARNING carries a remark and a REVIEW waits on the certification team, so
neither is counted passed.

| Result | Modules |
|---|---|
| PASSED | 3 |
| FAILED | 28 |
| REVIEW | 2 |
| SKIPPED | 3 |

Deviations, each a module whose outcome a specification FerroSMART follows asks for:

| Module | Why |
|---|---|
| `oidcc-server` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-userinfo-get` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-userinfo-post-header` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-userinfo-post-body` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-ensure-request-without-nonce-succeeds-for-code-flow` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-scope-profile` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-scope-email` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-alternate-happy-flow` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-display-page` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-display-popup` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-prompt-login` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-prompt-none-not-logged-in` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-prompt-none-logged-in` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-max-age-1` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-max-age-10000` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-ensure-request-with-unknown-parameter-succeeds` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-id-token-hint` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-login-hint` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-ui-locales` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-claims-locales` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-ensure-request-with-acr-values-succeeds` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-codereuse` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-codereuse-30seconds` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-ensure-post-request-succeeds` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-server-client-secret-post` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-claims-essential` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |
| `oidcc-refresh-token` | the suite sends no S256 code_challenge, which SMART App Launch 2.2.0 (Considerations for PKCE Support) requires of every app, so FerroSMART refuses the authorization request with invalid_request |

Awaiting review, each holding the screenshot of FerroSMART's page for the
certification team; none counts as passed:

| Module | Screenshot |
|---|---|
| `oidcc-ensure-registered-redirect-uri` | the suite holds the module for its certification team with the screenshot of FerroSMART's error page, which the suite's scripted browser takes and the lane checks |
| `oidcc-ensure-request-object-with-redirect-uri` | the suite holds the module for its certification team with the screenshot of FerroSMART's error page, which the suite's scripted browser takes and the lane checks |

## OpenID Connect Core 1.0: relying party plans

The client and client basic certification plans in
`app/ferrosmart/oidf/expected.tsv`.

| Result | Modules |
|---|---|
| PASSED | 35 |
| FAILED | 2 |
| INTERRUPTED | 1 |
| SKIPPED | 2 |
| NOT-RUN | 2 |

Open issues: [#938](https://github.com/FerroHEALTH/FerroSMART/issues/938), [#1036](https://github.com/FerroHEALTH/FerroSMART/issues/1036).

Deviations, each a module whose outcome a specification FerroSMART follows asks for:

| Module | Why |
|---|---|
| `oidcc-client-test-userinfo-bearer-body` | the module takes the access token only from the form body (RFC 6750 §2.2) and answers 400 to the Authorization header FerroSMART sends, the form OpenID Connect Core 1.0 §5.3.1 recommends for the UserInfo request and RFC 6750 §2.1 has every resource server support; FerroSMART refuses a login whose UserInfo request fails (§5.3.3) |

## FAPI 2.0 Security Profile: authorization server plan

The FAPI 2.0 Security Profile Final plan in `app/ferrosmart/oidf/expected.tsv`,
with DPoP and OpenID Connect, run once with private_key_jwt and once with
mutual-TLS client authentication (the plan name with `.mtls`); its authorization requests
carry the S256 PKCE challenge SMART App Launch 2.2.0 requires.

| Result | Modules |
|---|---|
| PASSED | 79 |
| WARNING | 2 |
| FAILED | 8 |
| REVIEW | 6 |
| SKIPPED | 3 |

Open issues: [#1038](https://github.com/FerroHEALTH/FerroSMART/issues/1038).

Deviations, each a module whose outcome a specification FerroSMART follows asks for:

| Module | Why |
|---|---|
| `fapi2-security-profile-final-happy-flow` | the ID Token carries the fhirUser claim, which SMART App Launch 2.2.0 (Scopes for requesting identity data) has the server include for a grant of openid and fhirUser; the suite warns of a claim it does not know |
| `fapi2-security-profile-final-ensure-authorization-request-without-state-success` | SMART App Launch 2.2.0 (Obtain authorization code) requires state, which the module leaves out of the pushed request, so FerroSMART refuses it with invalid_request |
| `fapi2-security-profile-final-state-only-outside-request-object-not-used` | SMART App Launch 2.2.0 (Obtain authorization code) requires state, which the module leaves out of the pushed request, so FerroSMART refuses it with invalid_request |
| `fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds` | FerroSMART takes each request_uri once (RFC 9126 §4: one-time use SHOULD be enforced, a repeat MAY be allowed), so the second use before the login completes is refused |
| `fapi2-security-profile-final-ensure-pkce-code-verifier-required` | FerroSMART answers a token request with no code_verifier invalid_request, the error OAuth 2.1 draft 17 §3.2.4 gives a request "missing a required parameter"; the suite expects invalid_grant |
| `fapi2-security-profile-final-happy-flow` | the ID Token carries the fhirUser claim, which SMART App Launch 2.2.0 (Scopes for requesting identity data) has the server include for a grant of openid and fhirUser; the suite warns of a claim it does not know |
| `fapi2-security-profile-final-ensure-authorization-request-without-state-success` | SMART App Launch 2.2.0 (Obtain authorization code) requires state, which the module leaves out of the pushed request, so FerroSMART refuses it with invalid_request |
| `fapi2-security-profile-final-state-only-outside-request-object-not-used` | SMART App Launch 2.2.0 (Obtain authorization code) requires state, which the module leaves out of the pushed request, so FerroSMART refuses it with invalid_request |
| `fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds` | FerroSMART takes each request_uri once (RFC 9126 §4: one-time use SHOULD be enforced, a repeat MAY be allowed), so the second use before the login completes is refused |
| `fapi2-security-profile-final-ensure-pkce-code-verifier-required` | FerroSMART answers a token request with no code_verifier invalid_request, the error OAuth 2.1 draft 17 §3.2.4 gives a request "missing a required parameter"; the suite expects invalid_grant |

Awaiting review, each holding the screenshot of FerroSMART's page for the
certification team; none counts as passed:

| Module | Screenshot |
|---|---|
| `fapi2-security-profile-final-par-attempt-reuse-request_uri` | the suite holds the module for its certification team with the screenshot of FerroSMART's error page, which the suite's scripted browser takes and the lane checks |
| `fapi2-security-profile-final-par-attempt-to-use-expired-request_uri` | the suite holds the module for its certification team with the screenshot of FerroSMART's error page, which the suite's scripted browser takes and the lane checks |
| `fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client` | the suite holds the module for its certification team with the screenshot of FerroSMART's error page, which the suite's scripted browser takes and the lane checks |
| `fapi2-security-profile-final-par-attempt-reuse-request_uri` | the suite holds the module for its certification team with the screenshot of FerroSMART's error page, which the suite's scripted browser takes and the lane checks |
| `fapi2-security-profile-final-par-attempt-to-use-expired-request_uri` | the suite holds the module for its certification team with the screenshot of FerroSMART's error page, which the suite's scripted browser takes and the lane checks |
| `fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client` | the suite holds the module for its certification team with the screenshot of FerroSMART's error page, which the suite's scripted browser takes and the lane checks |

## SMART App Launch 2.2.0

79 of the 79 Inferno tests in
`app/ferrosmart/inferno/smart_stu2_2_expected.json` pass; an omitted test
is not counted.

## Post-quantum

The inventory and its table are [the post-quantum page](post-quantum.md).
