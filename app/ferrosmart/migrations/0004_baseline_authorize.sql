-- SPDX-FileCopyrightText: Cadasto B.V.
-- SPDX-License-Identifier: BUSL-1.1
--
-- An authorization in flight (docs/architecture.md sections 13.6 and 13.9):
-- the pushed request a request_uri names, the validated request through its
-- login, the screen an external UI answers for it, the code it ends in, the
-- EHR launches an app redeems, and the jti of every client assertion and
-- launch JWT until it expires. Request URIs, codes, challenges and launch
-- values are kept only as SHA-256.

-- A pushed authorization request (RFC 9126 §2), used once (§4).
CREATE TABLE pushed_request (
    request_uri_hash text PRIMARY KEY,
    client_id text NOT NULL,
    parameters text NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX pushed_request_expires_at ON pushed_request (expires_at);

CREATE TABLE pending_authorization (
    id text PRIMARY KEY,
    client_id text,
    redirect_uri text NOT NULL,
    scope text NOT NULL,
    state text NOT NULL,
    nonce text,
    code_challenge text NOT NULL,
    dpop_jkt text,
    audience text NOT NULL,
    upstream_state text NOT NULL CONSTRAINT pending_authorization_upstream_state_key UNIQUE,
    upstream_nonce text NOT NULL,
    upstream_verifier text NOT NULL,
    form_token text NOT NULL,
    subject text,
    fhir_user text,
    display_name text,
    offered_scope text,
    auth_time bigint,
    expires_at timestamptz NOT NULL,
    purpose text NOT NULL DEFAULT 'authorize' CONSTRAINT pending_authorization_purpose_check
        CHECK (purpose IN ('authorize', 'manage')),
    upstream_session text,
    launch_context jsonb,
    roles text[] NOT NULL DEFAULT '{}',
    prompt text NOT NULL DEFAULT '',
    max_age bigint CONSTRAINT pending_authorization_max_age_check CHECK (max_age >= 0),
    ui_locales text,
    login_hint text,
    reauthenticated boolean NOT NULL DEFAULT false,
    person_claims jsonb,
    upstream_provider text,
    purpose_of_use text,
    asked_acr text CONSTRAINT pending_authorization_asked_acr_check
        CHECK (asked_acr IN ('low', 'substantial', 'high')),
    acr text CONSTRAINT pending_authorization_acr_check
        CHECK (acr IN ('low', 'substantial', 'high')),
    -- The provider, its subject and its refresh token, which a refresh asks it
    -- about the person's roles with; usable with FerroSMART's own client
    -- authentication alone (RFC 6749 section 6), and gone with the row.
    upstream_login jsonb
);
CREATE INDEX pending_authorization_expires_at ON pending_authorization (expires_at);

-- A screen of a pending authorization, or of a pending logout, handed to the
-- external UI of [ferrosmart.interaction] (docs/architecture.md section
-- 13.34): the challenge, at most one live per request, used up by its decision,
-- and the verifier of that decision, used once at the return. Both are kept
-- only as SHA-256; the row goes with its request.
CREATE TABLE interaction_challenge (
    challenge_hash text PRIMARY KEY,
    pending_id text
        REFERENCES pending_authorization (id) ON DELETE CASCADE,
    pending_logout_id text
        REFERENCES pending_logout (id) ON DELETE CASCADE,
    kind text NOT NULL CONSTRAINT interaction_challenge_kind_check
        CHECK (kind IN ('login', 'consent', 'error', 'logout', 'manage')),
    detail jsonb,
    used_at timestamptz,
    interaction_client text,
    decision text CONSTRAINT interaction_challenge_decision_check
        CHECK (decision IN ('login', 'accept', 'reject')),
    upstream text,
    scope text,
    remember boolean NOT NULL DEFAULT false,
    basis text CONSTRAINT interaction_challenge_basis_check
        CHECK (basis IN ('page', 'remembered', 'administrative', 'first-party')),
    verifier_hash text CONSTRAINT interaction_challenge_verifier_hash_key UNIQUE,
    verifier_expires_at timestamptz,
    verifier_used_at timestamptz,
    CONSTRAINT interaction_challenge_request_check
        CHECK (num_nonnulls(pending_id, pending_logout_id) = 1)
);
CREATE INDEX interaction_challenge_pending_id ON interaction_challenge (pending_id);
CREATE INDEX interaction_challenge_pending_logout_id ON interaction_challenge (pending_logout_id);

CREATE TABLE authorization_code (
    code_hash text PRIMARY KEY,
    client_id text NOT NULL,
    redirect_uri text NOT NULL,
    code_challenge text NOT NULL,
    dpop_jkt text,
    audience text NOT NULL,
    subject text NOT NULL,
    fhir_user text,
    scope text NOT NULL,
    nonce text,
    auth_time bigint NOT NULL,
    expires_at timestamptz NOT NULL,
    redeemed_at timestamptz,
    upstream_session text,
    launch_context jsonb,
    roles text[] NOT NULL DEFAULT '{}',
    basis text CONSTRAINT authorization_code_basis_check
        CHECK (basis IN ('page', 'remembered', 'administrative', 'first-party')),
    person_claims jsonb,
    acr text CONSTRAINT authorization_code_acr_check
        CHECK (acr IN ('low', 'substantial', 'high')),
    -- The same, sealed with a key only the code derives.
    upstream_login text,
    -- The provider the person logged in at, by its name in the configuration.
    upstream_provider text,
    -- Whether the patient of the launch is the person themselves.
    own_patient boolean NOT NULL DEFAULT false,
    -- The grant the code opened, which a second use of the code revokes.
    grant_id text
);
CREATE INDEX authorization_code_expires_at ON authorization_code (expires_at);

CREATE TABLE launch (
    launch_hash text PRIMARY KEY,
    ehr_client_id text NOT NULL,
    client_id text NOT NULL,
    audience text NOT NULL,
    context jsonb NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz
);
CREATE INDEX launch_expires_at ON launch (expires_at);

-- A jti is accepted once per issuer, until it expires.
CREATE TABLE seen_jti (
    issuer text NOT NULL,
    jti text NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (issuer, jti)
);
CREATE INDEX seen_jti_expires_at ON seen_jti (expires_at);
