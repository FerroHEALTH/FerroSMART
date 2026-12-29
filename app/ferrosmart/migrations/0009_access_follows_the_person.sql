-- SPDX-FileCopyrightText: Cadasto B.V.
-- SPDX-License-Identifier: BUSL-1.1
--
-- Access ends when what it rests on ends (docs/architecture.md section 13.6
-- items 5, 11 and 15): what a refresh asks the identity provider with, whose
-- roles count, whether the patient is the person, and the grant a code opened.
--
-- A grant from before this step holds none of these facts, and nothing in it
-- tells whether it should have ended, so the step ends all running access and
-- every login, launch and code under way. Clients, consents, signing keys and
-- the audit records stay.

-- One audit record says what the step ended, as the system the newest record
-- names; a database with no running access gets none.
WITH ended AS (
    SELECT
        (SELECT count(*) FROM authorization_grant WHERE revoked_at IS NULL) AS grants,
        (SELECT count(*) FROM access_token
            WHERE revoked_at IS NULL AND expires_at > now()) AS access_tokens,
        (SELECT count(*) FROM authorization_code
            WHERE redeemed_at IS NULL AND expires_at > now()) AS codes
), recorder AS (
    SELECT COALESCE(
        (SELECT document -> 'source' FROM audit_record
            WHERE document #> '{source,observer}' IS NOT NULL ORDER BY seq DESC LIMIT 1),
        '{"observer": {"display": "FerroSMART"}}'::jsonb) AS source
)
INSERT INTO audit_record (recorded_at, kind, outcome, document)
SELECT now(), 'grant-revoked', '0', jsonb_build_object(
    'resourceType', 'AuditEvent',
    'type', '{"system": "http://dicom.nema.org/resources/ontology/DCM",
        "code": "110113", "display": "Security Alert"}'::jsonb,
    'subtype', '[{"system": "urn:ferrosmart:audit-event",
        "code": "grant-revoked", "display": "Grant revoked"}]'::jsonb,
    'action', 'D',
    'recorded', to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    'outcome', '0',
    'agent', jsonb_build_array(jsonb_build_object(
        'type', '{"coding": [{"system": "http://dicom.nema.org/resources/ontology/DCM",
            "code": "110150", "display": "Application"}]}'::jsonb,
        'who', recorder.source -> 'observer',
        'requestor', false)),
    'source', recorder.source,
    'entity', jsonb_build_array(jsonb_build_object(
        'type', '{"system": "http://terminology.hl7.org/CodeSystem/audit-entity-type",
            "code": "2", "display": "System Object"}'::jsonb,
        'role', '{"system": "http://terminology.hl7.org/CodeSystem/object-role",
            "code": "13", "display": "Security Resource"}'::jsonb,
        'name', 'grant-revoked',
        'detail', jsonb_build_array(
            jsonb_build_object('type', 'reason', 'valueString', 'upgrade to 0.26.0'),
            jsonb_build_object('type', 'grants', 'valueString', ended.grants::text),
            jsonb_build_object('type', 'access_tokens', 'valueString', ended.access_tokens::text),
            jsonb_build_object('type', 'codes', 'valueString', ended.codes::text)))))
FROM ended, recorder
WHERE ended.grants + ended.access_tokens + ended.codes > 0;

UPDATE refresh_token SET revoked_at = now() WHERE revoked_at IS NULL;
UPDATE access_token SET revoked_at = now() WHERE revoked_at IS NULL;
UPDATE authorization_grant SET revoked_at = now() WHERE revoked_at IS NULL;
DELETE FROM authorization_code;
DELETE FROM pending_authorization;
DELETE FROM pushed_request;
DELETE FROM wallet_answer;
DELETE FROM launch;

-- upstream_login holds the provider, its subject and its refresh token, which
-- a refresh asks it about the person's roles with; usable with FerroSMART's own
-- client authentication alone (RFC 6749 section 6), and gone with the row.
ALTER TABLE pending_authorization ADD COLUMN upstream_login jsonb;

-- upstream_login is the same, sealed with a key only the code derives;
-- upstream_provider the provider the person logged in at, by its name in the
-- configuration; own_patient whether the patient of the launch is the person
-- themselves; grant_id the grant the code opened, which a second use revokes.
ALTER TABLE authorization_code
    ADD COLUMN upstream_login text,
    ADD COLUMN upstream_provider text,
    ADD COLUMN own_patient boolean NOT NULL DEFAULT false,
    ADD COLUMN grant_id text;

-- upstream_login is sealed with a key only the grant's live refresh token
-- derives; upstream_provider names the provider whose roles alone count;
-- confirmed_at is when it last named the person's roles, the login first.
ALTER TABLE authorization_grant
    ADD COLUMN upstream_login text,
    ADD COLUMN upstream_provider text,
    ADD COLUMN own_patient boolean NOT NULL DEFAULT false,
    ADD COLUMN confirmed_at timestamptz NOT NULL DEFAULT now();
-- With no default, a replica of 0.25.0 that still runs opens no grant: its
-- INSERT does not name the column.
ALTER TABLE authorization_grant ALTER COLUMN own_patient DROP DEFAULT;
