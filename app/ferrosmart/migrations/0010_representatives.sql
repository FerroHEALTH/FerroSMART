-- SPDX-FileCopyrightText: Cadasto B.V.
-- SPDX-License-Identifier: BUSL-1.1
--
-- A representative opens the record of the person they act for
-- (docs/architecture.md section 13.6 item 16).

-- asks_record is whether the access rests on the record server's answer, which
-- every refresh asks again; no access from before this step does.
ALTER TABLE authorization_code ADD COLUMN asks_record boolean NOT NULL DEFAULT false;
ALTER TABLE authorization_grant ADD COLUMN asks_record boolean NOT NULL DEFAULT false;

-- One row per lookup of a number that opened no record, by the person's
-- pairwise subject alone: never the number.
CREATE TABLE record_lookup (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    subject text NOT NULL,
    asked_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX record_lookup_subject ON record_lookup (subject, asked_at);
CREATE INDEX record_lookup_asked ON record_lookup (asked_at);
