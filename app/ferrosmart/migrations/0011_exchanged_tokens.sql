-- SPDX-FileCopyrightText: Cadasto B.V.
-- SPDX-License-Identifier: BUSL-1.1
--
-- An exchanged token that names the client acting for the person, and carries
-- only some of the person's roles (docs/architecture.md section 13.29).

-- actor is the token's `act`; roles are the ones it carries, when it names an
-- actor. Without an actor a token carries the roles of its grant.
ALTER TABLE access_token ADD COLUMN actor text;
ALTER TABLE access_token ADD COLUMN roles text[];
