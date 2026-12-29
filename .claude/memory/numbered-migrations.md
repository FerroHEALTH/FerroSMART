---
name: numbered-migrations
description: From 0.26.0 on an upgrade keeps the database. A schema change is a new numbered file under app/ferrosmart/migrations/, and a file a release carries never changes; a guard refuses it (owner, 2026-12-29)
metadata:
  type: project
---

<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

FerroSMART's schema lives in `app/ferrosmart/migrations/` as numbered files:
`0001` to `0008` create it, one file per area, and every change since is a
file with the next number. A file that is in a release never changes, not by a
comment either. Owner, 2026-12-29: from 0.26.0 on FerroSMART has upgrade
steps, and an upgrade keeps the database.

**Why:** sqlx records each applied file's checksum and refuses to start on a
database whose file changed. An edit would make every deployment create its
database fresh, lose its access log and register its clients again.

**How to apply:** write the change as the next numbered file. A new column is
nullable or has a default, so no table is rewritten. Give the change a case in
`app/ferrosmart/tests/it/upgrade.rs`, which starts from a database of 0.25.0
made with that release's files. A file no release carries yet may still be
edited. `scripts/checks/migration-immutability.sh` holds the tree to the newest
`ferrosmart-v` tag. Say in the changelog whether the upgrade needs a stop.
