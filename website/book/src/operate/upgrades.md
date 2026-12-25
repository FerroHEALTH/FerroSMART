<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# Upgrade FerroSMART

**For:** operators moving a running deployment to a newer release.

FerroSMART ships its database schema inside the binary and applies it at
start, under a PostgreSQL advisory lock, so replicas that start together
migrate once. An upgrade is a new image and a rolling restart, with one
exception below.

## Before you start

1. **Read the release notes** of every release between yours and the new
   one ([release notes](../changelog.md)). An entry marked "Breaking" says
   what a deployment changes: a configuration key, a client document
   member, a schema change.
2. **Check the configuration** with the new binary:
   `ferrosmart --config ferrosmart.toml config check`. Every table refuses a
   key it does not know, so a removed key fails here and not in
   production.
3. **Back up** the database, the key files and the configuration
   ([back up and restore](backup.md)).

## Roll the replicas

Pin the new version, or better its digest, and restart the replicas one
at a time. The first one to start applies the schema; the others find it
applied. Each replica withdraws readiness on `SIGTERM` and lets the
requests in flight finish, so a load balancer that reads
`/health/readiness` sends no request to a replica that is stopping
([operate and monitor](operations.md#stopping-and-restarting)).

## When the schema changed

The schema is a set of baseline files, one per area, and a release changes
those files in place. FerroSMART refuses to start against a database whose
applied migrations changed since they were applied: the migration step
fails at start and the replica exits. The release notes say when a
release does this, as an entry marked "Breaking".

For such a release, create the database fresh:

1. Read the document of each client you have no file of, with
   `GET /register/{client_id}` ([the admin API](../configure/admin-api.md)).
2. Stop every replica.
3. Write the access log to a file ([below](#keep-the-access-log)).
4. Drop and create the database.
5. Start one replica of the new release, which creates the schema.
6. Apply the client documents again with `ferrosmart client apply`, or send
   those you read to `POST /register`. A client that authenticates with a
   secret gets a new one.
7. Start the other replicas.

Every grant and consent of the old database is gone, so every person signs
in again and every app gets new tokens.

### Keep the access log

The audit records say who logged in, which app got access to whose data, and
which patients were looked up. How long you keep them is for your own rules and
your national law. For access to a person's electronic health data, Regulation
(EU) 2025/327 Art 9(2) has who accessed what and when available to that person
for at least three years. The article applies from 26 March 2029 to the first
categories of data and from 26 March 2031 to the others (Art 105).

The records go with the old database, so write them to a file first. The
command is in the new release and reads the database of the old one, which it
leaves as it is:

```sh
ferrosmart --config ferrosmart.toml audit export --out access-log.ndjson
```

With the quickstart's compose file, once it names the new release, your own
user writes the file into the folder you are in:

```sh
docker compose run --rm --user "$(id -u)" --volume "$PWD:/out" ferrosmart audit export --out /out/access-log.ndjson
```

It prints how many records it wrote and from when to when. When it exits with
an error, the file is not complete: keep the database and run it again to
another file. The file holds one FHIR `AuditEvent` a line. It is personal
data: keep it encrypted, let only those who answer for the access log read it,
and remove it when its time is over. A site that forwards its records to an
Audit Record Repository (`[ferrosmart.audit.feed]`) has them there, except
those the repository refused or did not get yet.

## Rolling back

Run the previous image against the database the previous release created.
A database the new release created fresh is not readable by the previous
one, which is why the backup comes first.
