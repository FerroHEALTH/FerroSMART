<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# Upgrade FerroSMART

**For:** operators moving a running deployment to a newer release.

FerroSMART carries its database schema as numbered steps inside the binary. At
start it runs the steps the database does not have yet, under a PostgreSQL
advisory lock, so replicas that start together run each step once. An upgrade
is a new image on the database you have.

## Before you start

1. **Read the release notes** of every release between yours and the new
   one ([release notes](../changelog.md)). An entry marked "Breaking" says
   what a deployment changes: a configuration key, a client document
   member, a way to upgrade.
2. **Check the configuration** with the new binary:
   `ferrosmart --config ferrosmart.toml config check`. Every table refuses a
   key it does not know, so a removed key fails here and not in
   production.
3. **Back up** the database, the key files and the configuration
   ([back up and restore](backup.md)). The backup is the only way back.

Run no `client` command of the new release before the upgrade: `client apply`
and `client secret` upgrade the database too.

## Roll the replicas

Pin the new version, or better its digest, and restart the replicas one
at a time. The first one to start upgrades the database; the others find it
upgraded. Each replica withdraws readiness on `SIGTERM` and lets the
requests in flight finish, so a load balancer that reads
`/health/readiness` sends no request to a replica that is stopping
([operate and monitor](operations.md#stopping-and-restarting)).

The release notes say when a release needs a stop. Then stop every replica
first, start one of the new release, and start the others when it is ready.

## To 0.28.2

From 0.28.1 or 0.28.0, [roll the replicas](#roll-the-replicas): the database and
your configuration stay as they are, and nobody signs in again. The security
repair holds once the last replica runs the new release, so finish the round.
From 0.27.1, 0.27.0 or 0.26.1, follow the steps [to 0.28.0](#to-0280), and from
an older release those [to 0.26.1](#to-0261), with 0.28.2 in its place.

## To 0.28.1

From 0.28.0, [roll the replicas](#roll-the-replicas): the database and your
configuration stay as they are, and nobody signs in again. The security repair
holds once the last replica runs the new release, so finish the round. From
0.27.1, 0.27.0 or 0.26.1, follow the steps [to 0.28.0](#to-0280), and from an
older release those [to 0.26.1](#to-0261), with 0.28.1 in its place.

## To 0.28.0

From 0.27.1, 0.27.0 or 0.26.1, back up the database and
[roll the replicas](#roll-the-replicas). Your configuration stays as it is and
nobody is signed out.

- The first new replica adds two columns and a table to the database, and changes
  no row. A replica of the older release runs on until you replace it, but it does
  not start again on that database.
- The security repairs of 0.28.0 hold at a replica once it runs the new release,
  so finish the round.
- Look at the apps that use an openEHR server whose tokens another server
  exchanges. Only their `composition-`, `template-` and `aql-` scopes count there
  ([scopes that match](../configure/configuration.md#ferrosmarttoken_exchangeonward)).
- Add a `[[ferrosmart.token_exchange.onward]]` entry only when every replica runs
  0.28.0.

From an older release, follow the steps [to 0.26.1](#to-0261) with 0.28.0 in its
place.

## To 0.27.1

From 0.27.0 or 0.26.1, [roll the replicas](#roll-the-replicas): the database and
your configuration stay as they are, and nobody signs in again. The security
repair holds at a replica once it runs the new release, so finish the round.
From an older release, follow the steps [to 0.26.1](#to-0261) with 0.27.1 in its
place.

## To 0.27.0

From 0.26.1, [roll the replicas](#roll-the-replicas). The database stays as it
is and nobody signs in again. The security repair of 0.27.0 holds at a replica
once it runs the new release, so finish the round.

From an older release, follow the steps [to 0.26.1](#to-0261) with 0.27.0 in its
place.

## To 0.26.1

This upgrade needs a stop. It takes a database of 0.16.0 or later.

1. Read the release notes and check your configuration with the new binary
   ([before you start](#before-you-start)).
2. Stop every replica of the old release. The security repairs of 0.26.1 do not
   reach one that still runs.
3. Back up the database, the key files and the configuration, and let the
   backup finish. One made before the stop misses the access log's last records
   and brings back an app that a person disconnected since.
4. Start one replica of 0.26.1. It upgrades the database, and it is ready when
   `/health/readiness` answers `200`.
5. Start the others, and `ferrosmart-console` 0.26.1 with them.

When the upgrade fails, the database is as it was. Solve what the log names and
start again.

What stays: the clients with their secrets and keys, the consents people
remembered, the access log and the state of the signing keys.

What ends: every running access, and every login, launch and code under way.
A grant of an older release does not say whether one of the repaired faults
kept it alive, so none is carried over. People sign in once more. They are not
asked again about an app whose consent they remembered, and you register no app
again. The access log holds one `grant-revoked` record of it, with the reason
`upgrade to 0.26.0` and how many grants, access tokens and codes ended. It
names 0.26.0, which was tagged and never published; 0.26.1 is the release that
carries this step.

An access token issued before the stop stays valid until it expires at a
resource server that checks the signature alone. That is `access_token_lifetime`:
5 minutes by default, and one hour at most, beside the clock difference the
resource server allows.

## From a release older than 0.16.0

FerroSMART does not start on a database of 0.15.0 or older, and leaves it as
it is: the start fails with `cannot migrate the database`. Create the database
fresh:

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

An upgrade keeps the records. A database you create fresh does not have them,
so write them to a file first. The command is in the new release and reads the
database of the old one, which it leaves as it is:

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

Stop every replica, restore the backup into an empty database and run the
previous release on it ([restore](backup.md#restore)). The previous release does
not start on a database the new one upgraded. 0.26.1, 0.27.0 and
0.27.1 have the same database, so between those you change only the image. From
0.28.0, 0.28.1 or 0.28.2 the way back to any of them is the backup you made before
the upgrade. Between 0.28.0, 0.28.1 and 0.28.2 you change only the image.

A restored backup brings back the access that was running when you made it.
After a return to 0.25.0 the faults that 0.26.1 repairs are back too.
The same holds for every repair of a release you go back from.
