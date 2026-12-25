<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# Back up and restore

**For:** operators who run FerroSMART for real.

A backup of FerroSMART is three things: its database, its key files and its
configuration. One without the others does not bring a deployment back.

## What to save

| What | Where it is |
|---|---|
| The database | The PostgreSQL database `[ferrosmart.database]` names |
| The token signing keys | Every file of `private_key_files` and `ps256_private_key_files` in `[ferrosmart.keys]` |
| The assertion keys | The files of `[ferrosmart.backend.keys]` and of each provider's `[ferrosmart.upstream.oidc.private_key_jwt.keys]` |
| The keys and secrets of the other logins | Each `secret_file`, and the [SAML and wallet keys](keys.md#the-saml-and-wallet-keys) |
| The configuration | `ferrosmart.toml`, and what you set through the environment |
| The console | Its own key, its `.env` file with `APP_KEY`, and its configuration |

The keys are never in the database. Keep their copy apart from the database's
and encrypted: whoever has a signing key can make a token your resource servers
believe.

Back up the database as you back up any PostgreSQL, for example:

```sh
pg_dump --format=custom --file=ferrosmart.dump "$FERROSMART_DATABASE"
```

The dump holds personal data: who logged in, at which app, and for which
patient.

## What you lose without it

Without a backup of the database, a new one starts empty:

- **The clients.** Every app and system is unknown until you register it again.
  A client you registered through the admin API or the console is in no file.
- **What people allowed.** Everyone logs in again, every app gets new tokens, and
  the consent page asks again.
- **The access log**, but for the records your Audit Record Repository has
  ([keep the access log](upgrades.md#keep-the-access-log)).

Without the signing keys, FerroSMART does not start on the database you kept: it
names the key in use, and none of the files holds it. A new key does not help by
itself, since it waits for its turn behind the lost one. When the keys are gone
for good, [make new ones](keys.md#the-token-keys) and empty the list of keys with
every replica stopped:

```sql
DELETE FROM signing_key;
```

The first key file then signs from the next start, as on a new database. Tokens
the lost key signed are refused once a resource server reads the new key set.

## Restore

1. Stop every replica, and keep them stopped until step 5.
2. Put the key files and the configuration back.
3. Restore the database into an empty one, with the release of FerroSMART that
   made the backup or the next one that upgrades it
   ([upgrade FerroSMART](upgrades.md)):

   ```sh
   pg_restore --no-owner --dbname="$FERROSMART_DATABASE" ferrosmart.dump
   ```

4. **End the access the backup brings back.** The backup knows nothing of what
   happened after it. An app a person disconnected since is connected again in it,
   and a login an administrator ended is live again. Remove every login and every
   remembered consent before anybody can use one:

   <!-- book-restore -->

   ```sql
   DELETE FROM authorization_grant;
   DELETE FROM consent;
   ```

   Every token goes with its login, so people log in again and are asked again. The
   clients and the access log stay.
5. Start one replica, with nobody able to reach it but you. Look through the
   clients ([the admin API](../configure/admin-api.md)): a client that was disabled
   after the backup is enabled in it, one that was removed is there, and a secret
   you replaced is the old one again. Disable, remove or renew each.
6. Start the other replicas and open the way in.

An access token issued before the restore stays valid at a resource server that
checks the signature alone, until it expires.

No specification governs a backup: this is our own design. Try it once before you
need it, on another machine.
