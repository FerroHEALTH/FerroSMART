<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# Operate and monitor

**For:** operators who run FerroSMART day to day.

FerroSMART is one binary with a few commands, health routes for an
orchestrator, and all of its state in PostgreSQL, so running it is mostly
running a database well.

## The commands

| Command | What it does |
|---|---|
| `ferrosmart serve` | Runs the server; the image's default command |
| `ferrosmart config check` | Reads the configuration, prints it with every secret masked, and exits non-zero naming the first key FerroSMART cannot run with |
| `ferrosmart healthcheck` | Asks the server on loopback for `GET /health/readiness` and exits 0 only on `200`; the image's `HEALTHCHECK` |
| `ferrosmart client apply <file>...` | Writes each file's client document to the registry, creating the client or replacing the one with its `client_id`, each change with its audit record ([the client registry](../configure/clients.md#the-client-registry)) |
| `ferrosmart client secret <client_id>` | Issues a confidential client that authenticates with a secret a new one, stores its Argon2id hash, records the change and prints the secret once (RFC 7591 §3.2.1) |
| `ferrosmart client assertion --client-id <id> --key <file> --aud <url>` | Signs one client assertion with a private key file and prints it, for a request to the token endpoint by hand ([your first system client](../tutorial/first-system-client.md)); `--kid` names the key as the client registered it, and it lives five minutes at most. It reads no configuration and asks no server |
| `ferrosmart subject --upstream <name> --sub <sub>` | Prints the FerroSMART `sub` of the person whose subject at the provider `<name>` is `<sub>`: the identifier a resource server binds the person by |
| `ferrosmart audit export --out <file>` | Writes every audit record to a new file readable by its owner alone, one FHIR `AuditEvent` a line, oldest first ([keep the access log](upgrades.md#keep-the-access-log)); it reads the database as it is and migrates nothing |
| `ferrosmart key generate --out <file>` | Writes a fresh ML-DSA private key (`--algorithm`, `ML-DSA-65` by default) as PKCS#8 PEM to a new file readable by its owner alone, such as the key of `[ferrosmart.backend.keys]`; it reads no configuration |
| `ferrosmart upstream registration <name>` | Prints what the provider `<name>` must be configured with: the redirect and logout URIs, the client authentication with its JWK Set URL, the scopes, the claims and the roles |

[The command-line reference](../reference/cli.md) has every option. Each takes `--config <file>` and `--set key=value`
([configuration](../configure/configuration.md)). `subject` and `upstream
registration` read the configuration alone, with no key file, secret or
database, so they run on any host that has it.

FerroSMART derives a person's `sub` from the provider's issuer exactly as
configured and the person's `sub` there (a SHA-256, base64url), so the
same person at two providers, or at an issuer written with and without a
trailing slash, has two subjects. Take the value `ferrosmart subject`
prints; a person sees their own on the management page at
`{issuer}/manage`.

## Health

| Path | Answers |
|---|---|
| `/health/liveness` | `200` while the process serves |
| `/health/readiness` | `200` while FerroSMART takes requests and its database answers; withdrawn while it drains |
| `/health` | The summary of every indicator |
| `/health/info` | The build information |

The health routes sit under `[server] base_path`, as every route does, so
with an issuer at the host's root they are `/health/...`.

## Replicas and the database

Every piece of state is in PostgreSQL: clients, codes, grants, refresh and
access token records, launches, consents, upstream sessions, the
assertion and launch ids already used, and the audit records. Any replica
answers any request, so run as many as the load needs behind one issuer
URL, each with the same configuration and the same key files.

Codes, refresh tokens and launch values are stored as their SHA-256,
never as themselves. Migrations ship in the binary and run at start under a
PostgreSQL advisory lock, so replicas starting together migrate once. Every
minute each replica deletes the expired assertion ids, token records and
launches, and the grants an hour old with no token left.

[Back up](backup.md) the database together with the key files and the
configuration. Without it the registered clients, everything people allowed and
the access log are gone.
[Deploy for production](deploy.md) covers the proxy, TLS and replicas, and
[upgrade FerroSMART](upgrades.md) the release-to-release steps.

## Stopping and restarting

On `SIGTERM` FerroSMART withdraws readiness, waits `[server] drain_delay`
so a load balancer stops sending requests, closes the listener, and lets
the requests in flight finish within `shutdown_timeout`. Restart replicas
one at a time, for a configuration change or a [key rotation](keys.md).

## Logs

FerroSMART logs to standard output, readable on a terminal and JSON
otherwise (`[telemetry] format`), at the level `[telemetry] filter` or
`RUST_LOG` sets. A log line names a client by `client_id` and a person by
`sub`, and carries no token, code, secret, assertion or claim beyond
those.

The console logs to standard output too, at the level `LOG_LEVEL` or
`RUST_LOG` sets (`info` by default). `LOG_FORMAT` is `json` in the image and
`text` elsewhere. It writes one line for each request, with the method, the
route's template, the status, the duration and the request's id. The error
line of a failed request carries the same `request_id`. No line names a path
or a query. The console exports no traces and no metrics.

## The limits

`[server]` bounds every request: its time, the size of its body, the
requests served at once and, with `caller_rate`, the rate one caller may
send. A request past a limit is refused with `408` (its body did not
arrive in time), `413`, `429` or `503` (among them a handler that ran past
`request_timeout`), and never queued without bound. The body of such a
refusal is RFC 9457 problem details (`application/problem+json`): an
`about:blank` problem whose `detail` is the refusal's reason and whose
`instance` is the request id as a `urn:uuid:`.
