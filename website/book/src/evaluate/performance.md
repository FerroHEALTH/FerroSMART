<!-- SPDX-FileCopyrightText: Cadasto B.V. -->
<!-- SPDX-License-Identifier: BUSL-1.1 -->

# Performance

FerroSMART sits on the request path of every app and every resource server
that trusts it, so its hot paths are held to a performance gate. The `perf`
job of CI runs it on every pull request that changes the server, the
library it links or the gate itself, and on every push to `main`. The
release workflow runs it on the release commit before the release is
drafted, so a regression is never published. The gate is
[`ferrohealth-perf`](https://crates.io/crates/ferrohealth-perf), the tool
every FerroHEALTH server's gate runs on.

## The head judged against its base

Two hosted runners of the same shape can measure one commit tens of percent
apart, so the gate keeps no stored baseline. It builds the release server
of the change, the head, and of its base, runs both on one runner, and
judges the head over the base. The base is:

- for a pull request, its merge base with the pull request's base branch;
- for a push to `main`, the commit before the push;
- for the release commit and a manual run, the previous FerroSMART release.

## What it measures

The gate measures and enforces on PostgreSQL 19, the default. FerroSMART
also supports PostgreSQL 18, and CI's `store (PostgreSQL 18)` job tests it
functionally; no performance figure is enforced on 18. This is
FerroHEALTH's own design; no specification governs it.

`scripts/perf/gate.sh build` builds both servers. `scripts/perf/gate.sh
run` starts PostgreSQL 19 and a stub OpenID Provider from the pins of
`docs/VERSIONS.md`, then both servers, each over a database of its own and
configured through the environment alone, so the base reads the same
settings. It applies the clients under `perf/clients/` to each and seeds
the same single-use authorization codes into both databases. Then it runs
`ferrohealth-perf ab` over `perf/plan.toml`:

1. **Idle.** No request for 60 seconds. The head's CPU must stay under 2 %
   of one core and its database under one transaction a second. The key
   refresh and the sweep each run once a minute.
2. **Load, in pairs.** Four pairs of load phases, each 10 seconds of
   warm-up and 60 seconds at 25 requests a second, against both servers at
   once. The requests take turns over six routes, introspection weighted
   three in eight, as a gateway introspects every request it admits:

   | Group | Request |
   |---|---|
   | `smart-configuration` | `GET /.well-known/smart-configuration` |
   | `jwks` | `GET /jwks` |
   | `token-code` | the authorization code exchange of a public app with PKCE, one fresh code per request |
   | `token-code-dpop` | the same exchange with a fresh DPoP proof per request, which binds the token |
   | `token-client-credentials` | the client credentials grant of a Backend Services client, with a fresh `private_key_jwt` assertion per request |
   | `introspect` | `POST /introspect` of an active token, by a resource server authenticated with HTTP Basic |

3. **The verdict.** The head fails when its p50, p95 or p99 latency is
   more than 25 % over the base's, its throughput or memory more than 20 %
   off, its CPU per request more than 25 % over, or its database
   transactions per request more than 10 % over, beyond the noise the two
   arms show. A breach runs the phase again, and only a breach in most of
   the runs fails. A run the tool cannot judge, such as a stalled runner,
   is retried on a fresh runner, at most twice.

## The latest numbers

Each run writes its reports under `target/perf/` and its summary to the
job's page, where the p50, p95 and p99 of every group and the throughput,
memory and CPU per request of both arms are listed. The run of 2026-11-28,
on a four-core runner (Intel Xeon 6975P-C), measured the head:

| Group | p50 | p95 | p99 |
|---|---|---|---|
| `smart-configuration` | 0.36 ms | 0.57 ms | 0.69 ms |
| `jwks` | 0.38 ms | 0.64 ms | 0.73 ms |
| `token-code` | 3.5 ms | 4.1 ms | 4.4 ms |
| `token-code-dpop` | 3.7 ms | 4.3 ms | 4.6 ms |
| `token-client-credentials` | 2.9 ms | 3.4 ms | 3.7 ms |
| `introspect` | 1.2 ms | 1.8 ms | 2.3 ms |

At 25 requests a second the server used 1.0 ms of CPU and 2.7 database
transactions per request and peaked at 49 MB; at rest it used no measurable
CPU and 0.4 transactions a second. Introspection by HTTP Basic verifies a
client secret once a minute at most, since a secret that verified is cached
for 60 seconds.
