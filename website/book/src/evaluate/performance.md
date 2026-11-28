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

`scripts/perf/gate.sh build` builds both servers. `scripts/perf/gate.sh
run` starts PostgreSQL and a stub OpenID Provider from the pins of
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
   once. The requests take turns over five routes:

   | Group | Request |
   |---|---|
   | `smart-configuration` | `GET /.well-known/smart-configuration` |
   | `jwks` | `GET /jwks` |
   | `token-code` | the authorization code exchange of a public app with PKCE, one fresh code per request |
   | `token-code-dpop` | the same exchange with a fresh DPoP proof per request, which binds the token |
   | `introspect` | `POST /introspect` of an active token, by a resource server authenticated with HTTP Basic |

3. **The verdict.** The head fails when its p50, p95 or p99 latency is
   more than 25 % over the base's, its throughput or memory more than 20 %
   off, its CPU per request more than 25 % over, or its database
   transactions per request more than 10 % over, beyond the noise the two
   arms show. A breach runs the phase again, and only a breach in most of
   the runs fails. A run the tool cannot judge, such as a stalled runner,
   is retried on a fresh runner, at most twice.

The token endpoint's client credentials grant with `private_key_jwt` joins
the gate once `ferrohealth-perf` signs a fresh client assertion per request
(#1012).

## The latest numbers

Each run writes its reports under `target/perf/` and its summary to the
job's page, where the p50, p95 and p99 of every group and the throughput,
memory and CPU per request of both arms are listed.
