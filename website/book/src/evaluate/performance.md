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
`docs/VERSIONS.md`, then two instances of each server, each instance over
a database of its own and configured through the environment alone, so the
base reads the same settings. PostgreSQL speaks TLS 1.3 alone, with a
certificate from a CA the run makes, and every connection verifies it in
full. The gate applies the clients under `perf/clients/` to each instance
and seeds the same single-use authorization codes into every database.
Then it runs `ferrohealth-perf ab` over `perf/plan.toml`:

1. **Idle.** No request for 60 seconds. The head's CPU must stay under 2 %
   of one core and its database under one transaction a second. The key
   refresh and the sweep each run once a minute.
2. **Load, in pairs.** Four pairs of load phases, each 10 seconds of
   warm-up and 60 seconds at 25 requests a second, against both arms at
   once. The arm that leads alternates from pair to pair, and the follower
   starts half the plan's cycle in. The pairs take each arm's two
   instances in turn, two pairs on the first instances and two on the
   second. The requests take turns over six routes, introspection weighted
   four in nine, as a gateway introspects every request it admits; the
   count is odd so that neither arm pays for the order:

   | Group | Request |
   |---|---|
   | `smart-configuration` | `GET /.well-known/smart-configuration` |
   | `jwks` | `GET /jwks` |
   | `token-code` | the authorization code exchange of a public app with PKCE, one fresh code per request |
   | `token-code-dpop` | the same exchange with a fresh DPoP proof per request, which binds the token |
   | `token-client-credentials` | the client credentials grant of a Backend Services client, with a fresh `private_key_jwt` assertion per request |
   | `introspect` | `POST /introspect` of an active token, by a resource server authenticated with HTTP Basic |

3. **The verdict.** Each metric is the median over the pairs of the head's
   value over the base's. The head fails when its latency is more than
   25 % over the base's, its throughput or memory more than 20 % off, its
   CPU per request more than 25 % over, or its database transactions per
   request more than 10 % over, beyond the noise floor the two arms and
   the pairs show, and only when it breaches in most of the pairs.

## How the gate separates a change from noise

Each token group gets about 165 requests in a phase, the five groups
other than introspection a ninth of the 1,500 requests each. A latency
quantile breaches in a pair only when the head's 95 % rank interval lies
wholly above the base's, scaled by the tolerance and the noise floor.
Intervals that do not overlap show a difference at the 5 % level or
stricter (Schenker and Gentleman, The American Statistician 55(3), 2001).
A p99 needs about 1,000 samples in a window before its interval closes
above, so at 165 samples the p99 is reported with a warning and never
judged; the p50 and the p95 carry the latency verdict. A single slow
request therefore cannot fail a pull request.

Two instances of one build on one runner can differ by 20 to 30 % on some
groups for a whole run. With each arm on two instances, such an offset
reaches half of the pairs, widens the noise floor and makes no majority,
while a slowdown in the code reaches every instance of the head and every
pair.

A pair cannot be judged when a phase stalls or when the head's second
half over its first, against the base's, moves outside 0.8 to 1.25 on a
p50 or p95 whose interval excludes that band. The tool then measures up to
two more pairs. A run that still cannot be judged exits 2 and is retried
on a fresh runner, at most twice.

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
