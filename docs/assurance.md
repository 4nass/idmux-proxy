---
title: Security, conformance, and performance
---

# Security, conformance, and performance

This report covers [issue #2](https://github.com/4nass/idmux-proxy/issues/2).
The baseline is `main` at `255ca64`, after the session lifecycle change.
It covers the source and local test fixtures, not a production deployment.

## What main already covered

- CI runs Go race tests, lint, CodeQL, `govulncheck`, a Trivy image scan,
  binary and image builds, and Compose checks. The matching checks passed on
  the baseline commit: [CI](https://github.com/4nass/idmux-proxy/actions/runs/48885221836),
  [Security](https://github.com/4nass/idmux-proxy/actions/runs/48885221961),
  and [CodeQL](https://github.com/4nass/idmux-proxy/actions/runs/48885221840).
  Release CI scans both image architectures and builds their SBOMs before
  publishing. It attests images after the push.
- The Keycloak test runs two accounts in Chromium. It tests login queuing,
  account switching, OIDC tokens, refresh, targeted logout, and replica
  failover. The HTTPS lifecycle test covers expiry and key rotation.
- Go tests cover request size limits, timeout and body-read failures,
  malformed IdP cookies, and log redaction. Ordinary Go tests ran only the
  seed cases for the existing fuzz targets.

## What this change adds

- Twelve clients, up to eight at once in the assurance job, use separate
  cookie jars. Each logs in, switches accounts, checks that refresh replaces
  the right credential, and logs out one account without losing the other.
- A real loopback socket closes and reopens for the test IdP. During the
  outage, all three replicas return a safe 502 without updating the cookie.
  The same browser session then works on all three. This does not test IdP
  data persistence.
- CI repeats the proxy's error tests and runs time-boxed, in-memory fuzz
  targets for composite cookies, session state, header and query selectors,
  IdP Set-Cookie parsing, and response header filtering.
- CI checks both browser test lockfiles with `npm audit --audit-level=high`.
  Both audits returned zero known vulnerabilities in this run.

Run the same loopback tests and benchmark on Linux or WSL with the Go version
in `go.mod`:

```sh
bash integration/assurance/run.sh
```

The load test starts all its own listeners on loopback. It does not accept a
target address or use real IdP accounts or keys.

Local evidence: `go mod verify` reported `all modules verified`. Both npm
audits reported `found 0 vulnerabilities`. The two race-tested packages and
all five fuzz targets passed. The new GitHub workflow repeats these checks
when the branch is submitted.

## Performance baseline

Reference run: Go 1.26.8, Linux/amd64 on WSL, Intel Core i7-10700T. Three
separate proxy test processes sit behind a TLS edge and share one test IdP.
The benchmark sends read-only requests with a valid cookie. It does not
include network latency, external IdP work, or writing logs to disk.

| Parallel workers | Throughput | p95 upper bucket | p99 upper bucket |
| --- | ---: | ---: | ---: |
| 1 | 1,263–1,413 req/s | 1–2 ms | 2 ms |
| 4 | 3,779–4,414 req/s | 2–4 ms | 4–8 ms |

These ranges are from three two-second runs per worker count, with no failed
requests. They are local reference values, not production capacity promises
or CI latency thresholds. A request over the largest bucket is counted
separately. Before choosing production replica counts, set a target request
rate, latency, and error budget. Measure with the real ingress and IdP at the
expected mix of login, account, refresh, and logout requests. Check CPU and
memory with one replica unavailable.

The default server limits are 32 KiB of request headers, a 1 MiB request body,
and 45 seconds for one IdP request. The session value is limited to 3,800 bytes
and the full Set-Cookie value to 4,096 bytes. An IdP with larger login forms or
larger cookies can reach those limits before the proxy reaches its read-load
rate. See [configuration](configuration.md) and [session lifecycle](session-lifecycle.md).

## Security review

IdMux is a Go reverse proxy, not an IdP or a relying party. The browser sends
an encrypted bearer cookie and a slot selector. IdMux verifies the cookie
and sends only the selected native identity cookie. Operators own keys, clock
sync, TLS, and network policy. The IdP owns login, identity and revocation.
The relying party checks its protocol callbacks.

| Area | Checked in source or local tests | Remaining check or decision |
| --- | --- | --- |
| Session fixation | Browser-supplied native identity cookies are stripped. The proxy learns slot credentials from IdP responses. | Verify native session rotation and login binding with each IdP. |
| CSRF | The default cookie is Secure in production, HttpOnly and SameSite=Lax. The session list checks supplied Origin and Referer. | This is not a general CSRF check. The IdP and relying party own CSRF protection for their login, callbacks and logout. Review any Secure SameSite=None deployment separately. |
| XSS | The login queue escapes dynamic HTML, uses a nonce CSP, and checks redirect origins. | IdP pages on the proxy origin are trusted. Validate any custom IdP theme and do not serve unrelated content on that origin. |
| Replay | Expiry uses the original deadline, and a retired key cannot read old cookies. | Logout cannot revoke other already-issued copies. Use the IdP for immediate revocation. Keep replica clocks in sync. |
| Session leakage | Native credentials are not returned in the session list or main log fields. Cookie responses use no-store. | Keep metrics and probes private. Serve the session list only on the expected browser origin. Check ingress cache and log rules. |

No high-risk defect was confirmed in this bounded defensive review. That is not
a claim that the system is free of vulnerabilities. The browser login queue
serializes new logins in its supported flow. Concurrent writes to the same
cookie outside that flow still do not merge. A production ingress, SAML, and
other IdP profiles were not covered by this run.
