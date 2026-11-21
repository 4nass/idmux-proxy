# Session cookie lifecycle

## When does the cookie expire?

The first IdP session in an empty browser jar starts one clock for the whole
composite cookie. Its deadline is the issue time plus `IDMUX_SESSION_TTL`
(12 hours by default). Times use whole UTC seconds. Adding a slot, switching
accounts, refreshing the native IdP cookie, or changing the encryption key
does not restart the clock. A slot added just before expiry is short-lived.
After the last slot is removed, the next new login starts a new clock.

The proxy checks the deadline before routing a request. At or after the
deadline it clears the cookie. A shorter configured TTL also applies to old
cookies, measured from their issue time. A longer TTL does not extend a
stored deadline. Keep replica clocks in sync and use the same TTL on every
replica. A cookie is never accepted before its issue time. If an otherwise
valid cookie is up to five seconds ahead, the reader returns 503 without
forwarding the request or deleting the cookie. GET and HEAD include
`Retry-After: 1`. A larger difference follows normal invalid-cookie recovery.

Lowering the TTL does not change copies already held by browsers. If a
replica later raises its TTL, an unchanged copy can work again until its
original deadline. A cookie rewritten under the shorter TTL keeps that
shorter deadline. To revoke access now, use the IdP.

When upgrading from a version that renewed the TTL on writes, an existing
cookie keeps its last recorded issue time and deadline. The proxy cannot
recover the first login time from that cookie. Finish upgrading all replicas
before relying on the fixed deadline. An older writer can still renew it.

A previous key can read cookies during rotation. The proxy always writes with
the active key. A read that does not change state does not write a new cookie.
Once a key is removed, a cookie that needs it is rejected before reaching the
IdP. Expired cookies follow the same path. A normal GET or HEAD gets a 303
to a fresh session on the same origin. Other methods get a 400 so that forms
are not sent twice. Both responses clear the composite cookie and use
`Cache-Control: no-store`. A fresh IdMux session may use an existing IdP
login; the proxy does not force a password prompt. Health and readiness
probes do not use cookies.

A request can reach the IdP just before expiry. If its response would change
the cookie after the deadline, the proxy returns 409 without a redirect or
`Set-Cookie`. A late response must not erase a newer login in another tab.
The IdP may already have processed the request. Do not retry a form blindly.

The proxy sends `Cache-Control: no-store` when a response uses a selected
session or sets or clears the composite cookie. Do not configure an edge
cache to override this rule.

## How much fits?

- `IDMUX_MAX_SESSIONS` defaults to 8 and accepts 1 to 32. Empty slots can
  be reused. Starting another login at the configured limit returns 400.
- The encrypted, base64url-encoded **value** must fit in 3,800 bytes. This
  excludes the cookie name and attributes. Long IdP cookies can hit this
  limit before the slot limit. IdMux does not split cookies or evict accounts.
- An oversized incoming value is rejected and cleared. If a new state is too
  large to write, the proxy returns 502 without replacing the last good cookie
  or sending the native identity cookie to the browser. An IdP operation may
  already have taken place.

## Threat model: replay and revocation

Treat the composite cookie as a bearer credential for every slot it contains.
Encryption hides its contents; it does not tell the proxy which copy is the
latest. A copy can still select a slot up to the original deadline if its key
is accepted and the IdP still honors that session. A browser logout or cookie
deletion cannot erase other copies. Revoke the session at the IdP if access
must stop now. Check the IdP's separate policy for already issued tokens.

The default proxy will stay stateless. A future **opt-in** revocation store is
allowed, but there is no backend or setting for it today. It would need a
separate design for replica consistency, retention, and behavior during an
outage before it can promise immediate revocation.

See the [key rotation runbook](operations.md#key-rotation) for a rolling
deployment, rollback, or suspected key compromise.
