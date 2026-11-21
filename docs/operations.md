---
title: Operations
---

# Operations

## Production requirements

- Run the proxy and IdP over TLS.
- Keep `IDMUX_COOKIE_SECURE=true`.
- Store `IDMUX_ENCRYPTION_KEY` in a secret manager.
- Use a short `IDMUX_SESSION_TTL`.
- Restrict network access to the proxy and upstream.
- Set `IDMUX_TRUSTED_ORIGINS` for the public browser origin.
- Test login, callback, token refresh, account switching, and logout with the
  exact IdP version used in production.

## Key rotation

Use a secret manager. In the steps below, A and B are key labels, not key
values. Each key must be 32 random bytes, stored in base64. All replicas must
use the same session policy and have clocks that agree.

Monitor clock offset before and during rollout. If a replica reports
`session clock is behind`, check its time source and the writers' clocks.
Restarting the proxy or changing keys does not fix clock drift.

| Step | Active key (`IDMUX_ENCRYPTION_KEY`) | Read keys (`IDMUX_ENCRYPTION_KEY_PREVIOUS`) |
| --- | --- | --- |
| Start | A | empty |
| Prepare every replica | A | B |
| Switch writers | B | A |
| Retire A | B | empty |

1. Add B as a read key everywhere. Wait for this rollout to finish before any
   replica writes with B. Include standby replicas and any autoscaling template.
2. Switch the active key to B and keep A as a read key. Check a test account
   on two replicas. A cookie issued with A should still route to the same
   account. After a session change, the new cookie should work on a B-only
   canary. Do not print or log cookie values during these checks.
3. Record when the **last A writer** stopped. Keep A for at least the longest
   TTL it issued, plus the allowed clock difference between replicas. If a
   rollback writes with A again, restart the wait.
4. Remove A from all read lists. A browser that still sends an A cookie must
   start a fresh session. Cookies already written with B keep their original
   deadline.

During a normal rollback, keep both keys readable while either writer can
still serve traffic. Never roll back to A alone after B has written cookies.

If A may be compromised, skip the grace period. Switch to B and remove A
from every serving replica, draining any replica that still accepts A. Expect
users with A cookies to need a fresh session. This does not revoke IdP sessions,
tokens, or cookies already written with B. Use the IdP's own incident process
to revoke affected sessions and tokens.

## Logs

Logs are JSON. They may contain a path, event name, status, or selected numeric
index. They must never contain cookie values, tokens, encryption keys, or user
session IDs.
