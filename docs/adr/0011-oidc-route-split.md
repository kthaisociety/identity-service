# 0011. Serve backend OIDC requests on the internal listener

Status: Proposed

## Context
Our apps exchange codes and hold tokens in their backends. Those requests can stay on the
private network. The browser still needs the public issuer for sign-in and logout.

## Decision
Extend [ADR 0003](0003-two-listeners.md) by placing each OIDC route on one listener. ADR 0003
defined the internal listener for `/v1` endpoints authenticated with `X-Service-Secret` and gave
it no domain; this decision also serves backend-only OIDC routes on the internal listener under
a private HTTPS origin while keeping `X-Service-Secret` scoped to `/v1`.

- Public: `/authorize`, `/login`, `/auth/callback`, `/authorize/callback`, `/end_session`,
  `/signed-out`, discovery and `/keys`.
- Internal: `/oauth/token`, `/revoke` and `/userinfo`. Keep their existing OIDC authentication.
  The service secret still applies only to `/v1`.

Remove `/oauth/introspect` from both listeners and discovery. App backends verify JWTs locally
and check revocation as described in [ADR 0010](0010-access-token-revocation.md).

## Consequences
Discovery and tokens keep the public issuer. Discovery publishes the three backend URLs
using `OIDC_INTERNAL_ORIGIN`. The hostname is public information. Deployments must provide
private routing and TLS for that origin, and backends must use the advertised endpoints.
Clients outside the private network cannot complete token exchange.
