# 0011. Serve backend OIDC requests on the internal listener

Status: Proposed

## Context
Our apps exchange codes and hold tokens in their backends. Those requests can stay on the
private network. The browser still needs the public issuer for sign-in and logout.

## Decision
Extend [ADR 0003](0003-two-listeners.md) by placing each OIDC route on one listener. ADR 0003
defined the internal listener for `/v1` endpoints authenticated with `X-Service-Secret` and gave
it no domain; this decision also serves backend-only OIDC routes on the internal listener under
a private origin while keeping `X-Service-Secret` scoped to `/v1`.

- Public: `/authorize`, `/login`, `/auth/callback`, `/authorize/callback`, `/end_session`,
  `/signed-out`, discovery and `/keys`.
- Internal: `/oauth/token`, `/revoke` and `/userinfo`. Keep their existing OIDC authentication.
  The service secret still applies only to `/v1`.

Remove `/oauth/introspect` from both listeners and discovery. App backends verify JWTs locally
and check revocation as described in [ADR 0010](0010-access-token-revocation.md).

### Transport on the single-host deployment
Keep the public issuer on HTTPS. We deliberately allow HTTP for backend calls on the
same VPS over `dokploy-network`, including `/v1/access-tokens/revocation`. For the token
and UserInfo endpoints this departs from [OIDC Discovery's HTTPS requirement](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata).

Traefik already terminates TLS and forwards requests over HTTP on this network. Direct
backend calls stay on the host. A compromised container could intercept credentials or
tokens. Internal TLS would protect this traffic but leave other HTTP paths carrying
session cookies and service secrets exposed. Host administrators already control the
keys and secrets. For this deployment we accept that risk and avoid operating an
internal CA, distributing trust and managing certificate renewals.

Revisit TLS before adding a second host, connecting an app outside the VPS or registering
a third-party client.

## Consequences
Discovery and tokens keep the public issuer. Discovery publishes the three backend URLs
using `OIDC_INTERNAL_ORIGIN`. The hostname is public information. Deployments must provide
private routing for that origin. Check that each backend library accepts the advertised
token URL, since some clients may require HTTPS.
Clients outside the private network cannot complete token exchange.
