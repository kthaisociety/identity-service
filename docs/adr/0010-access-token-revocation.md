# 0010. Check access-token revocation per sign-in

Status: Proposed

## Context

A JWT signature and expiry cannot tell an app whether identity has since revoked a sign-in.
One user may have several independent sessions in the same app.

## Decision

This supersedes the local-only verification rule in [ADR 0004](0004-apps-sign-in-with-oidc.md).
After verifying the access JWT locally, the backend checks its existing `jti` through the
[internal status endpoint](../../README.md#access-token-status). The service secret and
the app's own credentials are both required.

Postgres associates each access ID and optional refresh family with one sign-in. Identity
stores a code hash and the fields ZITADEL needs to validate an exchange. It publishes the
sign-in only after signing succeeds. The one-minute deadline applies to first redemption.
An expired unused code has no effect. While the sign-in record is retained, a validated
repeat exchange revokes that sign-in's access IDs and refresh family together, even
after the redemption deadline. Ordinary logout and refresh-family revocation
retain the behavior in [ADR 0009](0009-refresh-token-rotation-and-replay.md).

## Consequences

- A backend ends only the affected session on confirmed revocation. An unavailable check
  temporarily blocks protected work once the last fresh answer expires. The session survives.
- Active answers have fixed lifetimes of up to 10 seconds in optional Redis and 30 seconds
  in an app. Allow up to about 40 seconds plus request time for revocation to take effect.
  Local token expiry always wins.
- Keep sign-in records for 24 hours past the later of the last access expiry and the
  family's absolute expiry. Access IDs can be removed at expiry. This grace period adds
  no token validity.
- Existing sessions without tracked IDs must sign in again. Rollout requires checking
  that no production client still depends on those sessions.
- While the existing provider routes remain available, `/userinfo` and `/oauth/introspect`
  enforce revocation too. The userinfo hook receives the token ID and subject. Only
  introspection also receives the calling client ID. Audience enforcement at userinfo
  and the final route split remain separate work.
