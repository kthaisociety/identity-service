# identity-service

The one KTHAIS service for sign-in, users and roles, and the only one that holds Google credentials.
Every KTHAIS app signs people in through it ([OIDC](https://openid.net/developers/how-connect-works/)),
and other services manage users and kthais.com Google Workspace accounts through its internal API.

**Status: local sign-in prototype.** It serves OIDC authorization code and refresh flows, Google sign-in,
roles in JWTs, JWKS, discovery, Postgres-backed SSO sessions, internal access-token status and website user import.
User management, Workspace administration and app integration are later rollout steps.

## Start here

Explore the [architecture diagrams and change history](docs/architecture/README.md) for a visual walkthrough of the service.

1. Read [`CONTEXT.md`](CONTEXT.md) for the vocabulary.
2. Read the decisions in [`docs/adr/`](docs/adr/), including the [OIDC library](docs/adr/0006-zitadel-oidc-provider-library.md),
   [SSO sessions](docs/adr/0007-postgres-sso-sessions.md), [signing key](docs/adr/0008-single-configured-signing-key.md),
   [refresh-token policy](docs/adr/0009-refresh-token-rotation-and-replay.md) and
   [access-token revocation](docs/adr/0010-access-token-revocation.md).
3. Look at the existing services below for behavior that later rollout steps must preserve.

### What exists today

The current code shows **what the service has to do**. It is not a template: don't copy its structure or
patterns. Some of it is known to be wrong (see the first bullet).

- **[landingpage-backend](https://github.com/kthaisociety/landingpage-backend)**: sign-in, users and roles
  for kthais.com.
  - `internal/handlers/auth_handler.go`: Google sign-in, session tokens, refresh, logout, and a token
    exchange for the MCP service.
  - `internal/utils/jwt.go`: token handling. `ParseAndVerifyGoogle` never checks `aud` or `email_verified`,
    and `GoogleCallback` uses the claims even when the token is invalid. Don't repeat this.
  - `internal/models/user.go`: users and roles (`user`, `member`, `admin`).
  - Sign-in isn't limited to kthais.com accounts: applicants sign in with their own Google accounts.
- **[onboarding-service](https://github.com/kthaisociety/onboarding-service)**: kthais.com Google Workspace
  accounts.
  - `internal/googleworkspace`: the Workspace admin client.
  - `internal/provisioning`: creating accounts and group memberships.
  - `internal/offboarding`: deactivating and deleting accounts.

Only the Workspace account part moves here ([ADR 0001](docs/adr/0001-scope-users-roles-workspace.md)).
Emails, the onboarding pages and Mattermost stay in onboarding-service.

## Listeners

| Listener | Port in the image | Reachable from | |
|---|---|---|---|
| Public | 8000 (`PUBLIC_PORT`) | the internet | Browser sign-in and logout, discovery, `/keys`, `/health` |
| Internal | 8001 (`INTERNAL_PORT`) | the internal network only | `/oauth/token`, `/revoke`, `/userinfo`, `/health` and `/v1/…` |

[ADR 0011](docs/adr/0011-oidc-route-split.md) applies [ADR 0003](docs/adr/0003-two-listeners.md)
to OIDC. App backends fetch discovery from the public issuer and use the exact endpoint URLs
it returns. Only `/v1/…` needs `X-Service-Secret`. The internal OIDC routes keep their normal
client or bearer authentication. Neither listener serves `/oauth/introspect`.

Only discovery and `/keys` allow cross-origin browser reads (GET and HEAD, without
credentials). Both handle OPTIONS preflight requests. App backends call the internal
endpoints directly.

Before rollout, set `OIDC_INTERNAL_ORIGIN` in the deployment and route it privately to
`INTERNAL_PORT`. Its name appears in public discovery. Restrict access at the network
boundary. HTTP is allowed on the single-host Dokploy network under [ADR 0011](docs/adr/0011-oidc-route-split.md).
Refresh cached discovery documents and verify each backend can exchange a code using the
advertised token URL.

## Running locally

Needs Go 1.27, Docker, a Google OAuth client, and a registered Google callback URL of
`http://127.0.0.1:8010/auth/callback` for local browser sign-in.

```sh
docker compose up -d          # Postgres on 127.0.0.1:5437
cp .env.example .env          # fill in every placeholder and generate both OIDC keys
go run ./cmd/api
curl localhost:8010/health
```

Generate a local RSA key with `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048` and base64-encode
its PEM bytes for `OIDC_SIGNING_KEY_PEM_BASE64`. Generate 32 random bytes and base64-encode them for
`OIDC_CRYPTO_KEY_BASE64` (`openssl rand -base64 32`). Keep both values stable across restarts. Generate
each OIDC client secret with `openssl rand -hex 32` (at least 32 characters); hex avoids raw `+` and `%`
characters that fail with OAuth `client_secret_basic` clients that do not form-encode credentials. Set
`OIDC_CLIENTS_JSON` to an app's client ID, secret, and exact redirect URI; the example uses a local callback
at port 8012, which needs a running app or callback receiver to see the browser return. The automated
HTTP flow test uses a fake Google provider and callback, so it needs no Google credentials.

Tests: `make test` (`go vet ./...` and `go test -race ./...`; database tests need `docker compose up -d`).
On Windows PowerShell, set `$env:TEST_DATABASE_URL='postgres://identity:identity@127.0.0.1:5437/identity?sslmode=disable'`
and run `go vet ./...` and `go test ./...`. The race check needs CGO and a C compiler, which the
CI Linux runner provides. Tests never call real Google APIs.

The schema is SQL files in `internal/database/migrations/`, applied by the server at startup
([PCR 0005](docs/pcr/0005-sql-migrations.md)).

## Configuration

All from env ([PCR 0001](docs/pcr/0001-config-from-env.md)); see `.env.example`.

| Variable | Secret | |
|---|---|---|
| `DATABASE_URL` | yes | Postgres connection string |
| `REDIS_URL` | yes | optional private Redis URL for access-token status and shared sign-in limits |
| `TRUSTED_PROXY_HOST` | no | public reverse proxy hostname or IP. Empty trusts only the TCP peer |
| `OAUTH_RATE_LIMIT_REQUESTS` | no | requests per IP per route in a rolling minute, default 60 (1–1000) |
| `IDENTITY_SERVICE_SECRET` | yes | shared with callers of the `/v1` API |
| `HOST`, `PUBLIC_PORT`, `INTERNAL_PORT` | no | default all interfaces, `8000`, `8001` |
| `OIDC_ISSUER` | no | public HTTPS origin, or localhost HTTP for development |
| `OIDC_INTERNAL_ORIGIN` | no | distinct private HTTP or HTTPS origin for app backends, without a trailing slash. Local example `http://127.0.0.1:8011` |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | yes | Google OAuth client held only by identity |
| `GOOGLE_REDIRECT_URI` | no | the issuer plus `/auth/callback` |
| `OIDC_SIGNING_KEY_PEM_BASE64`, `OIDC_CRYPTO_KEY_BASE64` | yes | stable signing and encryption keys |
| `OIDC_CLIENTS_JSON` | yes | registered app clients, secrets (at least 32 chars; generate with `openssl rand -hex 32`) and exact redirect URIs (HTTPS required under an HTTPS issuer) |

## Sign-in endpoints

Discovery at `/.well-known/openid-configuration` advertises the authorization code flow with
S256 PKCE and query responses, plus refresh tokens. Apps authenticate with `client_secret_basic`
at the token and revocation endpoints. The advertised scopes are `openid`, `email` and `offline_access`.

The browser starts at `/authorize`, visits Google through `/login`, and returns to `/auth/callback`. The provider's
`/authorize/callback` sends a one-use code to the app; its backend exchanges that code at `/oauth/token`.
`/authorize` bounds the raw query (8 KiB) and decoded parameters (`state` and `redirect_uri` 2 KiB,
`scope` 512 bytes, `nonce` and `client_id` 256 bytes, `code_challenge` 128 bytes) before storing a request.
This prototype rejects `prompt` (including `prompt=none`) and `max_age` until forced reauthentication
and silent login are implemented. Apps should request `offline_access` and have their backend renew tokens
at `/oauth/token` with `grant_type=refresh_token`, rather than use silent iframe renewal.
Apps verify access JWTs locally and [check their status](#access-token-status). Access tokens last one hour.
Refresh tokens rotate and each expires within 30 days when the app requests `offline_access`. Renewal stops
90 days after the original sign-in. Reusing a rotated refresh token revokes that sign-in's refresh-token
chain. Serialize code exchanges and refreshes per session. Redeem a code once within one minute.
If the exchange outcome is uncertain, restart sign-in. A validated duplicate revokes the associated
sign-in even after the first minute. On a retryable refresh 5xx keep the refresh token.
On `invalid_grant` end that session.

### Sign-in rate limits

`GET /authorize` and `GET /login` have separate limits. Excess attempts receive HTTP 429 with
`Retry-After` in seconds and `Cache-Control: no-store`. They do not extend the wait.
Redis shares the windows across replicas. Without Redis each replica uses its own bounded
in-memory windows, including during outages ([ADR 0012](docs/adr/0012-sign-in-rate-limits.md)).
If configured Redis fails, each replica logs a fallback warning at most once per minute.

Behind Traefik, set `TRUSTED_PROXY_HOST` to the proxy hostname (e.g. `dokploy-traefik`).
Identity resolves it at startup and stops if resolution fails. Restart if those addresses change.
Verify on staging that the resolved addresses match the actual TCP peers and that Traefik
sets or appends the visitor address in `X-Forwarded-For`. Otherwise visitors can share the
proxy's limit. Users behind the same NAT also share a limit.

The identity browser session lasts 12 hours. On logout, the app backend uses its saved ID token as the
logout hint, revokes its refresh token at `/revoke`, and clears its own session. It then sends the browser to `/end_session` with
that ID token as `id_token_hint`; GET and POST are supported. Identity validates the hint, client and return
URL before changing anything. A matching live
identity session ends that user's identity sessions and the requesting app's refresh tokens. If the identity
session has already expired, identity clears its browser cookies and redirects back without deleting records.
Requests from unrelated sites, or without `Sec-Fetch-Site`, are rejected. For browser logout, hosted apps
follow [app delivery](https://github.com/kthaisociety/infrastructure/blob/main/docs/app-delivery.md) and use
HTTPS on `kthais.com` or a subdomain such as `lucid-staging.kthais.com`. Because `/oauth/token`,
`/revoke` and `/userinfo` are served only on the internal listener (and browser logout requires
same-site HTTPS on `kthais.com`), the loopback `smoke-test` client outside the private network
cannot complete token exchange, refresh, revocation, userinfo or logout against staging identity;
use a hosted app on the private network such as `lucid-staging` for end-to-end staging tests. See
[`PROPOSAL.md`](PROPOSAL.md) for the rollout and landingpage cookie plan.

Failed sign-ins and recovered panics log a fixed category, listener, route pattern and status for staging
diagnosis. Request values, personal data, raw errors and panic contents are excluded from these logs.

### Access-token status

Keep tokens server-side. Verify the access JWT signature with cached JWKS from `/keys`, the issuer,
the app's audience, expiry and token type before using its `jti`. Never substitute an ID token.
After refresh, atomically replace the session's tokens and current access ID. Never authorize a
session past access expiry without a valid replacement.

On the **internal listener only**, send `POST /v1/access-tokens/revocation` without a query string.
Include `X-Service-Secret` and use standard HTTP Basic with the registered client ID and secret
(in Go, `req.SetBasicAuth(clientID, secret)`). Do not form-encode either value. Send only
`{"jti":"<canonical lowercase UUID>"}` as JSON (256 bytes maximum). Responses use `Cache-Control: no-store`.
This checks revocation for the authenticated app. It cannot verify a JWT.

| Response | Backend action |
| --- | --- |
| 200 `{"revoked":false}` | Allow the locally verified token. Cache the decision for at most 30 seconds or until token expiry, whichever comes first. |
| 200 `{"revoked":true}` | Discard any prior active decision and end just this session. |
| 404 `not_found` | Unknown, expired or another client's ID. Require a new sign-in. |
| 400 `invalid_request` or 401 `unauthorized` | Deny access and check the request or service credentials. |
| 405 with `Allow: POST` | Use POST. |
| 503 `server_error` or unreachable service | Use only a still-fresh active decision. Otherwise temporarily deny protected requests, keep the session and check again after recovery. |

Coalesce simultaneous checks for the same session. Reads never extend a cached decision.
An explicit revocation always wins. Apps must still clear their own session on logout.

Identity also checks tracked access IDs at `/userinfo`, rejecting revoked tokens and
non-access tokens such as ID tokens. `/userinfo` returns 403 when the provider's storage
hook rejects an untracked or revoked token or cannot load the required data.
Apps must never use `/userinfo` to authenticate API requests. Verify access JWTs locally
(including `aud`) and use the internal status endpoint for app session decisions.

### Operating the status endpoint

Postgres is authoritative. Leave `REDIS_URL` empty to query it directly. To reduce reads, configure
a private Redis instance per environment with a secret `rediss://` URL and restrict network access.
Size Redis to avoid evicting revocation markers, prefer `noeviction` and keep replica clocks in sync.
Identity caps active answers at 10 seconds and writes a revocation marker after the database commit.
If that write fails, the combined delay can reach about 40 seconds plus request time. A Redis
failure falls back to Postgres. Both `/health` routes continue to check Postgres alone.
Monitor Redis connectivity, status latency, 503s, cache invalidation failures and cleanup errors.
Measure staging traffic before changing either lifetime.

### Sign-in cleanup

Each Identity replica runs one bounded cleanup batch per minute. It removes up to 1,000 expired
browser sessions and 1,000 abandoned authorization requests, skipping locked rows for a later run.
Abandoned requests become eligible five minutes after both the ten-minute request lifetime
and any issued code have expired. This grace period does not extend either deadline.

Once token issuance starts, cleanup handles the request with its sign-in. Unfinished issuance
is eligible after five minutes, beyond the 30-second exchange deadline. Access IDs can be removed
at expiry. Issued sign-ins remain for one day after the last access or absolute refresh expiry,
whichever is later.

Legacy refresh families without a sign-in become eligible at their absolute expiry. Each batch
skips locked families and removes up to 1,000 legacy token hashes and 100 empty expired families.
Staging sessions predating tracking must sign in again. Stop rollout if production clients rely
on untracked tokens.

## Importing website users

For the staging rehearsal, export active users and roles from the **staging**
`kthais-backend` database. Never import production users into staging.

This export temporarily skips deactivated accounts. Skipping a user does not prevent them
from registering again. Before the production migration, Identity must preserve and enforce
deactivation, and the full import must be rehearsed on staging.

Export JSON from `kthais-backend`'s Postgres:

```sh
psql "$WEBSITE_DATABASE_URL" -XAtc "
  SELECT coalesce(json_agg(json_build_object(
    'id', user_id,
    'email', email,
    'roles', roles
  ) ORDER BY id), '[]'::json)
  FROM users
  WHERE deleted_at IS NULL
    AND deactivated_at IS NULL
" > website-users.json
```

Point `DATABASE_URL` at the target identity database for both the staging cleanup and the
import. On **staging only**, clear any throwaway users created during earlier testing before
importing (otherwise anyone who already signed in on staging will conflict on a different
UUID). This `TRUNCATE` is destructive and runs outside the import transaction:

```sh
psql "$DATABASE_URL" -c "TRUNCATE TABLE users, oidc_auth_requests CASCADE;"
```

The target identity database must already be initialized (migrated by `identity-service` at
startup); `import-users` reads `DATABASE_URL` and does not apply schema migrations. Validate
with `--dry-run` first, then run the import inside the identity container (or locally with
`go run ./cmd/import-users`):

```sh
./import-users --dry-run - < website-users.json
./import-users - < website-users.json
```

The import preserves existing UUIDs, leaves `google_sub` as `NULL` so each person links once on
their first verified Google sign-in, and rolls back the entire transaction if any existing user
has a conflicting UUID, email or role set.

## Delivery

Like every KTHAIS app ([infrastructure/docs/app-delivery.md](https://github.com/kthaisociety/infrastructure/blob/main/docs/app-delivery.md)):
PRs need a Conventional Commit title; every merge to `main` builds
`ghcr.io/kthaisociety/identity-service:sha-<7>` and deploys it to staging; merging the release PR releases
`X.Y.Z` for production.

## Docs

- [`CONTEXT.md`](CONTEXT.md): vocabulary
- [`docs/adr/`](docs/adr/): decisions about one part of the code
- [`docs/pcr/`](docs/pcr/): conventions for the whole project
