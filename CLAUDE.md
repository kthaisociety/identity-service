# CLAUDE.md

identity-service is the KTHAIS OIDC provider and the only service that holds Google credentials.
It handles Google sign-in, single sign-on, role claims, token issuance, refresh and revocation.
User management and Google Workspace administration are planned. The stack is Go, Gin, GORM and Postgres.

## Commands

- Local Postgres: `docker compose up -d`
- Config: `cp .env.example .env`, then fill in the secrets
- Run: `go run ./cmd/api` (public on `127.0.0.1:8010`, internal on `127.0.0.1:8011` with the example env)
- Test: `make test` (needs `docker compose up -d`; `go vet ./... && go test -race ./...`)
- Image: `docker build -t identity-service .`

## Layout

- `cmd/api`: wiring and startup of both listeners
- `cmd/import-users`: one-time CLI to import exported website users and roles
- `internal/config`: env, validated at boot
- `internal/handlers`: public browser and discovery routes, internal backend routes
- `internal/googleauth`: Google sign-in and ID token verification
- `internal/oidcprovider`: ZITADEL provider, Postgres-backed sessions and token storage
- `internal/safelog`: safe logging helpers
- `internal/userimport`: transactional user and role import with conflict checks
- `internal/database`: Postgres connection and migrations (`migrations/*.sql`, applied at startup)

## Rules

- When changing an operation or service boundary, update its [architecture diagram](docs/architecture/README.md)
  and relevant issue history in the same review. Keep proposals separate and summarize the impact.

- Read `CONTEXT.md` for vocabulary, `docs/adr/` for decisions and `docs/pcr/` for conventions before
  changing a part they cover. Record a new decision as a new ADR or PCR, never by editing an accepted one.
- See ADRs 0006–0008 for the OIDC library, session store and key strategy.
- Nothing that manages users or uses Workspace admin rights goes on the public listener (ADR 0003).
- Redirect URIs are matched exactly against config, never by prefix or pattern (ADR 0005).
- landingpage-backend and onboarding-service are references for required behaviour, not code to copy.
- Never log or return tokens, secrets, credentials or users' personal data in errors.
- Schema changes are new SQL files in `internal/database/migrations/`, never `AutoMigrate` (PCR 0005).
- PR titles and commits are Conventional Commits (`feat:`, `fix:`, `docs:`, …): they drive releases.
