# Service startup

Two HTTP listeners run in one Go process. They share the same Identity store, provider and database.

```mermaid
flowchart LR
  Config[Validate environment] --> Proxy[Resolve trusted proxy if set]
  Proxy --> DB[(Open PostgreSQL)]
  DB --> M[Apply SQL migrations]
  M --> Store[Build store and provider]
  Store --> Google[Discover Google provider]
  Google --> Public[Public listener]
  Google --> Internal[Private listener]
  Google --> Job[Cleanup timer]
```

## Before accepting traffic

Gin uses release mode and a restricted logger. Invalid origins, weak client secrets, unknown client fields or an unresolved configured proxy stop startup. The public issuer and private origin must differ. A client secret must have at least 32 characters without whitespace or control characters.

## Required dependencies

Startup loads the configured signing and encryption keys. Identity needs PostgreSQL and Google provider discovery. Both /health routes check database connectivity. A healthy response alone cannot confirm working Google sign-in or private app routing.

## Optional dependencies

Redis supports revocation status and shared rate limits. A malformed Redis URL fails validation. A runtime outage falls back to PostgreSQL for status and local memory for limits.

## Shutdown

An interrupt or termination signal cancels the maintenance loop. The servers share a ten-second shutdown deadline.
