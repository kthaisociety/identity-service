# System map

Follow a request from the browser or an app backend into Identity. Select a component to see its responsibilities.

```mermaid
flowchart LR
  Browser[Browser] -->|Sign in| Public[Public API]
  Backend[App backend] -->|Exchange code| Internal[Internal API]
  Public -->|Google login| Google[Google]
  Public -->|Sessions| DB[(PostgreSQL)]
  Public -.->|Rate limits| Cache[(Redis)]
  Internal -->|Tokens and roles| DB
  Internal -.->|Status cache| Cache[(Redis)]
  classDef api fill:#173d80,stroke:#173d80,color:#fff
  classDef data fill:#e0f6f1,stroke:#77b9ad,color:#105d55
  class Public,Internal api
  class DB,Cache data
```

## Browser

The browser follows redirects between the app, Identity and Google. It carries an authorization code back to the app. The backend exchanges that code privately.

## Backend

A registered app backend sends the code, its credentials, the redirect URI and the PKCE verifier to /oauth/token. This is the intended client contract. App rollout is separate.

## Public

The public listener handles /authorize, /login, both callbacks and /end_session. It also exposes discovery and public signing keys. Sign-in rate limits use Redis when configured, with a local fallback.

## Internal

The private listener serves /oauth/token, /userinfo, /revoke and /v1/access-tokens/revocation. The status route checks the service secret and app credentials. Account administration is still proposed.

## Google

Identity exchanges the Google code and verifies the returned identity. The stable Google subject identifies returning users even when their email changes.

## DB

PostgreSQL holds users, roles, pending requests, browser sessions and token records. Identity checks this database whenever cached status is unavailable.

## Cache

Redis is optional. It can share rate limits across replicas and cache active token status for up to 10 seconds. PostgreSQL remains authoritative.
