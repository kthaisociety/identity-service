# Inside Identity

One Go process handles both HTTP listeners. The OIDC provider is an embedded library. Google is an external identity provider.

```mermaid
flowchart LR
    Request[HTTP request] --> Router[Gin routing and middleware]
    Router -->|Protocol endpoints| OP[ZITADEL OIDC library]
    Router -->|Login and callbacks| Login[Identity handlers]
    Login --> Adapter[Google adapter]
    Adapter --> Google[Google]
    Router -->|Status and limits| Store[Identity store]
    OP -->|Storage hooks| Store
    Login --> Store
    Store -->|GORM and SQL| DB[(PostgreSQL)]
    Store -.-> Cache[(Redis)]
```

## Who handles a request

Gin selects the listener and route, applies the relevant checks and records failures. ZITADEL handles the OIDC protocol. Identity supplies registered clients, signing material, user claims and persistence through its store.

## Google and Identity

The Google adapter handles the upstream Google exchange. Identity verifies the returned account, resolves its local UUID and manages browser sessions. Apps receive tokens issued by Identity.

## State and background work

The store coordinates PostgreSQL transactions and optional Redis operations. The maintenance loop calls the store directly. The separate import CLI uses the database without either HTTP listener.
