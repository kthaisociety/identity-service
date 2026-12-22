# Data model

Follow the links from an account to browser sessions and issued credentials. Lines show selected database relationships.

```mermaid
erDiagram
    users ||--o{ user_roles : holds
    users ||--o{ oidc_sessions : owns
    users ||--o{ oidc_sign_ins : makes
    users ||--o{ oidc_refresh_families : owns
    users ||--o{ oidc_refresh_tokens : owns
    oidc_auth_requests
    oidc_sign_ins ||--o{ oidc_access_tokens : tracks
    oidc_sign_ins o|--o| oidc_refresh_families : links
    oidc_refresh_families ||--o{ oidc_refresh_tokens : groups
```

## Separate lifetimes

A browser session enables single sign-on. A sign-in groups access tokens and an optional refresh family. Ending the browser session alone does not invalidate every token.

## Pending requests

An authorization request can start before Identity knows the user. Its user ID is text without a foreign key. Its request ID can appear on a sign-in even after the pending row has been removed.

## What survives rotation

The database stores hashes of session cookies, authorization codes and refresh tokens. Each access record contains a token ID and expiry. Refresh token hashes survive rotation so Identity can detect reuse. Older refresh families may lack a sign-in link.
