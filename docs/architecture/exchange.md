# Code exchange

The app redeems a one-time code on the private listener. Identity tracks which credentials belong to that sign-in.

```mermaid
sequenceDiagram
    participant A as App backend
    participant I as Identity
    participant P as PostgreSQL
    A->>I: POST /oauth/token with code and verifier
    I->>P: Claim unused code within one minute
    I->>I: Validate client, redirect and PKCE
    I->>P: Stage sign-in and access ID
    opt offline_access
        I->>P: Add refresh family and token hash
    end
    I->>I: Sign tokens
    I->>P: Remove pending request and finalize
    alt No validated replay
        I-->>A: Tokens with no-store
    else Replay recorded
        I-->>A: invalid_grant
    end
```

## Why stage issuance

A staged sign-in is marked issuing. Only issued records can be used for access status and refresh. Database transactions do not span token signing. Failed signing can leave staged records for cleanup.

## What the app receives

The ID token describes the authentication. A signed access JWT identifies the app audience, carries email and roles and expires after one hour. The optional refresh token lets the backend renew access.

## Retry rule

The first lookup consumes the code. Serialize exchanges and start a fresh sign-in if the outcome is uncertain. A validated repeat can revoke credentials from a successful exchange.
