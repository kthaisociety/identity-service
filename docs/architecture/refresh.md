# Token renewal

A refresh family is the chain of replacement tokens from one sign-in. Only one generation is current.

```mermaid
sequenceDiagram
    participant A as App backend
    participant I as Identity
    participant P as PostgreSQL
    A->>I: POST /oauth/token with refresh token
    I->>P: Look up grant and load current claims
    I->>I: Check authenticated client
    I->>P: Lock family and recheck token
    alt Previous token already used
        I->>P: Commit family revocation
        I-->>A: invalid_grant
    else Current token and live grant
        I->>P: Record access ID, mark used, store replacement
        I-->>A: New tokens
    else Invalid or expired
        I-->>A: invalid_grant
    end
```

## Expiration

Each refresh token lasts up to 30 days. The family stops 90 days from original authentication. A narrower scope for one access token does not narrow the original family grant.

## One request at a time

Backends should serialize refresh and replace the saved tokens together. Reusing a rotated token for that client revokes the family. Existing access JWTs keep their own lifetimes unless the sign-in itself is revoked.

## Storage failure

If a storage read or rotation transaction fails, Identity returns a retryable error. A failed transaction rolls back token consumption. Keep the saved refresh token on a retryable storage response. End the affected session on invalid_grant.
