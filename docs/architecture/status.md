# Access checks

How the backend should check a token before allowing a protected action. App-side caching is an integration contract.

```mermaid
sequenceDiagram
    participant A as App backend
    participant I as Identity
    participant R as Redis
    participant P as PostgreSQL
    A->>A: Verify JWT locally
    opt No fresh app decision
        A->>I: Check token ID with app credentials and service secret
        opt Redis configured
            I->>R: Look up status
        end
        alt Fresh cache hit
            R-->>I: Status
        else Miss or unavailable
            I->>P: Check token and sign-in for this client
            P-->>I: Status if known and unexpired
        end
        I-->>A: Active, revoked, unknown or unavailable
    end
```

## Timing

Identity caches active status for up to 10 seconds. An app may cache it for 30 seconds. Together that can delay enforcement by about 40 seconds plus request time. Token expiry still applies.

## What gets checked

The backend verifies the access JWT signature, issuer, audience, type and expiry. It sends only the token ID in the JSON body to POST /v1/access-tokens/revocation. Identity checks the service secret and app credentials. A fresh positive decision may be reused without extending its deadline.

## Response codes

200 reports whether the sign-in was revoked. Unknown, expired and other-client IDs return 404. Reject bad requests or credentials on 400 or 401. A 503 means the status check failed.

## Failure handling

A revoked or unknown token requires sign-in. When status is unavailable and no fresh result remains, block protected work temporarily and keep the app session for retry.
