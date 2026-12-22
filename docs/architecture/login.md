# Sign-in

Follow a first visit with Google or use an existing single sign-on session.

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant I as Identity
    participant G as Google
    participant P as PostgreSQL
    participant A as App backend
    B->>I: /authorize
    I->>P: Store authorization request
    B->>I: Follow redirect to /login
    alt Valid SSO session
        I->>P: Complete login from session
    else Google sign-in required
        I-->>B: Redirect to Google
        B->>G: Authenticate
        G-->>B: Redirect with Google code
        B->>I: /auth/callback
    I->>G: Exchange Google code
    G-->>I: Return tokens
    I->>I: Verify Google identity
        I->>P: Resolve user and create session
    end
    B->>I: Follow /authorize/callback
    I-->>B: Redirect with Identity code
    B->>A: App callback
    A->>I: /oauth/token with code and verifier
    I->>P: Stage sign-in, finalize after signing
    I-->>A: Tokens
```

## Two codes

Google issues the first code to Identity. Identity issues a separate code to the app. Only the second code goes to the app backend.

## Account linking

A verified Google email can link an imported user once when the Google subject is null. A different subject cannot claim an already linked email.

## Sign-in result

Refresh tokens depend on the requested access. A signing failure leaves the staged sign-in unusable.
