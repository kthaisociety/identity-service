# User information

An app with an access token can ask Identity for current account claims on the private listener.

```mermaid
sequenceDiagram
    participant A as App backend
    participant I as Identity
    participant P as PostgreSQL
    A->>I: /userinfo with bearer access token
    I->>I: Provider validates token
    I->>P: Check access ID, subject, expiry and sign-in
    alt Active and account readable
        I->>P: Load email and roles
        I-->>A: User claims
    else No active match or unreadable account
        I-->>A: Deny request
    end
```

## Which token

An ID token tells the app about sign-in. It lacks a tracked access ID for this check. Identity requires an unexpired access record linked to an issued, unrevoked sign-in for the subject.

## Which app

This bearer endpoint cannot establish which app is presenting a token. The app backend must verify its own audience before authorizing a request. Use the separate client-scoped status operation for revocation checks.

## Freshness

The store checks PostgreSQL directly here. JWT claims reflect issuance time. User information can reflect changes made since then.
