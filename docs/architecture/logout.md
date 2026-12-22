# Logout & revocation

The app session, Identity browser session and ability to renew tokens are separate. A complete logout coordinates all three.

```mermaid
sequenceDiagram
    participant A as App backend
    participant B as Browser
    participant I as Identity
    participant P as PostgreSQL
    A->>I: POST /revoke with refresh token
    I->>P: Revoke matching client family if found
    A->>A: Clear app session and retain logout hint for redirect
    A-->>B: Redirect to Identity
    B->>I: /end_session with ID token hint
    I->>I: Check request origin, hint, client and return URL
    alt Live matching session
        I->>P: End user SSO sessions and app refresh families
        I-->>B: Clear cookies and redirect
    else Missing or expired session
        I-->>B: Clear cookies and redirect
    else Invalid request or mismatched session
        I-->>B: Reject browser logout
    end
```

## Backend revocation

An app may revoke its own refresh family using a current or previously used token. Unknown tokens and tokens owned by a different client receive a success response without revoking another app’s family.

## Browser logout

The browser sends a same-site, same-origin or direct navigation request. A valid matching live session ends all of this user’s Identity sessions and refresh families for the requesting app. Without a live session the browser step leaves database records alone.

## What survives

Ordinary logout leaves already issued access JWTs valid until their own expiry or a separate sign-in revocation. Other apps may have their own sessions and refresh families.
