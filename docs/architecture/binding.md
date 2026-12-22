# Browser & SSO

A short-lived cookie ties each sign-in attempt to one browser. A separate cookie lets the same person sign in to a second app.

```mermaid
sequenceDiagram
    participant B as Browser
    participant I as Identity
    participant P as PostgreSQL
    B->>I: GET /authorize
    I->>P: Save request with browser binding hash
    I-->>B: Set request cookie and redirect
    B->>I: GET /login with cookies
    I->>P: Verify binding and check session
    alt Live SSO session
        I->>P: Reuse user ID and original authentication time
    else No live session
        I-->>B: Continue through Google
        B->>I: Return with Google code and state
        I->>P: Complete verified login and create session
    end
    B->>I: Follow /authorize/callback
    I->>P: Check binding and save app code hash
    I-->>B: Clear request cookie and redirect to app
```

## Two tabs

Each authorization request gets its own cookie name. Two tabs can finish independently. The pending browser request lasts ten minutes. The request ID alone is insufficient to finish it.

## Two apps

A live 12-hour Identity session lets the next registered app skip Google. Each app still receives a distinct code and exchanges it for its own tokens. Reusing the session keeps the original authentication time.

## Stop conditions

An invalid binding stops the flow. Google sign-in also checks state and a verified Google identity before completing login. The login UI does not support prompt or max_age.
