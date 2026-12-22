# Sign-in limits

The two public entry points have independent rolling budgets. Limits apply before saving authorization state.

```mermaid
flowchart TD
    Start[GET /authorize or /login] --> IP[Determine client IP and route]
    IP --> Shared{Redis usable?}
    Shared -->|Yes| R[Shared rolling window]
    Shared -->|No| L[Local rolling window]
    R & L --> Limit{Within budget?}
    Limit -->|No| Wait[429 and Retry-After]
    Limit -->|Yes| Route{Route}
    Route -->|login| Login[Check browser binding]
    Route -->|authorize| Size[Check query and parsed parameters]
    Size --> OK[Store valid requests only]
```

## Budget

The default is 60 requests per IP per route per rolling minute. OAUTH_RATE_LIMIT_REQUESTS accepts 1 through 1,000. Rejected requests do not extend the wait. Only the configured trusted proxy can supply the forwarded client address.

## Fallback

Without Redis, each process counts separately. Recovery or a replica change can allow extra attempts. Local windows are bounded. A configured Redis failure produces a rate-limited warning.

## Size limits

The raw query cap is 8 KiB. Decoded state and redirect_uri allow 2 KiB each, scope 512 bytes, nonce and client_id 256 bytes each and code_challenge 128 bytes.
