# Errors & recovery

Browser pages help the person recover. Backends use HTTP status and protocol errors to decide what to do next.

```mermaid
flowchart LR
    Entry[Failure] --> UI[Browser login or logout]
    UI --> Page[Safe message and next step]
    Entry --> API[Token request]
    API --> Grant[Invalid grant]
    API --> Storage[Storage failure or timeout]
    Grant --> New[Restart affected session]
    Storage --> Temp[503 server_error]
    Entry --> Logs[Restricted failure logging]
```

## Browser experience

Cancellation, expired login and account conflicts have dedicated messages. Only an account that needs help linking offers the support address. Requests with a validated app redirect can also return a protocol error to the app.

## Token responses

The token handler buffers the provider result. A tracked storage failure or a 30-second deadline produces a sanitized 503. Other provider server errors keep their status with a generic body. Responses use no-store.

## Diagnostics

The service uses Gin release mode and records fixed categories, listener, route pattern and status for failures. Logs exclude raw errors, request values, credentials and personal information.
