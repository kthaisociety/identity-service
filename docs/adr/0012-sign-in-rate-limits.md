# 0012. Limit public sign-in attempts

Status: Proposed

## Context

Browsers can create authorization requests and start login before we know the user.
Apps share this service, so an outage in optional Redis should leave sign-in available.

## Decision

Limit attempts by client IP separately on `/authorize` and `/login` before database work.
Only trust forwarded addresses from the configured proxy. Use a rolling minute in Redis,
keyed by route and a hash of the IP. Admit concurrent requests atomically using Redis time.

## Consequences

If Redis is absent or fails, each process enforces its own rolling limit. Local and shared
windows are independent, so outages, recovery and restarts can allow extra attempts.
Each process keeps up to 10,000 local windows. At capacity, new addresses share one
overflow window per route until space is available. Shared networks can hit the limit
together, and traffic spread across many IPs can still reach the database.
