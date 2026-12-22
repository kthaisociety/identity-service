# Scheduled cleanup

Each running instance starts a maintenance loop. A minute tick runs one bounded transaction with a ten-second timeout.

```mermaid
flowchart TD
    Tick[Minute tick] --> Sessions[Expired SSO sessions]
    Sessions --> Requests[Abandoned authorization requests]
    Requests --> Access[Expired access IDs]
    Access --> Grants[Eligible sign-ins]
    Grants --> Children[Remove pending state and drain expired chains]
    Children --> Parents[Delete eligible empty families and sign-ins]
    Parents --> Legacy[Drain expired legacy families]
    Legacy --> Commit[Commit batch]
```

## Pending work

Unfinished requests must outlive the ten-minute request window and a five-minute grace. Any code must also have expired at least five minutes ago. Staged exchanges are handled separately after five minutes.

## Retention

Issued sign-ins remain through the later of last access expiry and absolute refresh expiry plus 24 hours. Individual access IDs can go at expiry. Legacy families without a sign-in are drained after absolute expiry.

## Bounded work

Each pass selects up to 100 tracked sign-ins and 100 legacy families. Session, pending request, access ID and token removal queries use batches of up to 1,000. Locked rows can be skipped. Leftovers wait for another pass.

## Account boundary

The job does not delete user accounts or roles. A failed transaction rolls back and the next tick can retry.
