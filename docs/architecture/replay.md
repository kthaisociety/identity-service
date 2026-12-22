# Code replay

A validated second exchange affects the credentials from that specific sign-in, even after the initial redemption minute.

```mermaid
flowchart TD
    Code[Received code] --> State{Stored state}
    State -->|Unused and live| Normal[First exchange]
    State -->|Unknown or expired unused| Stop[Reject]
    State -->|Used and retained| Valid{Client, redirect and PKCE valid?}
    Valid -->|No| Stop
    Valid -->|Yes| Pending{Pending request exists?}
    Pending -->|Yes| Mark[Mark for revocation at finalization]
    Pending -->|No| Revoke[Revoke sign-in and linked family]
    Revoke --> Cache[Invalidate cached status after commit]
    Mark & Cache --> Deny[Return invalid_grant]
```

## Before finalization

The duplicate marks the used pending request. If the original exchange reaches finalization, Identity publishes the sign-in as revoked, revokes any family and withholds the response tokens. A failed first exchange may have no issued credentials.

## After finalization

When the pending request has gone, Identity can validate a repeat from retained sign-in data. Revocation affects all access IDs on this sign-in and its refresh family. Separate sign-ins survive.

## Why retain evidence

The first redemption deadline is one minute. Retained metadata supports replay detection until cleanup without extending the validity of any token.
