# Website import

An operator exports website records and runs a separate command against an already migrated Identity database.

```mermaid
flowchart TD
    Web[Website database] -->|Operator export| JSON[JSON array]
    JSON --> Validate[Decode and normalize]
    Validate --> Batch[Begin one transaction]
    Batch --> Match{Check UUID and email}
    Match -->|New| Insert[Insert original UUID and exact roles]
    Match -->|Exact identity and roles| Keep[Leave account unchanged]
    Match -->|Conflict| Abort[Roll back batch]
    Insert & Keep --> More{More records?}
    More -->|Yes| Match
    More -->|No| Mode{Dry run?}
    Mode -->|Yes| Preview[Report counts and roll back]
    Mode -->|No| Save[Commit and report counts]
```

## Who moves the data

The operator runs the export against kthais-backend’s database. The import-users CLI reads a file or standard input. Identity has no live connection to the website database. A dry run executes writes inside a transaction and rolls them back.

## Matching rules

UUIDs and normalized emails must be unique in the input. Roles are exact user, member or admin values. Duplicate roles collapse. An existing account must match UUID, email and role set. Reimport preserves any existing Google link.

## First sign-in

New imported accounts start with no Google subject. Their first verified Google sign-in can link by email and keep the original account ID and roles.

## Rollout boundary

The documented staging export skips deactivated users. IT-146 proposes preserving their status before production migration. Clearing staging data is a separate destructive operator step, outside the import transaction.
