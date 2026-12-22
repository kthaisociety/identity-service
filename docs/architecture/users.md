# Accounts & roles

Identity uses Google's stable subject to find a person. The app receives the Identity UUID as its subject.

```mermaid
flowchart TD
  V[Verified Google subject and email] --> Known{Subject known?}
  Known -->|Yes| Update[Keep UUID and update changed email]
  Known -->|No| Insert{New user inserted?}
  Insert -->|Yes| Role[Assign user role]
  Insert -->|Conflict| Link[Link matching email only if subject is null]
  Link --> Read{Find subject again}
  Read -->|Found| Update
  Read -->|Missing| Deny[Stop and show account help]
  Role & Update --> Done[Return Identity UUID]
```

## First visit

The Google adapter checks the ID token and requires a subject and verified email. Identity trims and lowercases the email. New accounts and their default user role are created in a single transaction.

## Imported account

A matching imported account keeps its UUID and exact roles. A conditional update links the subject once. Another Google subject cannot replace the saved link by presenting the same email.

## Concurrent sign-ins

Unique constraints settle competing inserts. After an insert conflict the store reads back by subject, so parallel visits by the same person converge. An existing subject changing to an occupied email cannot merge two accounts.

## Role ownership

PostgreSQL stores user, member and admin assignments. Identity reads roles when issuing claims. Website profile data remains with the website.
