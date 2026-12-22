# Account deactivation

IT-146 would suspend access across all apps while preserving the account. The caller authentication method is open for discussion.

```mermaid
flowchart TD
    O[Onboarding service] --> A[Authorize caller]
    A -->|Allowed| T[One database transaction]
    T --> U[Mark user inactive]
    T --> S[Remove SSO sessions]
    T --> F[Revoke sign-ins and refresh families]
    U & S & F --> C[Commit]
    C -.-> R[Invalidate cached status]
    classDef new fill:#fff1cf,stroke:#dfab4c,color:#734309
    class O,A,T,U,S,F,C new
```

## Current behavior

Identity can revoke a sign-in on validated code replay. It has no account-wide suspension operation. The staging export currently excludes deactivated users.

## Proposed behavior

Reject inactive users during linking, sign-in and token issuance. Preserve their UUID, roles and Google link. Import their original deactivation timestamp. Existing cache windows still apply.

## Reactivation

Require fresh sign-in and keep old credentials invalid. The design still needs to address pending requests that began before reactivation.

## Open decision

Dedicated service secrets could authenticate Onboarding directly. OAuth client credentials would add a token exchange and scoped service tokens. Ordinary app credentials should grant no account management rights. No approach has been selected.

## Outside the proposal

Suspension is reversible. It preserves the account and assigned roles. It does not erase personal data, determine alumni eligibility or suspend Google Workspace itself.
