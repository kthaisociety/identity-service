# Change history

From the first sign-in prototype through IT-92, grouped by issue item. Follow a flow to see how it works today. PR links record implementation work, not deployment status.

## Foundation — Sign-in prototype

Introduced Google sign-in, a shared Identity session and app-specific tokens. The website continues to own profiles.

[System map](map.md) · [Inside Identity](components.md) · [Sign-in](login.md) · [Data model](data.md) · [PR #6](https://github.com/kthaisociety/identity-service/pull/6)

## IT-92 · 1 — Bind each login to its browser

A separate cookie per attempt ties login and callbacks to the initiating browser, including parallel tabs.

[Browser & SSO](binding.md) · [Sign-in](login.md) · [PR #8](https://github.com/kthaisociety/identity-service/pull/8)

## IT-92 · 2 — Validate the parsed request

Require S256 PKCE and supported response options before saving a request. Apps can rely on a single code flow.

[Browser & SSO](binding.md) · [Endpoints & discovery](routes.md) · [PR #9](https://github.com/kthaisociety/identity-service/pull/9)

## IT-92 · 3 — Validate logout first

A matching session determines which Identity sessions and app refresh families can be ended.

[Logout & revocation](logout.md) · [Browser & SSO](binding.md) · [PR #10](https://github.com/kthaisociety/identity-service/pull/10)

## IT-92 · 4 — Limit token renewal

Each rotation replaces the current refresh token. A 90-day family deadline bounds renewal, and reuse ends the chain.

[Token renewal](refresh.md) · [Data model](data.md) · [PR #11](https://github.com/kthaisociety/identity-service/pull/11)

## IT-92 · 5 — Separate outages from expired credentials

Retryable storage failures let apps retain a refresh token while the database recovers.

[Errors & recovery](errors.md) · [Token renewal](refresh.md) · [PR #12](https://github.com/kthaisociety/identity-service/pull/12)

## IT-92 · 6 — Track credentials per sign-in

POST-only exchanges and no-store responses protect the token boundary. Validated code replay revokes one sign-in and its refresh family. Backends have a client-scoped status check.

[Code exchange](exchange.md) · [Code replay](replay.md) · [Access checks](status.md) · [Data model](data.md) · [PR #14](https://github.com/kthaisociety/identity-service/pull/14) · [PR #21](https://github.com/kthaisociety/identity-service/pull/21)

## IT-92 · 7 — Define the user information contract

Regression tests cover ID token rejection. The calling app remains responsible for audience checks.

[User information](userinfo.md) · [Access checks](status.md) · [PR #23](https://github.com/kthaisociety/identity-service/pull/23)

## IT-92 · 8 — Separate browser and backend routes

The public issuer advertises private backend endpoints. Introspection is unavailable on both listeners.

[System map](map.md) · [Endpoints & discovery](routes.md) · [PR #24](https://github.com/kthaisociety/identity-service/pull/24)

## IT-92 · 9 — Limit cross-origin access

Only public discovery and key reads support browser cross-origin access. No credentialed cross-origin reads are enabled.

[Endpoints & discovery](routes.md) · [PR #25](https://github.com/kthaisociety/identity-service/pull/25)

## IT-92 · 10 — Align discovery with actual support

Metadata now reflects the supported grants, response mode, claims and client authentication methods.

[Endpoints & discovery](routes.md) · [Code exchange](exchange.md) · [PR #26](https://github.com/kthaisociety/identity-service/pull/26)

## IT-92 · 11 — Align build and dependency checks

Separate PR outside this snapshot. Pins the Go toolchain across build environments and adds vulnerability scanning to the test workflow.

[PR #22](https://github.com/kthaisociety/identity-service/pull/22)

## IT-92 · 12 — Bound sign-in traffic and retained data

Limit query sizes and attempts before database work. Redis shares counters when available. Periodic batches drain expired records.

[Sign-in limits](limits.md) · [Scheduled cleanup](cleanup.md) · [System map](map.md) · [PR #27](https://github.com/kthaisociety/identity-service/pull/27)

## IT-92 · 13 — Validate configuration at boot

Validate origins, client fields, secret requirements and redirect URLs before starting either listener.

[Service startup](startup.md) · [Endpoints & discovery](routes.md) · [PR #13](https://github.com/kthaisociety/identity-service/pull/13) · [PR #28](https://github.com/kthaisociety/identity-service/pull/28)

## IT-92 · 14 — Improve failure handling

Browser pages explain recovery. Token failures are sanitized and revocation handles unrecognized credentials consistently.

[Errors & recovery](errors.md) · [Logout & revocation](logout.md) · [PR #29](https://github.com/kthaisociety/identity-service/pull/29)

## IT-92 · 15 — Handle concurrent first visits

Parallel first sign-ins for the same Google identity converge on one user and one initial role.

[Accounts & roles](users.md) · [Sign-in](login.md) · [PR #30](https://github.com/kthaisociety/identity-service/pull/30)

## IT-92 · 16 — Clarify rollout and responsibilities

Updated the service guide, session and key decisions and rollout plan. This change documents behavior without changing requests.

[System map](map.md) · [Service startup](startup.md) · [PR #31](https://github.com/kthaisociety/identity-service/pull/31)

## IT-92 · 17 — Link imported accounts once

A verified email may link an unclaimed imported record. Existing links remain protected and roles survive.

[Accounts & roles](users.md) · [Website import](import.md) · [PR #32](https://github.com/kthaisociety/identity-service/pull/32)

## IT-92 · 18 — Import existing website users

An operator can preview and run a transactional import that preserves user IDs. Status migration depends on IT-146.

[Website import](import.md) · [Data model](data.md) · [Accounts & roles](users.md) · [PR #33](https://github.com/kthaisociety/identity-service/pull/33)
