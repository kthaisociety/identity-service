# Endpoints & discovery

A browser can reach the public issuer. Backends need private network access to exchange codes or fetch user information.

```mermaid
flowchart LR
  Browser[Browser] --> P[Public listener]
  App[App backend] --> P
  App --> I[Internal listener]
  P --> Start[Authorization and login]
  P --> End[Browser logout]
  P --> Meta[Discovery and keys]
  I --> Tokens[Token and revocation]
  I --> Info[User information]
  I --> Check[Access status]
  P & I --> Health[Health]
```

## Public browser routes

GET /authorize starts sign-in. GET /login chooses single sign-on or Google. GET /auth/callback handles the Google response. GET /authorize/callback returns a code to the app. GET or POST /end_session handles logout. GET /signed-out returns 204.

## Public metadata

GET or HEAD /.well-known/openid-configuration advertises the public issuer, private backend URLs and supported capabilities. /keys publishes verification keys. Only these metadata routes allow cross-origin reads, without credentials. Both accept OPTIONS for preflight.

## Private OIDC routes

POST /oauth/token and POST /revoke require app authentication and reject query strings. /userinfo uses a bearer access token. Introspection and device authorization are absent from discovery and routing.

## Private status and health

POST /v1/access-tokens/revocation requires the service secret and app credentials. GET /health on either listener needs neither.

## Client contract

Apps use the code flow with S256 PKCE, query responses and client_secret_basic. Supported scopes are openid, email and offline_access. Exact registered redirect URLs apply. Internal HTTP and HTTPS origins are configurable.
