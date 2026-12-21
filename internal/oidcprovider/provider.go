package oidcprovider

import (
	"context"
	"strings"

	"github.com/kthaisociety/identity-service/internal/config"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// New wires ZITADEL's OIDC endpoints to our Store. Its HTTP handler is passed
// to Gin, while our /login and /auth/callback handlers perform Google sign-in.
func New(store *Store, key [32]byte, cfg *config.Config) (*op.Provider, error) {
	// ZITADEL normally builds discovery URLs from the public issuer. Gin serves
	// these routes only on the internal listener, so advertise their internal
	// URLs while keeping the route paths and public issuer unchanged (ADR 0011).
	options := []op.Option{
		// Avoid ZITADEL's legacy CFB fallback interpreting opaque refresh
		// tokens as encrypted access tokens during revocation.
		op.WithCrypto(op.NewAES256GCMCrypto(key, "identity-v1")),
		// Disable provider-wide credentialed CORS. Gin opts in only public metadata.
		op.WithCORSOptions(nil),
		op.WithCustomTokenEndpoint(op.NewEndpointWithURL("/oauth/token", cfg.InternalOrigin+"/oauth/token")),
		op.WithCustomRevocationEndpoint(op.NewEndpointWithURL("/revoke", cfg.InternalOrigin+"/revoke")),
		op.WithCustomUserinfoEndpoint(op.NewEndpointWithURL("/userinfo", cfg.InternalOrigin+"/userinfo")),
	}
	if strings.HasPrefix(cfg.Issuer, "http://") {
		options = append(options, op.WithAllowInsecure())
	}
	return op.NewProvider(&op.Config{
		DefaultLogoutRedirectURI: cfg.Issuer + "/signed-out",
		CodeMethodS256:           true,
		GrantTypeRefreshToken:    true,
		SupportedScopes:          []string{oidc.ScopeOpenID, oidc.ScopeEmail, oidc.ScopeOfflineAccess},
		SupportedClaims: []string{
			"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "amr", "azp", "at_hash", "c_hash",
			"client_id", "email", "email_verified", "roles",
		},
	}, store, op.StaticIssuer(cfg.Issuer), options...)
}

// Discovery narrows ZITADEL's defaults to the flows shared by all registered
// apps and the endpoints mounted by the two routers.
func Discovery(ctx context.Context, provider op.Configuration, storage op.DiscoverStorage) *oidc.DiscoveryConfiguration {
	metadata := op.CreateDiscoveryConfig(ctx, provider, storage)
	app := client{}
	metadata.GrantTypesSupported = app.GrantTypes()
	metadata.ResponseTypesSupported = []string{string(oidc.ResponseTypeCode)}
	metadata.ResponseModesSupported = []string{string(oidc.ResponseModeQuery)}
	metadata.TokenEndpointAuthMethodsSupported = []oidc.AuthMethod{app.AuthMethod()}
	metadata.RevocationEndpointAuthMethodsSupported = []oidc.AuthMethod{app.AuthMethod()}
	metadata.RevocationEndpointAuthSigningAlgValuesSupported = nil
	metadata.DeviceAuthorizationEndpoint = ""
	metadata.IntrospectionEndpoint = ""
	metadata.IntrospectionEndpointAuthMethodsSupported = nil
	metadata.IntrospectionEndpointAuthSigningAlgValuesSupported = nil
	return metadata
}
