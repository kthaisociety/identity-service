package config

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testClientSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestValidateNamesEveryMissingVariable(t *testing.T) {
	err := (&Config{PublicPort: "8000", InternalPort: "8001"}).Validate()

	assert.EqualError(t, err, "missing required environment variables: DATABASE_URL, GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GOOGLE_REDIRECT_URI, IDENTITY_SERVICE_SECRET, OIDC_CLIENTS_JSON, OIDC_CRYPTO_KEY_BASE64, OIDC_INTERNAL_ORIGIN, OIDC_ISSUER, OIDC_SIGNING_KEY_PEM_BASE64")
}

func validConfig() *Config {
	return &Config{
		OAuthRateLimit: 60,
		DatabaseURL:    "postgres://x", ServiceSecret: "s", PublicPort: "8000", InternalPort: "8001",
		InternalOrigin: "http://127.0.0.1:8011",
		Issuer:         "http://127.0.0.1:8010", GoogleClientID: "google", GoogleClientSecret: "secret",
		GoogleRedirectURI:   "http://127.0.0.1:8010/auth/callback",
		SigningKeyPEMBase64: base64.StdEncoding.EncodeToString([]byte("key")),
		CryptoKeyBase64:     base64.StdEncoding.EncodeToString(make([]byte, 32)),
		ClientsJSON:         `[{"id":"app","secret":"` + testClientSecret + `","redirect_uris":["http://127.0.0.1:8012/callback"]}]`,
	}
}

func TestOAuthRateLimit(t *testing.T) {
	c := validConfig()
	for _, value := range []string{"", "0", "-1", "invalid", "1001"} {
		t.Setenv("OAUTH_RATE_LIMIT_REQUESTS", value)
		c.OAuthRateLimit = Load().OAuthRateLimit
		assert.ErrorContains(t, c.Validate(), "OAUTH_RATE_LIMIT_REQUESTS")
	}
	t.Setenv("OAUTH_RATE_LIMIT_REQUESTS", "5")
	c.OAuthRateLimit = Load().OAuthRateLimit
	assert.Equal(t, 5, c.OAuthRateLimit)
	assert.NoError(t, c.Validate())
}

func TestInternalOrigin(t *testing.T) {
	c := validConfig()
	for _, origin := range []string{
		"", c.Issuer, "http://127.0.0.1:8011/", "ftp://identity.internal",
		"https://user:secret@identity.internal", "https://identity.internal/",
		"https://identity.internal/path", "https://identity.internal?", "https://identity.internal#",
		"https://identity.internal:", "https://identity.internal:65536",
	} {
		c.InternalOrigin = origin
		assert.ErrorContains(t, c.Validate(), "OIDC_INTERNAL_ORIGIN")
	}

	c.Issuer = "http://localhost"
	c.GoogleRedirectURI = c.Issuer + "/auth/callback"
	c.InternalOrigin = "http://localhost:80"
	assert.ErrorContains(t, c.Validate(), "OIDC_INTERNAL_ORIGIN")
	c.Issuer = "http://127.0.0.1:80"
	c.GoogleRedirectURI = c.Issuer + "/auth/callback"
	c.InternalOrigin = "http://127.0.0.1"
	assert.ErrorContains(t, c.Validate(), "OIDC_INTERNAL_ORIGIN")

	c.Issuer = "http://identity.example"
	c.GoogleRedirectURI = c.Issuer + "/auth/callback"
	assert.ErrorContains(t, c.Validate(), "OIDC_ISSUER")

	c.Issuer = "https://identity.example/"
	c.GoogleRedirectURI = "https://identity.example/auth/callback"
	c.InternalOrigin = "https://identity.internal"
	c.ClientsJSON = `[{"id":"app","secret":"` + testClientSecret + `","redirect_uris":["https://app.example/callback"]}]`
	assert.ErrorContains(t, c.Validate(), "OIDC_ISSUER")

	c.Issuer = "https://identity.example"
	c.GoogleRedirectURI = c.Issuer + "/auth/callback"
	c.InternalOrigin = "https://IDENTITY.example:443"
	assert.ErrorContains(t, c.Validate(), "OIDC_INTERNAL_ORIGIN")
	c.Issuer = "https://identity.example:443"
	c.GoogleRedirectURI = c.Issuer + "/auth/callback"
	c.InternalOrigin = "https://identity.example"
	assert.ErrorContains(t, c.Validate(), "OIDC_INTERNAL_ORIGIN")
	c.Issuer = "https://identity.example"
	c.GoogleRedirectURI = c.Issuer + "/auth/callback"
	c.InternalOrigin = "http://identity:8001"
	assert.NoError(t, c.Validate())
	t.Setenv("OIDC_INTERNAL_ORIGIN", "https://identity.internal")
	c.InternalOrigin = Load().InternalOrigin
	assert.NoError(t, c.Validate())
}

func TestValidateRejectsTheSamePortTwice(t *testing.T) {
	c := validConfig()
	c.InternalPort = c.PublicPort

	assert.Error(t, c.Validate())
}

func TestOptionalRedisURL(t *testing.T) {
	c := validConfig()
	for _, raw := range []string{"", "redis://localhost:6379", "rediss://cache.example:6379/1"} {
		c.RedisURL = raw
		assert.NoError(t, c.Validate())
	}
	c.RedisURL = "https://operator:private-password@cache.example"
	assert.EqualError(t, c.Validate(), "invalid REDIS_URL")
}

func TestValidateRequiresExactGoogleCallbackOrigin(t *testing.T) {
	c := validConfig()
	c.GoogleRedirectURI = "http://evil.example/auth/callback"
	assert.ErrorContains(t, c.Validate(), "GOOGLE_REDIRECT_URI")
}

func TestValidateRejectsWildcardClientRedirect(t *testing.T) {
	c := validConfig()
	c.ClientsJSON = `[{"id":"app","secret":"` + testClientSecret + `","redirect_uris":["https://*.example.com/callback"]}]`
	assert.ErrorContains(t, c.Validate(), "redirect URI")
}

func TestValidateRejectsWeakClientSecrets(t *testing.T) {
	marshalClient := func(secret string) string {
		t.Helper()
		raw, err := json.Marshal([]Client{{
			ID:           "app",
			Secret:       secret,
			RedirectURIs: []string{"http://127.0.0.1:8012/callback"},
		}})
		require.NoError(t, err)
		return string(raw)
	}

	for _, secret := range []string{
		"",
		"short-secret",
		strings.Repeat("a", minClientSecretLength-1),
		strings.Repeat("😀", 8), // 32 UTF-8 bytes, but only 8 characters
		strings.Repeat(" ", minClientSecretLength),
		strings.Repeat("a", minClientSecretLength-1) + " ",
		"0123456789abcdef\t0123456789abcdef",
		"0123456789abcdef\n0123456789abcdef",
	} {
		c := validConfig()
		c.ClientsJSON = marshalClient(secret)
		err := c.Validate()
		assert.Error(t, err)
		if strings.TrimSpace(secret) != "" {
			assert.NotContains(t, err.Error(), secret)
		}
	}

	c := validConfig()
	c.ClientsJSON = marshalClient(strings.Repeat("a", minClientSecretLength))
	assert.NoError(t, c.Validate())
}

func TestValidateRejectsUnknownClientFields(t *testing.T) {
	for _, raw := range []string{
		`[{"id":"app","secret":"` + testClientSecret + `","redirect_uris":["http://127.0.0.1:8012/callback"],"extra":true}]`,
		`[{"id":"app","secret":"` + testClientSecret + `","redirect_uri":["http://127.0.0.1:8012/callback"]}]`,
		`[{"id":"app","secret":"` + testClientSecret + `","redirect_uris":["http://127.0.0.1:8012/callback"],"post_logout_redirect_uri":["http://127.0.0.1:8012/"]}]`,
		`[{"id":"app","secret":"` + testClientSecret + `","redirect_uris":["http://127.0.0.1:8012/callback"]}]{}`,
		`[]`,
	} {
		c := validConfig()
		c.ClientsJSON = raw
		err := c.Validate()
		assert.ErrorContains(t, err, "OIDC_CLIENTS_JSON")
		assert.NotContains(t, err.Error(), testClientSecret)
	}
}

func TestValidateRejectsHTTPClientRedirectsUnderHTTPSIssuer(t *testing.T) {
	httpsConfig := func(clientsJSON string) *Config {
		c := validConfig()
		c.Issuer = "https://identity.example"
		c.GoogleRedirectURI = c.Issuer + "/auth/callback"
		c.InternalOrigin = "http://identity:8001"
		c.ClientsJSON = clientsJSON
		return c
	}

	for _, clientsJSON := range []string{
		`[{"id":"app","secret":"` + testClientSecret + `","redirect_uris":["http://localhost:8012/callback"]}]`,
		`[{"id":"app","secret":"` + testClientSecret + `","redirect_uris":["http://127.0.0.1:8012/callback"]}]`,
		`[{"id":"app","secret":"` + testClientSecret + `","redirect_uris":["https://app.example/callback"],"post_logout_redirect_uris":["http://localhost:8012/"]}]`,
		`[{"id":"app","secret":"` + testClientSecret + `","redirect_uris":["https://app.example/callback"],"post_logout_redirect_uris":["http://127.0.0.1:8012/"]}]`,
		`[{"id":"app","secret":"` + testClientSecret + `","redirect_uris":["HTTPS://app.example/callback"]}]`,
		`[{"id":"app","secret":"` + testClientSecret + `","redirect_uris":["https://user:pass@app.example/callback"]}]`,
		`[{"id":"app","secret":"` + testClientSecret + `","redirect_uris":["https://:443/callback"]}]`,
	} {
		assert.ErrorContains(t, httpsConfig(clientsJSON).Validate(), "redirect URI")
	}

	assert.NoError(t, httpsConfig(`[{"id":"app","secret":"`+testClientSecret+`","redirect_uris":["https://app.example/callback"],"post_logout_redirect_uris":["https://app.example/"]}]`).Validate())

	local := validConfig()
	local.ClientsJSON = `[{"id":"app","secret":"` + testClientSecret + `","redirect_uris":["http://localhost:8012/callback","http://127.0.0.1:8012/callback"],"post_logout_redirect_uris":["http://localhost:8012/"]}]`
	assert.NoError(t, local.Validate())
}

func TestValidateRejectsIssuerWithUserInfo(t *testing.T) {
	c := validConfig()
	c.Issuer = "https://operator:private-password@identity.example"
	c.GoogleRedirectURI = "https://identity.example/auth/callback"
	c.ClientsJSON = `[{"id":"app","secret":"` + testClientSecret + `","redirect_uris":["https://app.example/callback"]}]`

	assert.ErrorContains(t, c.Validate(), "OIDC_ISSUER",
		"an issuer must be an origin; credentials in it would be published in discovery")
}

func TestValidateRejectsUppercaseIssuerScheme(t *testing.T) {
	c := validConfig()
	c.Issuer = "HTTPS://identity.example"
	c.GoogleRedirectURI = "https://identity.example/auth/callback"

	assert.ErrorContains(t, c.Validate(), "OIDC_ISSUER")
}

func TestValidateRejectsGoogleCallbackWithUserInfo(t *testing.T) {
	c := validConfig()
	c.GoogleRedirectURI = "http://operator:private-password@127.0.0.1:8010/auth/callback"

	assert.ErrorContains(t, c.Validate(), "GOOGLE_REDIRECT_URI",
		"the callback must be the issuer plus /auth/callback")
}
