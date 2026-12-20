// Package config reads every setting from the environment, once, at boot.
package config

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/redis/go-redis/v9"
)

const minClientSecretLength = 32

// Client is one app allowed to use identity's OIDC endpoints.
type Client struct {
	ID                     string   `json:"id"`
	Secret                 string   `json:"secret"`
	RedirectURIs           []string `json:"redirect_uris"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris"`
}

// The config file is used for providing functionality to extract and validate the environment variables.
type Config struct {
	// Host is the bind address for both listeners. Empty binds all interfaces, which the container
	// needs. Set it to 127.0.0.1 for local dev: a dev machine with a public IP exposes anything bound
	// to 0.0.0.0.
	Host string
	// PublicPort serves the sign-in endpoints apps and browsers use. It is the only port given a
	// public domain (docs/adr/0003).
	PublicPort string
	// InternalPort serves the internal API for other KTHAIS services. It never gets a public domain.
	InternalPort string

	// DatabaseURL is a Postgres connection string, e.g.
	// postgres://identity:identity@127.0.0.1:5437/identity?sslmode=disable.
	DatabaseURL string
	// RedisURL optionally shares access-token status and sign-in limits across replicas.
	RedisURL         string
	TrustedProxyHost string
	OAuthRateLimit   int

	// ServiceSecret is the shared secret callers of the internal API send as X-Service-Secret.
	ServiceSecret       string
	Issuer              string
	InternalOrigin      string
	GoogleClientID      string
	GoogleClientSecret  string
	GoogleRedirectURI   string
	SigningKeyPEMBase64 string
	CryptoKeyBase64     string
	ClientsJSON         string
	Clients             []Client
}

// Load reads the process environment at startup; main first tries to load a
// local .env without replacing existing variables. Defaults apply only when
// a variable is absent, so local ports can override the image's 8000/8001.
func Load() *Config {
	// Invalid numbers become zero or overflow the allowed range. Validate rejects both.
	limit, _ := strconv.Atoi(getEnv("OAUTH_RATE_LIMIT_REQUESTS", "60"))
	return &Config{
		Host:                getEnv("HOST", ""),
		PublicPort:          getEnv("PUBLIC_PORT", "8000"),
		InternalPort:        getEnv("INTERNAL_PORT", "8001"),
		DatabaseURL:         getEnv("DATABASE_URL", ""),
		RedisURL:            getEnv("REDIS_URL", ""),
		TrustedProxyHost:    getEnv("TRUSTED_PROXY_HOST", ""),
		OAuthRateLimit:      limit,
		ServiceSecret:       getEnv("IDENTITY_SERVICE_SECRET", ""),
		Issuer:              getEnv("OIDC_ISSUER", ""),
		InternalOrigin:      getEnv("OIDC_INTERNAL_ORIGIN", ""),
		GoogleClientID:      getEnv("GOOGLE_CLIENT_ID", ""),
		GoogleClientSecret:  getEnv("GOOGLE_CLIENT_SECRET", ""),
		GoogleRedirectURI:   getEnv("GOOGLE_REDIRECT_URI", ""),
		SigningKeyPEMBase64: getEnv("OIDC_SIGNING_KEY_PEM_BASE64", ""),
		CryptoKeyBase64:     getEnv("OIDC_CRYPTO_KEY_BASE64", ""),
		ClientsJSON:         getEnv("OIDC_CLIENTS_JSON", ""),
	}
}

// RedisOptions validates the optional URL without exposing credentials in errors.
func (c *Config) RedisOptions() (*redis.Options, error) {
	if c.RedisURL == "" {
		return nil, nil
	}
	options, err := redis.ParseURL(c.RedisURL)
	if err != nil {
		return nil, fmt.Errorf("invalid REDIS_URL")
	}
	return options, nil
}

// Discovery publishes both origins verbatim. Reject credentials, paths,
// query strings and fragments, including empty delimiters.
func oidcOrigin(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || raw != u.Scheme+"://"+u.Host {
		return nil, false
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || port != strconv.FormatUint(n, 10) {
			return nil, false
		}
	}
	return u, u.Scheme == "https" || u.Scheme == "http"
}

func isLocalhost(u *url.URL) bool {
	return u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"
}

// Validate checks configuration before startup and names all missing settings at once.
func (c *Config) Validate() error {
	var missing []string
	for name, value := range map[string]string{
		"DATABASE_URL":                c.DatabaseURL,
		"IDENTITY_SERVICE_SECRET":     c.ServiceSecret,
		"OIDC_ISSUER":                 c.Issuer,
		"OIDC_INTERNAL_ORIGIN":        c.InternalOrigin,
		"GOOGLE_CLIENT_ID":            c.GoogleClientID,
		"GOOGLE_CLIENT_SECRET":        c.GoogleClientSecret,
		"GOOGLE_REDIRECT_URI":         c.GoogleRedirectURI,
		"OIDC_SIGNING_KEY_PEM_BASE64": c.SigningKeyPEMBase64,
		"OIDC_CRYPTO_KEY_BASE64":      c.CryptoKeyBase64,
		"OIDC_CLIENTS_JSON":           c.ClientsJSON,
	} {
		if strings.TrimSpace(value) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return fmt.Errorf("missing required environment variables: %s", strings.Join(missing, ", "))
	}
	if c.PublicPort == c.InternalPort {
		return fmt.Errorf("PUBLIC_PORT and INTERNAL_PORT must differ (both %s)", c.PublicPort)
	}
	if _, err := c.RedisOptions(); err != nil {
		return err
	}
	if c.OAuthRateLimit < 1 || c.OAuthRateLimit > 1000 {
		return fmt.Errorf("OAUTH_RATE_LIMIT_REQUESTS must be between 1 and 1000")
	}
	issuer, ok := oidcOrigin(c.Issuer)
	if !ok || (issuer.Scheme == "http" && !isLocalhost(issuer)) {
		return fmt.Errorf("OIDC_ISSUER must be an HTTPS origin (HTTP is allowed only on localhost)")
	}
	if _, ok := oidcOrigin(c.InternalOrigin); !ok {
		return fmt.Errorf("OIDC_INTERNAL_ORIGIN must be an HTTP or HTTPS origin")
	}
	defaultPort := ":443"
	if issuer.Scheme == "http" {
		defaultPort = ":80"
	}
	if strings.EqualFold(strings.TrimSuffix(c.Issuer, defaultPort), strings.TrimSuffix(c.InternalOrigin, defaultPort)) {
		return fmt.Errorf("OIDC_INTERNAL_ORIGIN must differ from OIDC_ISSUER")
	}
	redirect, err := url.Parse(c.GoogleRedirectURI)
	if err != nil || redirect.User != nil || redirect.Scheme != issuer.Scheme || redirect.Host != issuer.Host ||
		redirect.Path != "/auth/callback" || redirect.RawQuery != "" || redirect.Fragment != "" {
		return fmt.Errorf("GOOGLE_REDIRECT_URI must be OIDC_ISSUER plus /auth/callback")
	}
	if _, err := base64.StdEncoding.DecodeString(c.SigningKeyPEMBase64); err != nil {
		return fmt.Errorf("OIDC_SIGNING_KEY_PEM_BASE64 is not base64: %w", err)
	}
	cryptoKey, err := base64.StdEncoding.DecodeString(c.CryptoKeyBase64)
	if err != nil || len(cryptoKey) != 32 {
		return fmt.Errorf("OIDC_CRYPTO_KEY_BASE64 must encode 32 bytes")
	}
	var clients []Client
	dec := json.NewDecoder(strings.NewReader(c.ClientsJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&clients); err != nil || len(clients) == 0 || dec.Decode(new(any)) != io.EOF {
		return fmt.Errorf("OIDC_CLIENTS_JSON must contain a valid JSON array of clients")
	}
	seen := map[string]bool{}
	for _, client := range clients {
		if client.ID == "" || client.Secret == "" || len(client.RedirectURIs) == 0 || seen[client.ID] {
			return fmt.Errorf("each OIDC client needs a unique id, secret and redirect URI")
		}
		if utf8.RuneCountInString(client.Secret) < minClientSecretLength || strings.IndexFunc(client.Secret, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return fmt.Errorf("OIDC client %q secret must be at least %d characters without whitespace or control characters", client.ID, minClientSecretLength)
		}
		seen[client.ID] = true
		for _, raw := range append(slices.Clone(client.RedirectURIs), client.PostLogoutRedirectURIs...) {
			u, err := url.Parse(raw)
			if err != nil || u.Hostname() == "" || u.User != nil || !strings.HasPrefix(raw, u.Scheme+"://") ||
				strings.ContainsAny(u.Host, "*?") || u.Fragment != "" ||
				(u.Scheme != "https" && !(issuer.Scheme == "http" && u.Scheme == "http" && isLocalhost(u))) {
				return fmt.Errorf("OIDC client %q has an invalid redirect URI", client.ID)
			}
		}
	}
	c.Clients = clients
	return nil
}

func getEnv(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}
