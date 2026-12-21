// Package oidcprovider supplies KTHAIS data and persistent state to the OIDC library.
package oidcprovider

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/kthaisociety/identity-service/internal/config"
	"github.com/redis/go-redis/v9"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrAccountLinkRequired = errors.New("existing email needs an explicit Google account link")

const (
	randomStringBytes = 32
	// AuthRequestLifetime also sets the authorization browser cookie's lifetime.
	AuthRequestLifetime     = 10 * time.Minute
	codeLifetime            = time.Minute
	accessTokenLifetime     = time.Hour
	refreshTokenLifetime    = 30 * 24 * time.Hour
	refreshAbsoluteLifetime = 90 * 24 * time.Hour
	SessionLifetime         = 12 * time.Hour
)

// signingKey implements op.SigningKey; publicKey implements op.Key.
type signingKey struct {
	id      string
	private *rsa.PrivateKey
}

func (k signingKey) ID() string                                  { return k.id }
func (k signingKey) SignatureAlgorithm() jose.SignatureAlgorithm { return jose.RS256 }
func (k signingKey) Algorithm() jose.SignatureAlgorithm          { return jose.RS256 }
func (k signingKey) Use() string                                 { return "sig" }
func (k signingKey) Key() any                                    { return k.private }

type publicKey struct{ signingKey }

func (k publicKey) Key() any { return &k.private.PublicKey }

// Store implements ZITADEL's op.Storage contract across this file, authorization.go,
// and tokens.go. Its other methods support our Google sign-in and browser sessions.
// One Postgres database keeps OIDC state across restarts.
type Store struct {
	db      *gorm.DB
	cache   *redis.Client
	signIns signInLimits
	clients map[string]client
	key     signingKey
}

// NewStore builds our op.Storage implementation from Postgres, registered app
// clients, and a signing key. It also returns the library's encryption key.
func NewStore(db *gorm.DB, cfg *config.Config) (*Store, [32]byte, error) {
	var cryptoKey [32]byte
	decoded, err := base64.StdEncoding.DecodeString(cfg.CryptoKeyBase64)
	if err != nil || len(decoded) != len(cryptoKey) {
		return nil, cryptoKey, errors.New("invalid OIDC encryption key")
	}
	copy(cryptoKey[:], decoded)
	key, err := parseSigningKey(cfg.SigningKeyPEMBase64)
	if err != nil {
		return nil, cryptoKey, err
	}
	clients := make(map[string]client, len(cfg.Clients))
	for _, c := range cfg.Clients {
		clients[c.ID] = client{Client: c, dev: strings.HasPrefix(cfg.Issuer, "http://")}
	}
	store := &Store{db: db, clients: clients, key: key}
	store.signIns.limit = cfg.OAuthRateLimit
	options, err := cfg.RedisOptions()
	if err != nil {
		return nil, cryptoKey, err
	}
	if options != nil {
		options.MaxRetries = -1
		options.DialTimeout = 200 * time.Millisecond
		options.ContextTimeoutEnabled = true
		store.cache = redis.NewClient(options)
	}
	return store, cryptoKey, nil
}

// Close releases the optional cache. The caller owns the database.
func (s *Store) Close() {
	if s.cache != nil {
		_ = s.cache.Close()
	}
}

// parseSigningKey is our configuration helper; the library receives the parsed key.
func parseSigningKey(encoded string) (signingKey, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return signingKey{}, errors.New("invalid signing key encoding")
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return signingKey{}, errors.New("invalid signing key PEM")
	}
	var key *rsa.PrivateKey
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		key, _ = parsed.(*rsa.PrivateKey)
	} else {
		key, _ = x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	if key == nil || key.N.BitLen() < 2048 {
		return signingKey{}, errors.New("signing key must be an RSA private key of at least 2048 bits")
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return signingKey{}, err
	}
	thumbprint := sha256.Sum256(der)
	return signingKey{id: hex.EncodeToString(thumbprint[:8]), private: key}, nil
}

// randomString and hash are local helpers for opaque values stored by their hashes.
func randomString() (string, error) {
	b := make([]byte, randomStringBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// GetClientByClientID lets ZITADEL load the app named in /authorize or
// /oauth/token, including its allowed redirects and OIDC capabilities.
func (s *Store) GetClientByClientID(_ context.Context, id string) (op.Client, error) {
	c, ok := s.clients[id]
	if !ok {
		return nil, oidc.ErrInvalidClient()
	}
	return c, nil
}

// AuthorizeClientIDSecret checks the app's secret during token exchange.
func (s *Store) AuthorizeClientIDSecret(_ context.Context, id, secret string) error {
	c, ok := s.clients[id]
	if !ok || subtle.ConstantTimeCompare([]byte(c.Secret), []byte(secret)) != 1 {
		return errors.New("invalid client credentials")
	}
	return nil
}

// SigningKey gives ZITADEL the private key used to sign identity's JWTs.
func (s *Store) SigningKey(context.Context) (op.SigningKey, error) { return s.key, nil }
func (s *Store) SignatureAlgorithms(context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{jose.RS256}, nil
}

// KeySet supplies only the public key advertised at /keys for app verification.
func (s *Store) KeySet(context.Context) ([]op.Key, error) { return []op.Key{publicKey{s.key}}, nil }
func (s *Store) GetKeyByIDAndClientID(context.Context, string, string) (*jose.JSONWebKey, error) {
	return nil, errors.New("JWT client authentication is disabled")
}
func (s *Store) ValidateJWTProfileScopes(context.Context, string, []string) ([]string, error) {
	return nil, errors.New("JWT profile grant is disabled")
}

// Health lets the provider check that Postgres is reachable.
func (s *Store) Health(ctx context.Context) error {
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	return sqlDB.PingContext(ctx)
}

// loadUserClaims reads KTHAIS identity and roles. Google does not supply
// KTHAIS roles.
func (s *Store) loadUserClaims(ctx context.Context, userID string) (refreshClaims, error) {
	var u user
	if err := s.db.WithContext(ctx).First(&u, "id = ?", userID).Error; err != nil {
		return refreshClaims{}, err
	}
	var roles []userRole
	if err := s.db.WithContext(ctx).Find(&roles, "user_id = ?", userID).Error; err != nil {
		return refreshClaims{}, err
	}
	roleNames := make([]string, len(roles))
	for i, role := range roles {
		roleNames[i] = role.Role
	}
	return refreshClaims{subject: u.ID, email: u.Email, roles: roleNames}, nil
}

// userInfo supplies claims to ZITADEL's token and userinfo hooks. A refresh
// reuses claims loaded before rotation, avoiding a database failure after the
// old token has already been consumed.
func (s *Store) userInfo(ctx context.Context, info *oidc.UserInfo, userID string) error {
	claims, ok := cachedRefreshClaims(ctx, userID)
	if !ok {
		var err error
		claims, err = s.loadUserClaims(ctx, userID)
		if err != nil {
			markTokenStorageFailure(ctx)
			return err
		}
	}
	info.Subject = claims.subject
	info.Email = claims.email
	info.EmailVerified = true
	info.AppendClaims("roles", append([]string(nil), claims.roles...))
	return nil
}

// SetUserinfoFromScopes supplies identity claims when ZITADEL creates an ID token.
func (s *Store) SetUserinfoFromScopes(ctx context.Context, info *oidc.UserInfo, userID, _ string, _ []string) error {
	return s.userInfo(ctx, info, userID)
}

// SetUserinfoFromToken supplies the claims returned by /userinfo.
// ZITADEL's access-token verifier checks signature, issuer and expiry, but does
// not distinguish ID tokens from access tokens. activeToken enforces both
// revocation and token type by requiring an active row in oidc_access_tokens.
func (s *Store) SetUserinfoFromToken(ctx context.Context, info *oidc.UserInfo, jti, subject, _ string) error {
	if !s.activeToken(ctx, jti, subject) || s.userInfo(ctx, info, subject) != nil {
		return oidc.ErrInvalidGrant()
	}
	return nil
}

// SetIntrospectionFromToken is required by op.Storage. Introspection is disabled.
func (s *Store) SetIntrospectionFromToken(context.Context, *oidc.IntrospectionResponse, string, string, string) error {
	return oidc.ErrInvalidGrant()
}

// GetPrivateClaimsFromScopes puts the current email and roles into JWT claims
// when ZITADEL issues an access token, including after a refresh.
func (s *Store) GetPrivateClaimsFromScopes(ctx context.Context, userID, _ string, _ []string) (map[string]any, error) {
	info := new(oidc.UserInfo)
	if err := s.userInfo(ctx, info, userID); err != nil {
		return nil, err
	}
	return map[string]any{"email": info.Email, "roles": info.Claims["roles"]}, nil
}

// FindOrCreateGoogleUser is called by our Google callback, not by op.Storage.
// Google's stable subject identifies returning users. A verified email can
// link an imported user once. Only newly created users get the default role.
func (s *Store) FindOrCreateGoogleUser(ctx context.Context, subject, email string) (string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if subject == "" || email == "" {
		return "", errors.New("missing verified Google identity")
	}
	var id string
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var u user
		err := tx.Where("google_sub = ?", subject).First(&u).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			candidate := user{ID: uuid.NewString(), Email: email, GoogleSub: subject}
			result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&candidate)
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected == 1 {
				id = candidate.ID
				return tx.Create(&userRole{UserID: id, Role: "user"}).Error
			}
			// Check and set the link in one write so a competing sign-in
			// cannot overwrite it. Then look up whichever user owns this subject.
			if err := tx.Model(&user{}).Where("email = ? AND google_sub IS NULL", email).
				Update("google_sub", subject).Error; err != nil {
				return err
			}
			err = tx.Where("google_sub = ?", subject).First(&u).Error
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrAccountLinkRequired
			}
		}
		if err != nil {
			return err
		}
		if u.Email != email {
			if err := tx.Model(&u).Update("email", email).Error; err != nil {
				return err
			}
		}
		id = u.ID
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("saving Google user: %w", err)
	}
	return id, nil
}

var _ op.Storage = (*Store)(nil)
