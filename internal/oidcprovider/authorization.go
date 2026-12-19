package oidcprovider

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	ErrLogoutSessionMissing  = errors.New("logout session is no longer active")
	ErrLogoutSessionMismatch = errors.New("logout session does not match")
)

type browserBindingKey struct{}
type authRequestIDKey struct{}
type authRequestHooksKey struct{}

// AuthRequestHooks lets the HTTP layer handle request cookie changes and
// record fixed rejection categories while the provider controls the flow.
type AuthRequestHooks struct {
	Created   func()
	CodeSaved func()
	Rejected  func(category string)
}

func WithAuthRequestHooks(ctx context.Context, hooks AuthRequestHooks) context.Context {
	return context.WithValue(ctx, authRequestHooksKey{}, hooks)
}

func authRequestHooks(ctx context.Context) AuthRequestHooks {
	hooks, _ := ctx.Value(authRequestHooksKey{}).(AuthRequestHooks)
	return hooks
}

// NewBrowserBinding makes the opaque value kept in the browser during sign-in.
func NewBrowserBinding() (string, error) { return randomString() }

// ValidBrowserBinding accepts only the canonical form emitted by NewBrowserBinding.
// Its shape does not prove who set the cookie; the stored hash provides the match.
func ValidBrowserBinding(value string) bool {
	if len(value) != base64.RawURLEncoding.EncodedLen(randomStringBytes) {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == randomStringBytes && base64.RawURLEncoding.EncodeToString(decoded) == value
}

// WithBrowserBinding passes only the cookie hash to the provider's storage hook.
func WithBrowserBinding(ctx context.Context, value string) context.Context {
	if !ValidBrowserBinding(value) {
		// Do not retain an earlier binding if a caller supplies a bad cookie.
		return context.WithValue(ctx, browserBindingKey{}, "")
	}
	return context.WithValue(ctx, browserBindingKey{}, hash(value))
}

// WithAuthRequestID lets /authorize name its cookie before ZITADEL stores the request.
func WithAuthRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, authRequestIDKey{}, id)
}

func browserHashFromContext(ctx context.Context) (string, error) {
	value, ok := ctx.Value(browserBindingKey{}).(string)
	if !ok || value == "" {
		return "", errors.New("authorization browser binding missing")
	}
	return value, nil
}

// CreateAuthRequest implements op.AuthStorage for /authorize. ZITADEL has
// validated the app request; we enforce the login UI's supported options on
// the parsed values before inserting its pending state for /login.
func (s *Store) CreateAuthRequest(ctx context.Context, incoming *oidc.AuthRequest, userID string) (op.AuthRequest, error) {
	hooks := authRequestHooks(ctx)
	if category, err := validateAuthorizationRequest(incoming); err != nil {
		if hooks.Rejected != nil {
			hooks.Rejected(category)
		}
		return nil, err
	}
	browserHash, err := browserHashFromContext(ctx)
	if err != nil {
		return nil, err
	}
	id, _ := ctx.Value(authRequestIDKey{}).(string)
	if id == "" {
		id = uuid.NewString()
	}
	a := &authRequest{
		ID: id, ClientID: incoming.ClientID, RedirectURI: incoming.RedirectURI,
		State: incoming.State, Nonce: incoming.Nonce, Scopes: strings.Join(incoming.Scopes, " "),
		ResponseType: string(incoming.ResponseType), ResponseMode: string(incoming.ResponseMode),
		CodeChallenge: incoming.CodeChallenge, CodeChallengeMethod: string(incoming.CodeChallengeMethod),
		UserID: userID, BrowserHash: browserHash, CreatedAt: time.Now().UTC(),
	}
	if err := s.db.WithContext(ctx).Create(a).Error; err != nil {
		return nil, err
	}
	if notify := hooks.Created; notify != nil {
		notify()
	}
	return a, nil
}

func validateAuthorizationRequest(request *oidc.AuthRequest) (string, error) {
	if len(request.Prompt) > 0 || request.MaxAge != nil {
		return "authorization_unsupported", oidc.ErrInvalidRequest().WithDescription("prompt and max_age are not supported")
	}
	if request.CodeChallenge == "" || request.CodeChallengeMethod != oidc.CodeChallengeMethodS256 {
		return "authorization_pkce_required", oidc.ErrInvalidRequest().WithDescription("PKCE S256 required")
	}
	if request.ResponseMode != "" && request.ResponseMode != oidc.ResponseModeQuery {
		return "authorization_unsupported", oidc.ErrInvalidRequest().WithDescription("response_mode is not supported")
	}
	return "", nil
}

// AuthRequestForBrowser loads a request only for the browser that started it.
func (s *Store) AuthRequestForBrowser(ctx context.Context, id, value string) (op.AuthRequest, error) {
	if !ValidBrowserBinding(value) {
		return nil, gorm.ErrRecordNotFound
	}
	var a authRequest
	err := s.db.WithContext(ctx).First(&a, "id = ? AND browser_hash = ? AND created_at > ?", id, hash(value), time.Now().UTC().Add(-AuthRequestLifetime)).Error
	return &a, err
}

// AuthRequestByID loads a browser-bound request for ZITADEL's
// /authorize/callback while it is still fresh.
func (s *Store) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	browserHash, err := browserHashFromContext(ctx)
	if err != nil {
		return nil, err
	}
	var a authRequest
	err = s.db.WithContext(ctx).First(&a, "id = ? AND browser_hash = ? AND created_at > ?", id, browserHash, time.Now().UTC().Add(-AuthRequestLifetime)).Error
	return &a, err
}

// AuthRequestByCode claims an unused code before validation. Subsequent
// lookups carry the same client, redirect and PKCE checks to ZITADEL. Only
// the token hooks may act on a replay, after those checks have passed.
func (s *Store) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	db := s.db.WithContext(ctx)
	digest := hash(code)
	var a authRequest
	result := db.Raw(`UPDATE oidc_auth_requests SET code_used = true
		WHERE code_hash = ? AND NOT code_used AND code_expires_at > clock_timestamp()
		RETURNING *`, digest).Scan(&a)
	if result.Error != nil {
		return nil, tokenStorageError(ctx)
	}
	if result.RowsAffected == 1 {
		return &a, nil
	}

	// Expiry limits first redemption. A consumed code remains evidence of
	// replay while its sign-in is retained.
	//
	// Finalization removes the pending row in the same commit that publishes
	// the sign-in. Read in this order so a concurrent commit cannot hide both.
	err := db.First(&a, "code_hash = ? AND code_used", digest).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		err = db.Table("oidc_sign_ins").Select(`request_id AS id, code_hash, client_id, redirect_uri,
			code_challenge, code_challenge_method, scopes, response_type, user_id, auth_time`).
			Where("code_hash = ? AND state = 'issued' AND retain_until > now()", digest).Take(&a).Error
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, oidc.ErrInvalidGrant()
	}
	if err != nil {
		return nil, tokenStorageError(ctx)
	}
	return replayRequest{&a}, nil
}

// SaveAuthCode is called by ZITADEL at /authorize/callback after login. It
// stores the one-use code's hash and expiry on the completed request row.
func (s *Store) SaveAuthCode(ctx context.Context, id, code string) error {
	browserHash, err := browserHashFromContext(ctx)
	if err != nil {
		return err
	}
	expires := time.Now().UTC().Add(codeLifetime)
	result := s.db.WithContext(ctx).Model(&authRequest{}).
		Where("id = ? AND browser_hash = ? AND done = true AND created_at > ? AND code_hash IS NULL", id, browserHash, time.Now().UTC().Add(-AuthRequestLifetime)).
		Updates(map[string]any{"code_hash": hash(code), "code_expires_at": expires})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return errors.New("authorization request is not ready")
	}
	if notify := authRequestHooks(ctx).CodeSaved; notify != nil {
		notify()
	}
	return nil
}

// BeginGoogle is our /login step when there is no identity session. It saves
// a state hash on the pending request and returns the value for the browser.
func (s *Store) BeginGoogle(ctx context.Context, requestID string) (string, error) {
	browserHash, err := browserHashFromContext(ctx)
	if err != nil {
		return "", err
	}
	state, err := randomString()
	if err != nil {
		return "", err
	}
	stateHash := hash(state)
	result := s.db.WithContext(ctx).Model(&authRequest{}).
		Where("id = ? AND browser_hash = ? AND done = false AND created_at > ?", requestID, browserHash, time.Now().UTC().Add(-AuthRequestLifetime)).
		Update("google_state_hash", stateHash)
	if result.Error != nil {
		return "", result.Error
	}
	if result.RowsAffected != 1 {
		return "", errors.New("authorization request expired")
	}
	return state, nil
}

// CompleteGoogle finishes /auth/callback by consuming the Google state and
// attaching the verified user and authentication time to the pending request.
func (s *Store) CompleteGoogle(ctx context.Context, state, userID string) (string, time.Time, error) {
	browserHash, err := browserHashFromContext(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	var requestID string
	var authTime time.Time
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var a authRequest
		if err := tx.Where("google_state_hash = ? AND browser_hash = ? AND created_at > ? AND done = false", hash(state), browserHash, time.Now().UTC().Add(-AuthRequestLifetime)).First(&a).Error; err != nil {
			return err
		}
		now := time.Now().UTC()
		result := tx.Model(&authRequest{}).Where("id = ? AND google_state_hash = ? AND browser_hash = ? AND done = false", a.ID, hash(state), browserHash).
			Updates(map[string]any{"google_state_hash": nil, "user_id": userID, "auth_time": now, "done": true})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return errors.New("Google state already used")
		}
		requestID = a.ID
		authTime = now
		return nil
	})
	return requestID, authTime, err
}

// AuthRequestIDByGoogleState is a read-only lookup used to choose the
// request-specific cookie at Google's callback. The bound lookup follows it.
func (s *Store) AuthRequestIDByGoogleState(ctx context.Context, state string) (string, error) {
	var a authRequest
	err := s.db.WithContext(ctx).Select("id").First(&a,
		"google_state_hash = ? AND created_at > ? AND done = false", hash(state), time.Now().UTC().Add(-AuthRequestLifetime)).Error
	return a.ID, err
}

// RequestIDForGoogleState checks that Google's returned state still belongs to
// an unfinished request before /auth/callback exchanges Google's code.
func (s *Store) RequestIDForGoogleState(ctx context.Context, state, browserValue string) (string, error) {
	if !ValidBrowserBinding(browserValue) {
		return "", gorm.ErrRecordNotFound
	}
	var a authRequest
	err := s.db.WithContext(ctx).First(&a, "google_state_hash = ? AND browser_hash = ? AND created_at > ? AND done = false", hash(state), hash(browserValue), time.Now().UTC().Add(-AuthRequestLifetime)).Error
	return a.ID, err
}

// CompleteSessionLogin finishes /login without Google when the browser already
// has an identity session, preserving its original authentication time.
func (s *Store) CompleteSessionLogin(ctx context.Context, requestID, userID string, authTime time.Time) error {
	browserHash, err := browserHashFromContext(ctx)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	result := s.db.WithContext(ctx).Model(&authRequest{}).
		Where("id = ? AND browser_hash = ? AND done = false AND created_at > ?", requestID, browserHash, now.Add(-AuthRequestLifetime)).
		Updates(map[string]any{"user_id": userID, "auth_time": authTime, "done": true})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return errors.New("authorization request expired")
	}
	return nil
}

// CreateSession gives /auth/callback a random identity cookie value and stores
// only its hash, user, authentication time, and expiry in Postgres.
func (s *Store) CreateSession(ctx context.Context, userID string, authTime time.Time) (string, error) {
	value, err := randomString()
	if err != nil {
		return "", err
	}
	err = s.db.WithContext(ctx).Create(&session{IDHash: hash(value), UserID: userID, AuthTime: authTime, ExpiresAt: time.Now().UTC().Add(SessionLifetime)}).Error
	return value, err
}

// SessionUser resolves an unexpired identity cookie during /login, allowing
// the browser to skip Google while retaining the original authentication time.
func (s *Store) SessionUser(ctx context.Context, value string) (string, time.Time, error) {
	if value == "" {
		return "", time.Time{}, gorm.ErrRecordNotFound
	}
	var row session
	err := s.db.WithContext(ctx).First(&row, "id_hash = ? AND expires_at > ?", hash(value), time.Now().UTC()).Error
	return row.UserID, row.AuthTime, err
}

// TerminateBrowserSession atomically checks the live browser session against
// ZITADEL's validated ID token hint, then ends all identity sessions for that
// user and refresh tokens issued to the requesting app.
func (s *Store) TerminateBrowserSession(ctx context.Context, value, userID, clientID string) error {
	if value == "" {
		return ErrLogoutSessionMissing
	}
	if userID == "" || clientID == "" {
		return ErrLogoutSessionMismatch
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var current session
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current,
			"id_hash = ? AND expires_at > ?", hash(value), time.Now().UTC()).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrLogoutSessionMissing
		}
		if err != nil {
			return err
		}
		if current.UserID != userID {
			return ErrLogoutSessionMismatch
		}
		if err := tx.Delete(&session{}, "user_id = ?", userID).Error; err != nil {
			return err
		}
		// Updating family rows locks them against concurrent refresh rotation.
		// Keep token hashes until the 90-day limit for replay detection.
		return tx.Model(&refreshFamily{}).Where("user_id = ? AND client_id = ? AND revoked_at IS NULL", userID, clientID).
			Update("revoked_at", time.Now().UTC()).Error
	})
}

// TerminateSession is required by op.AuthStorage. Logout must go through our
// browser-bound handler, so a direct provider call cannot delete sessions.
func (s *Store) TerminateSession(context.Context, string, string) error {
	return ErrLogoutSessionMismatch
}
