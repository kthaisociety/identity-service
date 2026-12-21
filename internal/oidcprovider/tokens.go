package oidcprovider

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type replayHookKey struct{}

// WithReplayHook reports a fixed category only after revocation commits.
func WithReplayHook(ctx context.Context, notify func(string)) context.Context {
	return context.WithValue(ctx, replayHookKey{}, notify)
}

func reportReplay(ctx context.Context, category string) {
	if notify, _ := ctx.Value(replayHookKey{}).(func(string)); notify != nil {
		notify(category)
	}
}

// ZITADEL forwards errors from token creation directly to the HTTP response.
// Mark an invalid refresh as an OAuth grant error rather than a server error.
func invalidRefreshGrant() error {
	return oidc.ErrInvalidGrant().WithParent(op.ErrInvalidRefreshToken)
}

func refreshLookupError(err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return invalidRefreshGrant()
	}
	return oidc.ErrServerError()
}

func refreshRequestLookupError(ctx context.Context, err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return op.ErrInvalidRefreshToken
	}
	return tokenStorageError(ctx)
}

// CreateAccessAndRefreshTokens issues a new opaque refresh token for
// /oauth/token. A refresh marks the old token used and stores the replacement
// in one transaction. Reusing a token revokes its entire family. ZITADEL signs
// the access JWT separately.
func (s *Store) CreateAccessAndRefreshTokens(ctx context.Context, request op.TokenRequest, current string) (string, string, time.Time, error) {
	if replay, ok := request.(replayRequest); ok {
		return "", "", time.Time{}, s.revokeCode(ctx, replay)
	}
	clientRequest, ok := request.(op.IDTokenRequest)
	if !ok {
		return "", "", time.Time{}, errors.New("unsupported token request")
	}
	authTime := clientRequest.GetAuthTime()
	absoluteExpiry := authTime.Add(refreshAbsoluteLifetime)
	now := time.Now().UTC()
	if !now.Before(absoluteExpiry) {
		return "", "", time.Time{}, invalidRefreshGrant()
	}
	value, err := randomString()
	if err != nil {
		return "", "", time.Time{}, oidc.ErrServerError()
	}
	row := refreshToken{
		TokenHash: hash(value), UserID: request.GetSubject(), ClientID: clientRequest.GetClientID(),
		Scopes: strings.Join(request.GetScopes(), " "), AuthTime: authTime,
	}
	jti := uuid.NewString()
	exp := now.Add(accessTokenLifetime).Truncate(time.Second)
	replayed := false
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if current == "" {
			a, ok := request.(*authRequest)
			if !ok {
				return oidc.ErrInvalidGrant()
			}
			id, err := stageSignIn(tx, a, jti, exp, &absoluteExpiry)
			if err != nil {
				return err
			}
			family := refreshFamily{
				ID: uuid.NewString(), SignInID: &id, UserID: row.UserID,
				ClientID: row.ClientID, ExpiresAt: absoluteExpiry,
			}
			if err := tx.Create(&family).Error; err != nil {
				return err
			}
			row.FamilyID = family.ID
		} else {
			// Read the family ID, then lock its row. Every operation that changes
			// a chain locks this row before checking the token again.
			var previous refreshToken
			if err := tx.Select("family_id").First(&previous, "token_hash = ?", hash(current)).Error; err != nil {
				return refreshLookupError(err)
			}
			var family refreshFamily
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&family, "id = ?", previous.FamilyID).Error; err != nil {
				return refreshLookupError(err)
			}
			now = time.Now().UTC()
			if family.SignInID == nil || family.RevokedAt != nil || !now.Before(family.ExpiresAt) || !now.Before(absoluteExpiry) {
				return invalidRefreshGrant()
			}
			if err := tx.First(&previous, "token_hash = ?", hash(current)).Error; err != nil {
				return refreshLookupError(err)
			}
			if previous.FamilyID != family.ID || previous.UserID != row.UserID || previous.ClientID != row.ClientID ||
				family.UserID != row.UserID || family.ClientID != row.ClientID || !previous.AuthTime.Equal(authTime) {
				return invalidRefreshGrant()
			}
			// The access token may use a narrower scope from this request, but the
			// replacement refresh token retains the family's original grant.
			row.Scopes = previous.Scopes
			if previous.UsedAt != nil {
				// Commit the revocation before returning invalid_grant. Returning
				// an error here would roll back the transaction.
				replayed = true
				return tx.Model(&family).Update("revoked_at", now).Error
			}
			if !now.Before(previous.ExpiresAt) {
				return invalidRefreshGrant()
			}
			// The family lock prevents a concurrent code revocation until
			// this transaction commits. Recheck the grant under that lock.
			exp = now.Add(accessTokenLifetime).Truncate(time.Second)
			result := tx.Exec(`UPDATE oidc_sign_ins SET
				access_expires_at = greatest(access_expires_at, ?),
				retain_until = greatest(retain_until, ?::timestamptz + interval '24 hours')
				WHERE id = ? AND state = 'issued' AND revoked_at IS NULL`, exp, exp, *family.SignInID)
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected != 1 {
				return invalidRefreshGrant()
			}
			if err := recordAccess(tx, *family.SignInID, jti, exp); err != nil {
				return err
			}
			if err := tx.Model(&previous).Update("used_at", now).Error; err != nil {
				return err
			}
			row.FamilyID = family.ID
			absoluteExpiry = family.ExpiresAt
		}
		row.ExpiresAt = now.Add(refreshTokenLifetime)
		if row.ExpiresAt.After(absoluteExpiry) {
			row.ExpiresAt = absoluteExpiry
		}
		return tx.Create(&row).Error
	})
	if err != nil {
		// A failed refresh transaction rolls back the old token's use. Tell the
		// endpoint to return a retryable response, including when a lookup inside
		// this transaction returned a sanitized server error.
		if !errors.Is(err, oidc.ErrInvalidGrant()) {
			markTokenStorageFailure(ctx)
		}
		var oauthErr *oidc.Error
		if errors.As(err, &oauthErr) {
			return "", "", time.Time{}, err
		}
		return "", "", time.Time{}, oidc.ErrServerError()
	}
	if replayed {
		reportReplay(ctx, "refresh_replay")
		return "", "", time.Time{}, invalidRefreshGrant()
	}
	return jti, value, exp, nil
}

// TokenRequestByRefreshToken loads an active token or a used-token tombstone.
// The latter must reach CreateAccessAndRefreshTokens so replay revocation occurs
// only after ZITADEL checks the authenticated client's ID against the token.
func (s *Store) TokenRequestByRefreshToken(ctx context.Context, value string) (op.RefreshTokenRequest, error) {
	var row refreshToken
	now := time.Now().UTC()
	err := s.db.WithContext(ctx).Table("oidc_refresh_tokens AS t").Select("t.*").
		Joins("JOIN oidc_refresh_families AS f ON f.id = t.family_id").
		Joins("JOIN oidc_sign_ins AS g ON g.id = f.sign_in_id").
		Where("t.token_hash = ? AND f.revoked_at IS NULL AND f.expires_at > ?", hash(value), now).
		Where("g.state = 'issued' AND g.revoked_at IS NULL").Take(&row).Error
	if err != nil {
		return nil, refreshRequestLookupError(ctx, err)
	}
	if !now.Before(row.AuthTime.Add(refreshAbsoluteLifetime)) || (row.UsedAt == nil && !now.Before(row.ExpiresAt)) {
		return nil, op.ErrInvalidRefreshToken
	}
	if tokenState(ctx) != nil {
		claims, err := s.loadUserClaims(ctx, row.UserID)
		if err != nil {
			return nil, tokenStorageError(ctx)
		}
		cacheRefreshClaims(ctx, claims)
	}
	return &row, nil
}

// GetRefreshTokenInfo binds a presented token to its app and returns the stored
// hash for revocation. A used predecessor remains resolvable after its own
// expiry so the current token in its family can still be revoked.
func (s *Store) GetRefreshTokenInfo(ctx context.Context, clientID, value string) (string, string, error) {
	var row refreshToken
	err := s.db.WithContext(ctx).First(&row, "token_hash = ? AND client_id = ?", hash(value), clientID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", "", op.ErrInvalidRefreshToken
	}
	if err != nil {
		return "", "", oidc.ErrServerError()
	}
	return row.UserID, row.TokenHash, nil
}

// RevokeToken ends the refresh family for /revoke, retaining used hashes so
// revocation cannot erase replay evidence. Issued access JWTs stay valid until
// they expire.
func (s *Store) RevokeToken(ctx context.Context, tokenIDOrValue, userID, clientID string) *oidc.Error {
	// The library passes the stored token ID after a successful refresh-token
	// lookup, and the raw value if no lookup succeeded. This endpoint only revokes refresh families.
	tokenHash := tokenIDOrValue
	if userID == "" {
		tokenHash = hash(tokenIDOrValue)
	}
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var token refreshToken
		err := tx.First(&token, "token_hash = ? AND client_id = ?", tokenHash, clientID).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil // RFC 7009 also succeeds for unknown tokens.
		}
		if err != nil {
			return err
		}
		var family refreshFamily
		err = tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&family, "id = ?", token.FamilyID).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil // Cleanup removed the expired family after the token lookup.
		}
		if err != nil {
			return err
		}
		if family.ClientID != clientID || family.RevokedAt != nil {
			return nil
		}
		return tx.Model(&family).Update("revoked_at", time.Now().UTC()).Error
	})
	if err != nil {
		return oidc.ErrServerError()
	}
	return nil
}
