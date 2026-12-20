package oidcprovider

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"gorm.io/gorm"
)

const statusTTL = 10 * time.Second

var ErrAccessTokenUnknown = errors.New("access token not found")

func (s *Store) accessToken(ctx context.Context, jti string) *gorm.DB {
	return s.db.WithContext(ctx).Table("oidc_access_tokens AS a").
		Joins("JOIN oidc_sign_ins AS g ON g.id = a.sign_in_id").
		Where("a.jti = ? AND g.state = 'issued' AND a.expires_at > now()", jti)
}

// activeToken verifies that jti belongs to a live, non-revoked access token
// issued for subject (and client when provided). Because only issued access
// tokens are recorded in oidc_access_tokens, this also rejects non-access
// tokens such as ID tokens.
func (s *Store) activeToken(ctx context.Context, jti, subject, client string) bool {
	if jti == "" || subject == "" {
		return false
	}
	q := s.accessToken(ctx, jti).Where("g.user_id = ? AND g.revoked_at IS NULL", subject)
	if client != "" {
		q = q.Where("g.client_id = ?", client)
	}
	var count int64
	return q.Count(&count).Error == nil && count == 1
}

// AccessTokenRevoked checks only revocation. The app must verify the JWT
// locally before presenting its ID with the authenticated client's identity.
func (s *Store) AccessTokenRevoked(ctx context.Context, clientID, jti string) (bool, error) {
	key := "identity:access:" + hash(clientID+"\x00"+jti)
	if s.cache != nil {
		if revoked, ok := s.cachedStatus(ctx, key); ok {
			return revoked, nil
		}
	}
	var row struct {
		SignInID  string
		ExpiresAt time.Time
		Revoked   bool
	}
	deadline := time.Now().Add(statusTTL)
	err := s.accessToken(ctx, jti).
		Select("a.sign_in_id, a.expires_at, g.revoked_at IS NOT NULL AS revoked").
		Where("g.client_id = ?", clientID).
		Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return false, ErrAccessTokenUnknown
	}
	if err != nil {
		return false, err
	}
	if s.cache != nil {
		if row.Revoked {
			s.invalidateSignIn(ctx, row.SignInID)
		} else {
			if row.ExpiresAt.Before(deadline) {
				deadline = row.ExpiresAt
			}
			s.cacheStatus(ctx, key, cachedAccess{row.SignInID, deadline})
		}
	}
	return row.Revoked, nil
}

// Anchor freshness to the start of the Postgres read. Even a late cache fill
// racing with revocation cannot extend the original ten-second window.
type cachedAccess struct {
	SignInID string
	Until    time.Time
}

func (s *Store) cachedStatus(ctx context.Context, key string) (bool, bool) {
	ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	value, err := s.cache.Get(ctx, key).Bytes()
	var entry cachedAccess
	if err != nil || json.Unmarshal(value, &entry) != nil || entry.SignInID == "" {
		return false, false
	}
	revoked, err := s.cache.Exists(ctx, "identity:revoked:"+entry.SignInID).Result()
	return revoked != 0, err == nil && time.Now().Before(entry.Until)
}

func (s *Store) cacheStatus(ctx context.Context, key string, entry cachedAccess) {
	ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	value, _ := json.Marshal(entry)
	if ttl := time.Until(entry.Until); ttl > 0 {
		s.cache.Set(ctx, key, value, ttl)
	}
}

// One marker overrides every cached ID from this sign-in, including a fill
// already in flight. Once it expires all pre-commit answers are stale.
func (s *Store) invalidateSignIn(ctx context.Context, id string) {
	if s.cache == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	if err := s.cache.Set(ctx, "identity:revoked:"+id, "1", statusTTL).Err(); err != nil {
		slog.Warn("access status cache invalidation failed")
	}
}
