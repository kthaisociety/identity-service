package oidcprovider

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"gorm.io/gorm"
)

// Only AuthRequestByCode creates this marker. Embedding the original request
// lets ZITADEL apply its usual checks before either token hook sees it.
type replayRequest struct{ *authRequest }

func tokenStorageError(ctx context.Context) error {
	markTokenStorageFailure(ctx)
	return oidc.ErrServerError()
}

// CreateAccessToken handles exchanges without offline_access.
func (s *Store) CreateAccessToken(ctx context.Context, request op.TokenRequest) (string, time.Time, error) {
	if replay, ok := request.(replayRequest); ok {
		return "", time.Time{}, s.revokeCode(ctx, replay)
	}
	a, ok := request.(*authRequest)
	if !ok {
		return "", time.Time{}, oidc.ErrInvalidGrant()
	}
	id := uuid.NewString()
	exp := time.Now().UTC().Add(accessTokenLifetime).Truncate(time.Second)
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		_, err := stageSignIn(tx, a, id, exp, nil)
		return err
	})
	if err != nil {
		return "", time.Time{}, tokenStorageError(ctx)
	}
	return id, exp, nil
}

// Stage the grant and its first access ID in the same transaction as any
// refresh family. Neither is usable until signing and finalization succeed.
func stageSignIn(tx *gorm.DB, a *authRequest, jti string, exp time.Time, refreshExpiry *time.Time) (string, error) {
	id := uuid.NewString()
	result := tx.Exec(`INSERT INTO oidc_sign_ins
		(id, request_id, code_hash, user_id, client_id, redirect_uri, code_challenge,
		code_challenge_method, scopes, response_type, auth_time, access_expires_at, refresh_expires_at, retain_until)
		SELECT ?, id, code_hash, user_id::uuid, client_id, redirect_uri, code_challenge,
		code_challenge_method, scopes, response_type, auth_time, ?, ?,
		greatest(?::timestamptz, ?::timestamptz) + interval '24 hours'
		FROM oidc_auth_requests WHERE id = ? AND code_used AND code_hash = ?`,
		id, exp, refreshExpiry, exp, refreshExpiry, a.ID, a.CodeHash)
	if result.Error != nil {
		return "", result.Error
	}
	if result.RowsAffected != 1 {
		return "", gorm.ErrRecordNotFound
	}
	return id, recordAccess(tx, id, jti, exp)
}

func recordAccess(tx *gorm.DB, id, jti string, exp time.Time) error {
	return tx.Exec("INSERT INTO oidc_access_tokens (jti, sign_in_id, expires_at) VALUES (?, ?, ?)", jti, id, exp).Error
}

// DeleteAuthRequest runs after both signatures, before response serialization.
// DELETE and the replay UPDATE serialize on the pending row. If DELETE wins,
// the UPDATE waits and then sees zero rows and revokes the published sign-in.
// If UPDATE wins, RETURNING sees the marker even if it predates staging.
func (s *Store) DeleteAuthRequest(ctx context.Context, id string) error {
	var pending authRequest
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		result := tx.Raw("DELETE FROM oidc_auth_requests WHERE id = ? AND code_used RETURNING replayed_at", id).Scan(&pending)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return gorm.ErrRecordNotFound
		}
		if pending.ReplayedAt != nil {
			if err := revokeSignInFamily(tx, id); err != nil {
				return err
			}
		}
		result = tx.Exec(`UPDATE oidc_sign_ins SET state = 'issued', revoked_at = ?
			WHERE request_id = ? AND state = 'issuing'`, pending.ReplayedAt, id)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return gorm.ErrRecordNotFound
		}
		return nil
	})
	if err != nil {
		return tokenStorageError(ctx)
	}
	if pending.ReplayedAt != nil {
		reportReplay(ctx, "code_replay")
		return oidc.ErrInvalidGrant()
	}
	return nil
}

// Lock order is pending request (if present), family, then sign-in. Rotation
// takes the same last two locks. No transaction spans signing or a Redis call.
func revokeSignInFamily(tx *gorm.DB, requestID string) error {
	return tx.Exec(`UPDATE oidc_refresh_families SET revoked_at = now()
		WHERE sign_in_id = (SELECT id FROM oidc_sign_ins WHERE request_id = ?) AND revoked_at IS NULL`, requestID).Error
}

func (s *Store) revokeCode(ctx context.Context, a replayRequest) error {
	var id string
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		result := tx.Exec(`UPDATE oidc_auth_requests SET replayed_at = coalesce(replayed_at, now())
			WHERE id = ? AND code_used AND code_hash = ?`, a.ID, a.CodeHash)
		if result.Error != nil || result.RowsAffected == 1 {
			return result.Error
		}
		if err := revokeSignInFamily(tx, a.ID); err != nil {
			return err
		}
		return tx.Raw(`UPDATE oidc_sign_ins SET revoked_at = coalesce(revoked_at, now())
			WHERE request_id = ? AND code_hash = ? AND state = 'issued' RETURNING id`, a.ID, a.CodeHash).Scan(&id).Error
	})
	if err != nil {
		return tokenStorageError(ctx)
	}
	if id != "" {
		reportReplay(ctx, "code_replay")
		// Revocation is durable even if the caller disconnects. Give the
		// cache write its own bounded timeout.
		s.invalidateSignIn(context.WithoutCancel(ctx), id)
	}
	return oidc.ErrInvalidGrant()
}
