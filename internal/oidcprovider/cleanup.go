package oidcprovider

import (
	"context"
	"time"

	"gorm.io/gorm"
)

// CleanupSignIns removes expired browser sessions, abandoned authorization
// requests, expired access IDs, and eligible sign-ins and refresh families
// in bounded batches. The five-minute grace exceeds the 30-second exchange
// deadline so cleanup leaves in-flight token issuance alone.
func (s *Store) CleanupSignIns(ctx context.Context) error {
	const grace = 5 * time.Minute
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Browser sessions expire independently of app sign-ins.
		if err := tx.Exec(`DELETE FROM oidc_sessions WHERE id_hash IN (
				SELECT id_hash FROM oidc_sessions WHERE expires_at <= now()
				LIMIT 1000 FOR UPDATE SKIP LOCKED)`).Error; err != nil {
			return err
		}

		// A code issued near the browser deadline can outlive the request.
		// Leave staged exchanges to the sign-in cleanup below.
		if err := tx.Exec(`DELETE FROM oidc_auth_requests WHERE id IN (
				SELECT r.id FROM oidc_auth_requests r
				WHERE r.created_at <= now() - ? * interval '1 second'
				  AND (r.code_expires_at IS NULL OR r.code_expires_at <= now() - ? * interval '1 second')
				  AND NOT EXISTS (SELECT FROM oidc_sign_ins g WHERE g.request_id = r.id AND g.state = 'issuing')
				LIMIT 1000 FOR UPDATE OF r SKIP LOCKED)`,
			(AuthRequestLifetime + grace).Seconds(), grace.Seconds()).Error; err != nil {
			return err
		}

		if err := tx.Exec(`DELETE FROM oidc_access_tokens WHERE jti IN (
				SELECT jti FROM oidc_access_tokens WHERE expires_at <= now()
				ORDER BY expires_at LIMIT 1000 FOR UPDATE SKIP LOCKED)`).Error; err != nil {
			return err
		}

		var ids []string
		if err := tx.Raw(`SELECT id FROM oidc_sign_ins
			WHERE (state = 'issuing' AND created_at < now() - ? * interval '1 second')
			   OR (state = 'issued' AND retain_until <= now())
			ORDER BY retain_until, id LIMIT 100`, grace.Seconds()).Scan(&ids).Error; err != nil {
			return err
		}
		if len(ids) == 0 {
			return cleanupLegacyFamilies(tx)
		}

		// Follow the same pending request -> family -> sign-in order as replay.
		for _, query := range []string{
			`DELETE FROM oidc_auth_requests WHERE id IN
				(SELECT request_id FROM oidc_sign_ins WHERE id IN ? AND state = 'issuing')`,
			`DELETE FROM oidc_refresh_tokens WHERE token_hash IN (
				SELECT t.token_hash FROM oidc_refresh_tokens t
				JOIN oidc_refresh_families f ON f.id = t.family_id
				JOIN oidc_sign_ins g ON g.id = f.sign_in_id
				WHERE g.id IN ? AND (g.state = 'issuing' OR f.expires_at <= now())
				LIMIT 1000 FOR UPDATE OF t SKIP LOCKED)`,
			`DELETE FROM oidc_refresh_families f USING oidc_sign_ins g
				WHERE f.sign_in_id = g.id AND g.id IN ? AND (g.state = 'issuing' OR f.expires_at <= now())
				AND NOT EXISTS (SELECT FROM oidc_refresh_tokens WHERE family_id = f.id)`,
			`DELETE FROM oidc_sign_ins g WHERE id IN ?
				AND NOT EXISTS (SELECT FROM oidc_refresh_families WHERE sign_in_id = g.id)
				AND (state = 'issuing' OR NOT EXISTS (SELECT FROM oidc_access_tokens WHERE sign_in_id = g.id))`,
		} {
			if err := tx.Exec(query, ids).Error; err != nil {
				return err
			}
		}
		return cleanupLegacyFamilies(tx)
	})
}

// Families predating sign-in tracking have no retain_until. Keep their hashes
// until absolute expiry, then drain them before deleting the cascading parent.
// Run last so we never hold legacy locks while waiting on tracked families
// that logout may already have locked.
func cleanupLegacyFamilies(tx *gorm.DB) error {
	var ids []string
	if err := tx.Raw(`SELECT id FROM oidc_refresh_families
		WHERE sign_in_id IS NULL AND expires_at <= now()
		LIMIT 100 FOR UPDATE SKIP LOCKED`).Scan(&ids).Error; err != nil || len(ids) == 0 {
		return err
	}
	if err := tx.Exec(`DELETE FROM oidc_refresh_tokens WHERE token_hash IN (
		SELECT token_hash FROM oidc_refresh_tokens WHERE family_id IN ?
		LIMIT 1000 FOR UPDATE SKIP LOCKED)`, ids).Error; err != nil {
		return err
	}
	return tx.Exec(`DELETE FROM oidc_refresh_families f WHERE f.id IN ?
		AND NOT EXISTS (SELECT FROM oidc_refresh_tokens WHERE family_id = f.id)`, ids).Error
}
