package oidcprovider

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCleanupExpiredSessions(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	userID, err := s.FindOrCreateGoogleUser(ctx, "google-1", "person@example.com")
	require.NoError(t, err)
	cookie, err := s.CreateSession(ctx, userID, time.Now().UTC())
	require.NoError(t, err)
	require.NoError(t, s.db.Exec(`INSERT INTO oidc_sessions (id_hash, user_id, auth_time, expires_at)
		SELECT i::text, ?, now() - interval '12 hours', now() FROM generate_series(1, 1002) i`, userID).Error)

	// Another worker holds one expired session across two cleanup batches.
	tx := s.db.Begin()
	require.NoError(t, tx.Error)
	defer tx.Rollback()
	require.NoError(t, tx.Exec("SELECT id_hash FROM oidc_sessions WHERE id_hash = '1' FOR UPDATE").Error)

	checkBatch := func(remaining int64) {
		t.Helper()
		require.NoError(t, s.CleanupSignIns(ctx))
		var count int64
		require.NoError(t, s.db.Model(&session{}).Where("expires_at <= now()").Count(&count).Error)
		require.Equal(t, remaining, count)
		got, _, err := s.SessionUser(ctx, cookie)
		require.NoError(t, err)
		require.Equal(t, userID, got)
	}
	checkBatch(2)
	checkBatch(1)
	require.NoError(t, tx.Commit().Error)
	checkBatch(0)
	checkBatch(0)
}
