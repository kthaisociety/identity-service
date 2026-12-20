package oidcprovider

import (
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/zitadel/oidc/v3/pkg/oidc"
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

func TestCleanupAbandonedAuthRequests(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	// An exchange that reached signing belongs to the issuing sign-in's cleanup,
	// even if the request and its code are both past their cleanup deadlines.
	issuing, code := claimCode(t, s)
	jti, _, err := s.CreateAccessToken(ctx, issuing)
	require.NoError(t, err)
	// A code claimed before failed validation has no sign-in to clean it up.
	claimCode(t, s)
	require.NoError(t, s.db.Exec(`UPDATE oidc_auth_requests SET
		created_at = now() - interval '20 minutes', code_expires_at = now() - interval '10 minutes'`).Error)

	now := time.Now().UTC()
	old := now.Add(-20 * time.Minute)
	expired, recent, valid := now.Add(-10*time.Minute), now.Add(-time.Minute), now.Add(time.Minute)
	rows := []authRequest{
		{ID: "live", CreatedAt: now},
		{ID: "grace", CreatedAt: now.Add(-14 * time.Minute)},
		{ID: "unused", CreatedAt: old, CodeHash: new("unused"), CodeExpiresAt: &expired},
		{ID: "late", CreatedAt: old, CodeHash: new("late"), CodeExpiresAt: &valid},
		{ID: "claimed", CreatedAt: old, CodeHash: new("claimed"), CodeExpiresAt: &recent, CodeUsed: true},
	}
	for i := range 1000 {
		rows = append(rows, authRequest{ID: strconv.Itoa(i), CreatedAt: old})
	}
	require.NoError(t, s.db.Create(&rows).Error)
	require.NoError(t, s.CleanupSignIns(ctx))
	var count int64
	require.NoError(t, s.db.Model(&authRequest{}).Count(&count).Error)
	require.EqualValues(t, len(rows)+2-1000, count)
	require.NoError(t, s.CleanupSignIns(ctx))
	var ids []string
	require.NoError(t, s.db.Model(&authRequest{}).Pluck("id", &ids).Error)
	require.ElementsMatch(t, []string{"live", "grace", "late", "claimed", issuing.GetID()}, ids)

	require.NoError(t, s.DeleteAuthRequest(ctx, issuing.GetID()))
	replay, err := s.AuthRequestByCode(ctx, code)
	require.NoError(t, err)
	_, _, err = s.CreateAccessToken(ctx, replay)
	require.ErrorIs(t, err, oidc.ErrInvalidGrant())
	revoked, err := s.AccessTokenRevoked(ctx, "app", jti)
	require.NoError(t, err)
	require.True(t, revoked)
}
